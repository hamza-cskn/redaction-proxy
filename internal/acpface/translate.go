package acpface

import (
	"net/url"
	"path"
	"strings"

	"redactproxy/internal/jsontree"
	"redactproxy/internal/leaf"
)

// apply returns v as its rule lets it pass, toward the agent or toward the
// editor. ok is false for a value that doesn't pass: it takes the object
// it is in with it, up to the nearest list, which goes on without it.
// Toward the agent, a value that must stop the whole message says so in
// c.why.
func (c *conn) apply(rule, v any, toAgent bool) (out any, ok bool) {
	if v == nil {
		return nil, true // null says nothing, under any rule
	}
	switch r := rule.(type) {
	case obj:
		o, isObject := v.(jsontree.Object)
		if !isObject {
			return nil, false
		}
		kept := jsontree.Object{}
		for _, m := range o {
			if _, named := r[m.Key]; !named {
				continue
			}
			e, ok := c.apply(r[m.Key], m.Value, toAgent)
			if !ok {
				return nil, false
			}
			kept = append(kept, jsontree.Member{Key: m.Key, Value: e})
		}
		return kept, true
	case list:
		a, isArray := v.(jsontree.Array)
		if !isArray {
			return nil, false
		}
		kept := jsontree.Array{}
		for _, e := range a {
			if e, ok := c.apply(r.of, e, toAgent); ok {
				kept = append(kept, e)
			}
		}
		return kept, true
	case oneOf:
		o, _ := v.(jsontree.Object)
		which, known := r.of[o.String(r.by)]
		if !known {
			return nil, false
		}
		return c.apply(which, v, toAgent)
	case kind:
		switch s, isString := v.(string); {
		case r == tree:
			return c.tree(v, toAgent), true
		case isString && toAgent:
			return c.forAgent(r, s)
		case isString:
			return c.forEditor(r, s)
		case r == id || r == text:
			_, isObject := v.(jsontree.Object)
			_, isArray := v.(jsontree.Array)
			return v, !isObject && !isArray // a number or a flag
		}
	}
	return nil, false
}

// forAgent is one string of the editor's on its way to the agent.
func (c *conn) forAgent(k kind, s string) (string, bool) {
	name, isLink := fileLink(s)
	switch {
	case k == id && c.f.text.Known(s):
		// An identifier is not redacted, so it can't carry a value.
		c.why = "an identifier holds a value the sandbox must not have"
		return "", false
	case k == id:
		return s, len(s) <= maxID
	case k == text && strings.HasPrefix(s, "data:") && strings.Contains(s[:min(len(s), 80)], ";base64,"):
		c.why = "binary attachments don't pass the redaction proxy"
		return "", false
	case k == text, k == link && !isLink:
		return c.f.text.Redact(s), true
	case k != link:
		name = s
	}
	rest, ok := under(name, c.f.cfg.Workspace)
	if !ok {
		c.why = "a path outside the workspace is not the sandbox's to know"
		return "", false
	}
	return named(k, path.Join(sandboxDir, c.f.text.RedactPath(rest))), true
}

// forEditor is one string of the agent's on its way to the editor.
func (c *conn) forEditor(k kind, s string) (string, bool) {
	name, isLink := fileLink(s)
	switch {
	case k == id:
		c.f.text.Clear(s)
		return s, len(s) <= maxID
	case k == text, k == link && !isLink:
		return c.f.text.Resolve(s), true
	case k != link:
		name = s
	}
	// A name is real on the host: its markers are resolved before the test,
	// so that no value moves the path out of the workspace after it.
	name = path.Clean(c.f.text.Resolve(name))
	rest, ok := under(name, sandboxDir)
	switch {
	case ok:
		return named(k, path.Join(c.f.cfg.Workspace, rest)), true
	case k == place:
		return "", false
	}
	// The host may have a file of the same name, and it is another one:
	// marked, so that no editor opens it.
	return "agent:" + name, true
}

// named returns the file p as its kind names it: a link is a file:// URI.
func named(k kind, p string) string {
	if k == link {
		return (&url.URL{Scheme: "file", Path: p}).String()
	}
	return p
}

// tree translates JSON that isn't ACP's: every string leaf is text. A key
// is not redacted, so toward the agent it must not hold a value.
func (c *conn) tree(v any, toAgent bool) any {
	if toAgent && c.knownKey(v) {
		c.why = "a key holds a value the sandbox must not have"
		return nil
	}
	return leaf.Walk(v, "", func(_, s string) string {
		if toAgent {
			s, _ = c.forAgent(text, s)
			return s
		}
		return c.f.text.Resolve(s)
	})
}

func (c *conn) knownKey(v any) bool {
	switch t := v.(type) {
	case jsontree.Object:
		for _, m := range t {
			if c.f.text.Known(m.Key) || c.knownKey(m.Value) {
				return true
			}
		}
	case jsontree.Array:
		for _, e := range t {
			if c.knownKey(e) {
				return true
			}
		}
	}
	return false
}

// sandboxDir is the workspace in the sandbox.
const sandboxDir = "/workspace"

// under returns what of the absolute path p lies under dir: "" for dir
// itself. The path is cleaned first, so that no ".." leaves dir after the
// test.
func under(p, dir string) (rest string, ok bool) {
	if dir == "" || !strings.HasPrefix(p, "/") || strings.ContainsRune(p, 0) {
		return "", false
	}
	if p = path.Clean(p); p == dir {
		return "", true
	}
	return strings.CutPrefix(p, dir+"/")
}

// fileLink returns the path a file:// URI names, percent-decoded. A file
// link that can't be read, or names another host, has the path "": under
// no directory. What follows the path (#L10) is lost.
func fileLink(s string) (name string, ok bool) {
	if len(s) < 5 || !strings.EqualFold(s[:5], "file:") {
		return "", false
	}
	if u, err := url.Parse(s); err == nil && u.Host == "" && u.Opaque == "" {
		return u.Path, true
	}
	return "", true
}
