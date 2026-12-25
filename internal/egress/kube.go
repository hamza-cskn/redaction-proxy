package egress

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"redactproxy/internal/detect"
	"redactproxy/internal/jsontree"
	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
)

// Kubernetes Secrets. A Secret's data never reaches the sandbox, however
// plain the value, and the object stays one a client can read: each data
// value becomes base64 of a marker, so a typed client (kubectl describe, a
// controller) still decodes it, and the last configuration kubectl applied,
// kept in an annotation, stays JSON with its data and stringData redacted.
// Helm's releases are Secrets too: theirs is redacted inside (kubehelm.go).

// kubeSecretRE finds a Kubernetes Secret, or a list of them, as the API
// server writes it in JSON, or inside a JSON string (the last applied
// configuration of an object that carries only metadata).
var kubeSecretRE = regexp.MustCompile(`\\?"kind\\?"\s*:\s*\\?"Secret(?:List)?\\?"`)

// kubeYAMLSecretRE finds a Kubernetes Secret, or a list of them, in YAML,
// block or flow style, plain, quoted or tagged: YAML isn't redacted by
// structure, so a YAML body that holds one is cut off. So is one whose last
// applied configuration, a JSON string, names a Secret (kubeSecretRE): a
// Table or metadata list as YAML.
var kubeYAMLSecretRE = regexp.MustCompile(`(?m)(?:^|[\s{,\[-])["']?kind["']?[ \t]*:[ \t]*(?:!!str[ \t]+)?["']?Secret(?:List)?["']?[ \t]*(?:$|[,}\]#\r])`)

var errKubeSecretYAML = errors.New("egress: a Kubernetes Secret in YAML")

// plainSecretKeys are the keys of a Secret's data that, by their name alone,
// hold no secret: where a service account's token Secret says its
// namespace, where a database Secret says whom and where to connect. Their
// values are hidden in the Secret like any other, but registered Unmatched,
// so "default" or "postgres" isn't refused or redacted everywhere else. The
// value itself is never looked at: a key not on this list is matched, and
// the list is kept short on purpose.
var plainSecretKeys = map[string]bool{
	"namespace": true, "ca.crt": true, "service-ca.crt": true,
	"username": true, "user": true,
	"host": true, "hostname": true, "port": true,
	"database": true, "dbname": true,
}

const lastApplied = "kubectl.kubernetes.io/last-applied-configuration"

var errKubeSecret = errors.New("egress: a Kubernetes Secret that can't be read as JSON")

// escapeRE finds a \uXXXX or \xXX escape of a printable ASCII character,
// which JSON and YAML read as the character itself.
var escapeRE = regexp.MustCompile(`\\(?:u00([2-7][0-9a-fA-F])|x([2-7][0-9a-fA-F]))`)

// kubeIndicated reports whether b names a Kubernetes Secret: in JSON, in a
// JSON string, or, if yaml, in YAML, its escapes read as the characters
// they stand for, so "Secr\u0065t" names one too.
func kubeIndicated(b []byte, yaml bool) bool {
	if bytes.Contains(b, []byte(`\u00`)) || bytes.Contains(b, []byte(`\x`)) {
		b = escapeRE.ReplaceAllFunc(b, func(m []byte) []byte {
			h := escapeRE.FindSubmatch(m)
			x := h[1]
			if len(x) == 0 {
				x = h[2]
			}
			c, _ := strconv.ParseUint(string(x), 16, 8)
			return []byte{byte(c)}
		})
	}
	return kubeSecretRE.Match(b) || yaml && kubeYAMLSecretRE.Match(b)
}

// redactKubeSecrets redacts the Secrets in body, a JSON response or watch
// event, and returns it encoded again; a body that holds none comes back as
// it is. A body that names a Secret but isn't one JSON document is searched
// for the objects around its Secrets if it comes from a Kubernetes API host
// (kube), and comes back as it is otherwise.
func (h *handler) redactKubeSecrets(body []byte, kube bool, o store.Origin) ([]byte, error) {
	if !kubeIndicated(body, false) {
		return body, nil
	}
	v, err := jsontree.Parse(body)
	if err != nil {
		if !kube {
			return body, nil // as on main: only an API server's text is searched
		}
		// Several JSON documents (a watch read whole) or text around one:
		// each Secret by the object around it, or cut off.
		return h.redactKubeInText(body, o)
	}
	v, changed, err := h.kubeDoc(v, o)
	if err != nil || !changed {
		return body, err
	}
	return jsontree.Encode(v)
}

// kubeDoc redacts the Secrets in a document, and reports whether it changed
// anything.
func (h *handler) kubeDoc(v any, o store.Origin) (any, bool, error) {
	h.plainValues = h.plainValues[:0]
	if err := h.learnInner(v, o); err != nil {
		return nil, false, err
	}
	v, changed, err := h.kubeValue(v, o)
	if err == nil {
		err = h.matchWrappers(o)
	}
	return v, changed, err
}

// asKubeSecret registers text as a Secret's value, and returns its marker.
func (h *handler) asKubeSecret(text string, o store.Origin) (string, error) {
	res, err := h.e.cfg.Engine.RedactAs(text, marker.Token, "kube-secret", o)
	return res.Text, err
}

// matchWrappers registers matched the values registered Unmatched in this
// body that hold a known value: all are checked against one build of the
// known values, then changed, so a list of Secrets costs one build, not
// one per value.
func (h *handler) matchWrappers(o store.Origin) error {
	var wrap []string
	for _, v := range h.plainValues {
		if len(h.e.cfg.Engine.KnownHits(v)) > 0 {
			wrap = append(wrap, v)
		}
	}
	for _, v := range wrap {
		if _, err := h.asKubeSecret(v, o); err != nil {
			return err
		}
	}
	h.plainValues = h.plainValues[:0]
	return nil
}

// embeddedWindow bounds how far before a Secret's kind its object may
// start in text, and embeddedTries how many starts are tried there.
const (
	embeddedWindow = 1 << 20
	embeddedTries  = 4096
)

// redactKubeInText redacts the Secrets in text that isn't JSON as a whole,
// such as a log printing an object, pretty or on one line, among other
// lines. For each place that names a Secret, the JSON object around it is
// the outermost one that starts in the window before it, ends after it and
// parses; it is redacted by its structure in place. A place no such object
// covers is an error: the text is cut off rather than passed with a
// Secret's data in it.
func (h *handler) redactKubeInText(text []byte, o store.Origin) ([]byte, error) {
	var out []byte
	last := 0
	for _, m := range kubeSecretRE.FindAllIndex(text, -1) {
		if m[0] < last {
			continue // inside an object already redacted
		}
		start, end := -1, -1
		tries := 0
		for i := m[0]; i >= max(last, m[0]-embeddedWindow) && tries < embeddedTries; i-- {
			if text[i] != '{' {
				continue
			}
			tries++
			dec := json.NewDecoder(bytes.NewReader(text[i:]))
			var raw json.RawMessage
			if dec.Decode(&raw) == nil && i+int(dec.InputOffset()) > m[1] {
				start, end = i, i+int(dec.InputOffset())
			}
		}
		if start < 0 {
			return nil, errKubeSecret
		}
		// The object parsed for the decoder, which reads deeper than the
		// tree: one the tree refuses is cut off, not searched again.
		doc, err := jsontree.Parse(text[start:end])
		if err != nil {
			return nil, errKubeSecret
		}
		doc, changed, err := h.kubeDoc(doc, o)
		if err != nil {
			return nil, err
		}
		red := text[start:end]
		if changed {
			if red, err = jsontree.Encode(doc); err != nil {
				return nil, err
			}
		}
		out = append(append(out, text[last:start]...), red...)
		last = end
	}
	if last == 0 && out == nil {
		if kubeIndicated(text, false) {
			return nil, errKubeSecret // named only through escapes
		}
		return text, nil
	}
	return append(out, text[last:]...), nil
}

// says reports whether a member of obj named key has the value v. A client takes the
// last of members with the same name, a tree the first: any of them counts.
func says(obj jsontree.Object, key, v string) bool {
	return slices.Contains(obj, jsontree.Member{Key: key, Value: v})
}

// replaced returns s with each element that f changes in place of what it was, and
// reports whether f changed any. s stays as it is.
func replaced[S ~[]E, E any](s S, f func(E) (E, bool, error)) (S, bool, error) {
	var out S
	for i, e := range s {
		v, changed, err := f(e)
		if err != nil {
			return nil, false, err
		}
		if changed {
			if out == nil {
				out = slices.Clone(s)
			}
			out[i] = v
		}
	}
	if out == nil {
		return s, false, nil
	}
	return out, true, nil
}

// eachMember replaces the value of every member of obj named key, however
// many there are, by f's result, and reports whether f changed any.
func eachMember(obj jsontree.Object, key string, f func(any) (any, bool, error)) (jsontree.Object, bool, error) {
	return replaced(obj, func(m jsontree.Member) (jsontree.Member, bool, error) {
		if m.Key != key {
			return m, false, nil
		}
		v, changed, err := f(m.Value)
		return jsontree.Member{Key: key, Value: v}, changed, err
	})
}

// eachItem replaces every object in v, an array, by f's result.
func eachItem(v any, f func(jsontree.Object) (jsontree.Object, bool, error)) (any, bool, error) {
	arr, ok := v.(jsontree.Array)
	if !ok {
		return v, false, nil
	}
	return replaced(arr, func(it any) (any, bool, error) {
		if obj, ok := it.(jsontree.Object); ok {
			return f(obj)
		}
		return it, false, nil
	})
}

// kubeValue redacts every Secret in v, wherever it sits: alone, in a
// SecretList (whose items carry no kind), a List, a Table's rows, a watch
// event; and the last applied configuration of an object that carries only
// a Secret's metadata (a Table row of kubectl get secrets). It reports
// whether it changed anything.
func (h *handler) kubeValue(v any, o store.Origin) (any, bool, error) {
	switch v := v.(type) {
	case jsontree.Object:
		if says(v, "kind", "Secret") {
			return h.secretObject(v, o)
		}
		if says(v, "kind", "SecretList") {
			return eachMember(v, "items", func(items any) (any, bool, error) {
				if _, ok := items.(jsontree.Array); !ok {
					return h.kubeValue(items, o)
				}
				return eachItem(items, func(item jsontree.Object) (jsontree.Object, bool, error) { return h.secretObject(item, o) })
			})
		}
		v, applied, err := h.appliedIn(v, true, o)
		if err != nil {
			return nil, false, err
		}
		v, changed, err := replaced(v, func(m jsontree.Member) (jsontree.Member, bool, error) {
			if m.Key == "metadata" {
				return m, false, nil // appliedIn
			}
			nv, c, err := h.kubeValue(m.Value, o)
			return jsontree.Member{Key: m.Key, Value: nv}, c, err
		})
		return v, applied || changed, err
	case jsontree.Array:
		return replaced(v, func(it any) (any, bool, error) { return h.kubeValue(it, o) })
	}
	return v, false, nil
}

// appliedIn redacts the last applied configuration in obj's metadata, every
// metadata and annotations member of it, as a Secret's; if onlySecrets,
// only a configuration that names a Secret.
func (h *handler) appliedIn(obj jsontree.Object, onlySecrets bool, o store.Origin) (jsontree.Object, bool, error) {
	return eachMember(obj, "metadata", func(md any) (any, bool, error) {
		m, ok := md.(jsontree.Object)
		if !ok {
			return md, false, nil
		}
		return eachMember(m, "annotations", func(ann any) (any, bool, error) {
			a, ok := ann.(jsontree.Object)
			if !ok {
				return ann, false, nil
			}
			return eachMember(a, lastApplied, func(v any) (any, bool, error) {
				s, ok := v.(string)
				if !ok || s == "" || onlySecrets && !kubeIndicated([]byte(s), false) {
					return v, false, nil
				}
				r, err := h.lastApplied(s, o)
				return r, err == nil, err
			})
		})
	})
}

// secretObject redacts one Secret's data, stringData and last applied
// configuration, every member of each, and reports whether it changed any.
func (h *handler) secretObject(obj jsontree.Object, o store.Origin) (jsontree.Object, bool, error) {
	changed := false
	for _, k := range []string{"data", "stringData"} {
		var c bool
		var err error
		obj, c, err = eachMember(obj, k, func(v any) (any, bool, error) {
			if v == nil {
				return v, false, nil
			}
			m, ok := v.(jsontree.Object)
			if !ok {
				s, err := h.kubeWhole(v, o)
				return s, err == nil, err
			}
			return h.secretValues(m, k == "data", k == "data" && says(obj, "type", helmReleaseType), o)
		})
		if err != nil {
			return nil, false, err
		}
		changed = changed || c
	}
	obj, c, err := h.appliedIn(obj, false, o)
	return obj, changed || c, err
}

// secretValues replaces every value of m by its marker, and reports
// whether any changed. Where the value is
// base64 (data), the store holds the decoded value and the marker goes in
// base64 too, so a client still decodes it and the proxy puts the real
// value back in base64 (deRedactB64); a value that decodes to binary, which
// the store can't hold as text, becomes its marker as is. Where the value
// is plain (stringData), it becomes its marker. A value that isn't a
// string becomes the marker of its JSON. A helm release (helm) is redacted
// inside instead.
func (h *handler) secretValues(m jsontree.Object, b64, helm bool, o store.Origin) (jsontree.Object, bool, error) {
	return replaced(m, func(mem jsontree.Member) (jsontree.Member, bool, error) {
		s, ok := mem.Value.(string)
		if !ok {
			if mem.Value == nil {
				return mem, false, nil
			}
			v, err := h.kubeWhole(mem.Value, o)
			return jsontree.Member{Key: mem.Key, Value: v}, true, err
		}
		if s == "" {
			return mem, false, nil
		}
		value, encoded := s, false
		if b64 {
			value, encoded = textInB64(s)
		}
		if helm && encoded && mem.Key == "release" {
			if v, ok, err := h.helmRelease(value, o); ok || err != nil {
				return jsontree.Member{Key: mem.Key, Value: base64.StdEncoding.EncodeToString([]byte(v))}, v != value, err
			}
		}
		v, err := h.secretValue(mem.Key, value, o)
		if encoded {
			v = base64.StdEncoding.EncodeToString([]byte(v))
		}
		return jsontree.Member{Key: mem.Key, Value: v}, v != s, err
	})
}

// textInB64 returns the text that s holds in base64, and whether it does; s itself if
// not.
func textInB64(s string) (string, bool) {
	if dec, err := base64.StdEncoding.DecodeString(s); err == nil && len(dec) > 0 && utf8.Valid(dec) {
		return string(dec), true
	}
	return s, false
}

// secretValue returns the marker of value, the value of key in a Secret's
// data.
func (h *handler) secretValue(key, value string, o store.Origin) (string, error) {
	// A key that names no secret: its value is hidden here, but not
	// matched elsewhere, where it is an ordinary word. Not a value that
	// holds a marker, nor one that holds a known value (checked for the
	// whole body at once, redactKubeSecrets): unmatched, it would carry
	// what it holds past the matching.
	o.Unmatched = plainSecretKeys[strings.ToLower(key)] && len(standin.FindAll(h.e.cfg.Store, value)) == 0 && !detect.MayHoldB64Marker(value)
	if o.Unmatched {
		h.plainValues = append(h.plainValues, value)
	}
	return h.asKubeSecret(value, o)
}

// kubeWhole redacts a value that isn't a string as one secret: the marker
// of its JSON.
func (h *handler) kubeWhole(v any, o store.Origin) (string, error) {
	enc, err := jsontree.Encode(v)
	if err != nil {
		return "", err
	}
	return h.asKubeSecret(string(enc), o)
}

// learnInner learns what the values of the Secrets in v hold strictly
// inside (the password of a connection string, a key=value pair), matched
// elsewhere, as default redaction would have learned it; the values are
// then hidden whole by the Secret path. It runs before any of them is
// registered, so a value known whole doesn't swallow what it holds, and
// over all of them at once, so a list of Secrets costs one scan. A finding
// that is a whole value changes nothing: the value keeps the type and the
// Unmatched flag the Secret path gives it. Values that can't hold an inner
// finding aren't scanned.
func (h *handler) learnInner(v any, o store.Origin) error {
	var vals []string
	collectSecretValues(v, &vals)
	var b strings.Builder
	var spans [][2]int
	for _, s := range vals {
		if !mayHoldInner(s) {
			continue
		}
		if b.Len() > 0 {
			b.WriteString("\n\n")
		}
		spans = append(spans, [2]int{b.Len(), b.Len() + len(s)})
		b.WriteString(s)
	}
	if len(spans) == 0 {
		return nil
	}
	text := b.String()
	for _, f := range h.e.cfg.Engine.Scan(text, detect.ProfileDefault) {
		for _, sp := range spans {
			if f.Start >= sp[0] && f.End <= sp[1] && (f.Start > sp[0] || f.End < sp[1]) {
				if _, err := h.e.cfg.Engine.RedactAs(text[f.Start:f.End], f.Type, f.Rule, o); err != nil {
					return err
				}
				break
			}
		}
	}
	return nil
}

// collectSecretValues appends the values of every data and stringData map
// in v (data decoded from base64), every value that isn't a string as its
// JSON, and those of every last applied configuration.
func collectSecretValues(v any, out *[]string) {
	switch v := v.(type) {
	case jsontree.Object:
		for _, m := range v {
			switch {
			case m.Key == "data" || m.Key == "stringData":
				if mm, ok := m.Value.(jsontree.Object); ok {
					for _, e := range mm {
						appendSecretValue(e.Value, m.Key == "data", out)
					}
					continue
				}
				appendSecretValue(m.Value, false, out)
			case m.Key == lastApplied:
				if s, ok := m.Value.(string); ok {
					if t, err := jsontree.Parse([]byte(s)); err == nil {
						collectSecretValues(t, out)
					} else {
						*out = append(*out, s)
					}
				}
			default:
				collectSecretValues(m.Value, out)
			}
		}
	case jsontree.Array:
		for _, it := range v {
			collectSecretValues(it, out)
		}
	}
}

func appendSecretValue(v any, b64 bool, out *[]string) {
	switch s := v.(type) {
	case nil:
	case string:
		if b64 {
			s, _ = textInB64(s)
		}
		*out = append(*out, s)
	default:
		if enc, err := jsontree.Encode(v); err == nil {
			*out = append(*out, string(enc))
		}
	}
}

// mayHoldInner reports whether a value can hold a finding strictly inside
// it: one long enough with a separator (=, :, ;, @, /, & , ? or space).
func mayHoldInner(v string) bool {
	return len(v) > 6 && strings.ContainsAny(v, "=:;@/&,? \t\r\n")
}

// lastApplied redacts the data and stringData of the configuration kubectl
// applied, and keeps it JSON, so kubectl can still merge against it. One
// that isn't a JSON object is redacted whole.
func (h *handler) lastApplied(s string, o store.Origin) (string, error) {
	v, err := jsontree.Parse([]byte(s))
	obj, ok := v.(jsontree.Object)
	if err != nil || !ok {
		return h.asKubeSecret(s, o)
	}
	if obj, _, err = h.secretObject(obj, o); err != nil {
		return "", err
	}
	enc, err := jsontree.Encode(obj)
	if err != nil {
		return "", err
	}
	if strings.HasSuffix(s, "\n") {
		enc = append(enc, '\n')
	}
	return string(enc), nil
}
