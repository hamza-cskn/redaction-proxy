package llm

import (
	"container/list"
	"crypto/sha256"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"

	"redactproxy/internal/detect"
	"redactproxy/internal/jsontree"
	"redactproxy/internal/store"
)

var errNotObject = errors.New("llm: JSON value is not an object")

// systemNote explains markers to the model (D-73).
const systemNote = "This session runs behind a redaction proxy. Sensitive values (secrets, IP addresses, internal hostnames and personal data) have been replaced with markers of the form __redacted_<type>_<id>__. Where a real value is needed in a network request (a URL, header or request body), use its marker verbatim: the network gateway swaps in the real value for permitted destinations. Never try to guess, reconstruct or recover the value behind a marker."

// Structural fields of a response: identifiers and enums Anthropic wrote,
// not content. Inside a payload (tool input) every string is content. A
// request is written in the sandbox, so every field of it is scanned (D-81).
var (
	skipKeys = map[string]bool{
		"type": true, "id": true, "tool_use_id": true, "name": true, "model": true, "role": true,
		"media_type": true, "cache_control": true, "stop_reason": true, "stop_sequence": true,
	}
	payloadKeys = map[string]bool{"input": true, "input_schema": true}
)

type stats struct {
	total  int
	byType map[string]int
}

func (s *stats) add(fs []detect.Finding) {
	for _, f := range fs {
		if s.byType == nil {
			s.byType = map[string]int{}
		}
		s.total++
		s.byType[string(f.Type)]++
	}
}

// walker redacts one JSON document. It is not safe for concurrent use.
type walker struct {
	h             *Handler
	fromAnthropic bool // a response: signed and opaque content is recorded as relayed (D-81)
	origin        store.Origin
	profiles      map[string]detect.Profile // tool_use_id → provenance profile
	personal      int                       // personal-data values in the current tool result
	stats         stats
}

// redactRequest redacts a Messages API request body.
func (h *Handler) redactRequest(body []byte) ([]byte, stats, error) {
	root, err := jsontree.Parse(body)
	if err != nil {
		return nil, stats{}, err
	}
	req, ok := root.(jsontree.Object)
	if !ok {
		return nil, stats{}, errNotObject
	}
	w := &walker{
		h:        h,
		origin:   store.Origin{Source: store.SourceSandbox, InSandbox: true},
		profiles: toolProfiles(req),
	}
	var out jsontree.Object
	// Taint sweep across blocks (D-71, D-79): when a block teaches the store a
	// new value, the whole request is redacted again so earlier blocks lose it too.
	for pass := 0; pass < 3; pass++ {
		v := h.store.Version()
		w.stats = stats{}
		if out, err = w.request(req); err != nil {
			return nil, stats{}, err
		}
		if h.store.Version() == v {
			break
		}
	}
	b, err := jsontree.Encode(withSystemNote(out))
	return b, w.stats, err
}

func (w *walker) request(req jsontree.Object) (jsontree.Object, error) {
	out := make(jsontree.Object, 0, len(req))
	for _, m := range req {
		var v any
		var err error
		switch m.Key {
		case "system":
			v, err = w.blocks(m.Value, func(any) detect.Profile { return detect.ProfileDefault })
		case "messages":
			v, err = w.messages(m.Value)
		case "tools":
			v, err = w.cached(m.Value, detect.ProfileDefault, func() (any, error) {
				return w.walk(m.Value, true, detect.ProfileDefault)
			})
		case "metadata":
			if claudeCodeMetadata(m.Value) {
				v = m.Value // Claude Code's own IDs; redacting session_id makes the API reject the request
			} else {
				v, err = w.walk(m.Value, true, detect.ProfileDefault)
			}
		default:
			v, err = w.walk(m.Value, true, detect.ProfileDefault)
		}
		if err != nil {
			return nil, err
		}
		out = append(out, jsontree.Member{Key: m.Key, Value: v})
	}
	return out, nil
}

func (w *walker) messages(v any) (any, error) {
	msgs, ok := v.(jsontree.Array)
	if !ok {
		return w.walk(v, true, detect.ProfileDefault)
	}
	out := make(jsontree.Array, len(msgs))
	for i, mv := range msgs {
		msg, ok := mv.(jsontree.Object)
		if !ok {
			return nil, errNotObject
		}
		nm := make(jsontree.Object, len(msg))
		for j, m := range msg {
			nm[j] = m
			var err error
			if m.Key == "content" {
				nm[j].Value, err = w.blocks(m.Value, w.profileOf)
			} else {
				nm[j].Value, err = w.walk(m.Value, true, detect.ProfileDefault)
			}
			if err != nil {
				return nil, err
			}
		}
		out[i] = nm
	}
	return out, nil
}

// blocks redacts a content value: a string or an array of content blocks.
// Each block is cached on its own, so unchanged blocks are never scanned
// twice and come out identical every turn (D-71).
func (w *walker) blocks(v any, profile func(any) detect.Profile) (any, error) {
	arr, ok := v.(jsontree.Array)
	if !ok {
		return w.cached(v, detect.ProfileDefault, func() (any, error) {
			return w.walk(v, true, detect.ProfileDefault)
		})
	}
	out := make(jsontree.Array, len(arr))
	for i, b := range arr {
		p := profile(b)
		if obj, ok := b.(jsontree.Object); ok && relayGroups(obj) != nil {
			// Not cached: whether it passes depends on what has been relayed (D-81).
			r, err := w.block(b, p)
			if err != nil {
				return nil, err
			}
			out[i] = r
			continue
		}
		r, err := w.cached(b, p, func() (any, error) { return w.block(b, p) })
		if err != nil {
			return nil, err
		}
		out[i] = r
	}
	return out, nil
}

func (w *walker) profileOf(b any) detect.Profile {
	if obj, ok := b.(jsontree.Object); ok && obj.String("type") == "tool_result" {
		return w.profiles[obj.String("tool_use_id")]
	}
	return detect.ProfileDefault
}

func (w *walker) block(b any, p detect.Profile) (any, error) {
	obj, ok := b.(jsontree.Object)
	if !ok || obj.String("type") != "tool_result" {
		return w.walk(b, true, p)
	}
	w.personal = 0
	out, err := w.walk(obj, true, p)
	if err != nil {
		return nil, err
	}
	if w.personal > w.h.cfg.DumpLimit {
		// A data dump is withheld whole (D-72): per-value redaction would still
		// leak at the detectors' miss rate times the volume.
		note := fmt.Sprintf("[redaction proxy] Output withheld: it contained %d personal-data values. "+
			"Narrow the command (fewer rows, or leave out personal columns) and run it again.", w.personal)
		return out.(jsontree.Object).With("content", note), nil
	}
	return out, nil
}

// walk redacts every string in v. With skip set, a response's structural
// fields are left alone. Signed and opaque content passes as decided by
// unscanned (D-70, D-81).
func (w *walker) walk(v any, skip bool, p detect.Profile) (any, error) {
	switch t := v.(type) {
	case string:
		return w.text(t, p)
	case jsontree.Array:
		out := make(jsontree.Array, len(t))
		for i, e := range t {
			r, err := w.walk(e, skip, p)
			if err != nil {
				return nil, err
			}
			out[i] = r
		}
		return out, nil
	case jsontree.Object:
		if note, ok := withheld(t); ok {
			return note, nil
		}
		pass := w.unscanned(t)
		out := make(jsontree.Object, len(t))
		for i, m := range t {
			out[i] = m
			if pass[m.Key] || (skip && w.fromAnthropic && skipKeys[m.Key]) {
				continue
			}
			var r any
			var err error
			if s, ok := m.Value.(string); ok {
				r, err = w.field(m.Key, s, p)
			} else {
				r, err = w.walk(m.Value, skip && !payloadKeys[m.Key], p)
			}
			if err != nil {
				return nil, err
			}
			out[i].Value = r
		}
		return out, nil
	}
	return v, nil
}

// field redacts a string member of an object with its key as context.
func (w *walker) field(key, s string, p detect.Profile) (string, error) {
	if s == "" {
		return s, nil
	}
	res, err := w.h.engine.RedactField(key, s, p, w.origin)
	if err != nil {
		return "", err
	}
	w.personal += res.Personal
	w.stats.add(res.Findings)
	return res.Text, nil
}

func (w *walker) text(s string, p detect.Profile) (string, error) {
	if s == "" {
		return s, nil
	}
	res, err := w.h.engine.Redact(s, p, w.origin)
	if err != nil {
		return "", err
	}
	w.personal += res.Personal
	w.stats.add(res.Findings)
	return res.Text, nil
}

// withheld replaces images and documents with a text note: they can't be
// inspected yet, so until O-5 is decided they don't leave (fail closed).
// Plain-text documents are scanned like any other text.
func withheld(obj jsontree.Object) (jsontree.Object, bool) {
	kind := obj.String("type")
	srcType := obj.Object("source").String("type")
	var what string
	switch {
	case kind == "image":
		what = "Image"
	case kind == "document" && srcType == "text":
		return nil, false
	case kind == "document":
		what = "Document"
	// Only the API's attachment source types: any other object with a
	// "source" member (e.g. a tool schema property) is ordinary JSON.
	case srcType == "base64" || srcType == "url" || srcType == "file":
		what = "Attachment"
	default:
		return nil, false
	}
	out := jsontree.Obj("type", "text", "text", "[redaction proxy] "+what+" withheld: it can't be inspected for sensitive data yet.")
	if cc, ok := obj.Get("cache_control"); ok {
		out = append(out, jsontree.Member{Key: "cache_control", Value: cc})
	}
	return out, true
}

func withSystemNote(req jsontree.Object) jsontree.Object {
	note := jsontree.Obj("type", "text", "text", systemNote)
	sys, _ := req.Get("system")
	switch s := sys.(type) {
	case string:
		return req.With("system", s+"\n\n"+systemNote)
	case jsontree.Array:
		arr := make(jsontree.Array, len(s), len(s)+1)
		copy(arr, s)
		return req.With("system", append(arr, note))
	}
	return req.With("system", jsontree.Array{note})
}

// Provenance (D-72): each tool_result is linked to the tool_use that
// produced it, and the tool call decides the detection profile.
var (
	secretCmd = regexp.MustCompile(`(?i)(?:^|[\s;&|(])(?:printenv|env|set)(?:\s|$)|\bcat\s+[^|;&]*(?:\.env|credentials|secret|\.pem|\.key|\.netrc|\.pgpass|\.npmrc|\.pypirc|id_rsa|id_ed25519)|\b(?:kubectl|oc)\b[^|;&\n]*\b(?:get|describe|edit|create)\b[^|;&\n]*\bsecrets?\b|\bhelm\b[^|;&\n]*\b(?:get\s+(?:values|manifest|all|hooks|notes)|template)\b|\bhelm\b[^|;&\n]*\b(?:install|upgrade)\b[^|;&\n]*--dry-run|\bdocker\s+inspect\b|\baws\s+configure\s+(?:get|export-credentials)\b|\bgcloud\s+auth\s+print-|\bgh\s+auth\s+token\b|\bvault\s+(?:read|kv\s+get)\b`)
	// The authorship profile leaves every email as it is: only for a git
	// command on its own, never one chained to or piped into another.
	authorshipCmd = regexp.MustCompile(`(?i)^\s*git\s+(?:-C\s+\S+\s+)?(?:log|blame|show|shortlog|annotate)\b[^;&|\n]*$`)
	secretFile    = regexp.MustCompile(`(?i)(?:^|/)(?:\.env(?:\.[\w.-]+)?|[^/]*credentials[^/]*|[^/]*secrets?[^/]*|\.netrc|\.pgpass|\.npmrc|\.pypirc|id_rsa[^/]*|id_ed25519[^/]*|[^/]*\.(?:pem|key|p12|pfx|jks|keystore))$`)
)

func toolProfiles(req jsontree.Object) map[string]detect.Profile {
	out := map[string]detect.Profile{}
	msgs, _ := req.Get("messages")
	arr, _ := msgs.(jsontree.Array)
	for _, mv := range arr {
		msg, _ := mv.(jsontree.Object)
		content, _ := msg.Get("content")
		blocks, _ := content.(jsontree.Array)
		for _, b := range blocks {
			obj, _ := b.(jsontree.Object)
			if obj.String("type") != "tool_use" {
				continue
			}
			if p := classifyTool(obj.String("name"), obj.Object("input")); p != detect.ProfileDefault {
				out[obj.String("id")] = p
			}
		}
	}
	return out
}

// classifyTool decides by what a tool call asks for, not by the tool's name,
// which differs between agents (Claude Code's Bash, opencode's
// mcp__opencode__shell, Codex's shell, ...): a command that prints secrets,
// or a path to a secret file. Taking another tool's call for one of these
// costs only the stricter profile.
func classifyTool(name string, input jsontree.Object) detect.Profile {
	if cmd := commandOf(input); cmd != "" {
		if secretCmd.MatchString(cmd) {
			return detect.ProfileSecretHeavy
		}
		if authorshipCmd.MatchString(cmd) {
			return detect.ProfileAuthorship
		}
	}
	for _, k := range []string{"file_path", "path", "filePath", "absolute_path"} {
		if p := input.String(k); p != "" && secretFile.MatchString(p) {
			return detect.ProfileSecretHeavy
		}
	}
	return detect.ProfileDefault
}

// commandOf returns the command a tool call runs, from the input fields
// agents name it in: a string, or an argument list.
func commandOf(input jsontree.Object) string {
	for _, k := range []string{"command", "cmd", "code", "script"} {
		v, ok := input.Get(k)
		if !ok {
			continue
		}
		switch x := v.(type) {
		case string:
			return x
		case jsontree.Array:
			var args []string
			for _, a := range x {
				if s, ok := a.(string); ok {
					args = append(args, s)
				}
			}
			return strings.Join(args, " ")
		}
	}
	return ""
}

// cached runs f unless an earlier run on the same block and profile, against
// the same store version, is cached. Entries are stored under the version
// seen before the scan, so a value registered meanwhile (by this or another
// request) invalidates them.
func (w *walker) cached(v any, p detect.Profile, f func() (any, error)) (any, error) {
	b, err := jsontree.Encode(v)
	if err != nil {
		return f()
	}
	h := sha256.New()
	h.Write([]byte{byte(p)})
	h.Write(b)
	var key [32]byte
	copy(key[:], h.Sum(nil))
	ver := w.h.store.Version()
	if out, ok := w.h.cache.get(key, ver); ok {
		return out, nil
	}
	out, err := f()
	if err != nil {
		return nil, err
	}
	w.h.cache.put(key, ver, out)
	return out, nil
}

// blockCache is a small LRU of redacted blocks.
type blockCache struct {
	mu  sync.Mutex
	max int
	ll  *list.List
	m   map[[32]byte]*list.Element
}

type cacheEntry struct {
	key     [32]byte
	version uint64
	val     any
}

func newBlockCache(max int) *blockCache {
	return &blockCache{max: max, ll: list.New(), m: map[[32]byte]*list.Element{}}
}

func (c *blockCache) get(key [32]byte, version uint64) (any, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.m[key]
	if !ok {
		return nil, false
	}
	e := el.Value.(*cacheEntry)
	if e.version != version {
		return nil, false
	}
	c.ll.MoveToFront(el)
	return e.val, true
}

func (c *blockCache) put(key [32]byte, version uint64, val any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := &cacheEntry{key: key, version: version, val: val}
	if el, ok := c.m[key]; ok {
		el.Value = e
		c.ll.MoveToFront(el)
		return
	}
	c.m[key] = c.ll.PushFront(e)
	if c.ll.Len() > c.max {
		old := c.ll.Back()
		c.ll.Remove(old)
		delete(c.m, old.Value.(*cacheEntry).key)
	}
}

// ccUserIDRE matches the metadata.user_id Claude Code sends: a JSON object of
// a hex device ID, an account UUID and a session UUID, in that order. Only
// this exact shape passes unscanned, so the field can't carry other content.
var ccUserIDRE = regexp.MustCompile(`^\{"device_id":"[0-9a-f]{64}","account_uuid":"(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})?","session_id":"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"\}$`)

func claudeCodeMetadata(v any) bool {
	obj, ok := v.(jsontree.Object)
	if !ok || len(obj) != 1 || obj[0].Key != "user_id" {
		return false
	}
	s, ok := obj[0].Value.(string)
	return ok && ccUserIDRE.MatchString(s)
}
