package vendor

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"strings"

	"redactproxy/internal/jsontree"
	"redactproxy/internal/store"
)

// Provenance of signed and opaque content. Thinking blocks and
// encrypted server-tool content come from Anthropic and must go back
// unmodified: masking a known value the model wrote in its thinking breaks
// the signature, and the vendor refuses every later turn. A request is
// written in the sandbox, though, so a block's type proves nothing: only
// content the face itself passed on from Anthropic goes back unmasked, and
// only byte for byte. Everything else is masked like any other text.

// relaysProvenance: the vendors whose signed content is tracked.
func relaysProvenance(id string) bool { return id == "anthropic" || id == "claude-agent" }

// opaqueKeys are encrypted fields of server-tool results and citations.
var opaqueKeys = map[string]bool{"encrypted_content": true, "encrypted_index": true}

// relayGroup is a set of members of one object (their indices) that pass
// together, identified by the hash of their values.
type relayGroup struct {
	members []int
	hash    [32]byte
}

// relayGroups returns the signed or opaque member groups of obj. A thinking
// block's text and signature form one group, so a genuine signature can't
// carry a different text.
func relayGroups(obj jsontree.Object) []relayGroup {
	var out []relayGroup
	switch obj.String("type") {
	case "thinking":
		i, th := stringMember(obj, "thinking")
		j, sig := stringMember(obj, "signature")
		if i >= 0 && j >= 0 {
			out = append(out, relayGroup{[]int{i, j}, relayHash("thinking", th, sig)})
		}
	case "redacted_thinking":
		if i, d := stringMember(obj, "data"); i >= 0 {
			out = append(out, relayGroup{[]int{i}, relayHash("redacted_thinking", d)})
		}
	}
	for i, m := range obj {
		if s, ok := m.Value.(string); ok && opaqueKeys[m.Key] {
			out = append(out, relayGroup{[]int{i}, relayHash(m.Key, s)})
		}
	}
	return out
}

// relayHash hashes kind and parts, each length-prefixed so no two inputs
// collide by shifting bytes between parts.
func relayHash(kind string, parts ...string) [32]byte {
	h := sha256.New()
	for _, p := range append([]string{kind}, parts...) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(p)))
		h.Write(n[:])
		h.Write([]byte(p))
	}
	return [32]byte(h.Sum(nil))
}

// stringMember returns the index and value of the first member named key,
// or -1 if there is none or it is no string.
func stringMember(obj jsontree.Object, key string) (int, string) {
	for i, m := range obj {
		if m.Key == key {
			if s, ok := m.Value.(string); ok {
				return i, s
			}
			return -1, ""
		}
	}
	return -1, ""
}

// eachObject calls fn for every object in v, nested ones included.
func eachObject(v any, fn func(jsontree.Object)) {
	switch x := v.(type) {
	case jsontree.Object:
		fn(x)
		for _, m := range x {
			eachObject(m.Value, fn)
		}
	case jsontree.Array:
		for _, e := range x {
			eachObject(e, fn)
		}
	}
}

// relayedMembers returns the members in v of the groups that the face relayed.
func relayedMembers(v any, st *store.Store) map[*jsontree.Member]bool {
	pass := map[*jsontree.Member]bool{}
	eachObject(v, func(o jsontree.Object) {
		for _, g := range relayGroups(o) {
			if st.Relayed(g.hash) {
				for _, i := range g.members {
					pass[&o[i]] = true
				}
			}
		}
	})
	return pass
}

// maskRelayed masks a request's keys, strings and numbers but the members
// of groups the face relayed. ok is false for a body that isn't JSON or
// holds no relayed group: the caller masks it whole, as for any vendor.
func maskRelayed(body []byte, st *store.Store, mask func(string) string) (out []byte, ok bool) {
	v, err := jsontree.Parse(body)
	if err != nil {
		return nil, false
	}
	pass := relayedMembers(v, st)
	if len(pass) == 0 {
		return nil, false
	}
	changed := false
	m := func(s string) string {
		out := mask(s)
		changed = changed || out != s
		return out
	}
	var walk func(v any) any
	walk = func(v any) any {
		switch x := v.(type) {
		case jsontree.Object:
			for i := range x {
				if !pass[&x[i]] {
					x[i].Key, x[i].Value = m(x[i].Key), walk(x[i].Value)
				}
			}
		case jsontree.Array:
			for i := range x {
				x[i] = walk(x[i])
			}
		case string:
			return m(x)
		case json.Number:
			if s := m(string(x)); s != string(x) {
				return s // a known number goes as its marker, a string
			}
		}
		return v
	}
	v = walk(v)
	if !changed {
		return body, true
	}
	if out, err = jsontree.Encode(v); err != nil {
		return nil, false
	}
	return out, true
}

// observer records the signed and opaque groups of a successful answer as
// relayed. It sees each chunk before the client does, so a group is
// recorded before the client can send it back, and it changes nothing. An
// answer it can't read (too large, an unknown encoding) records nothing:
// its groups are masked when they come back.
type observer struct {
	st       *store.Store
	sse      bool   // a stream, read event by event as it comes
	enc      string // Content-Encoding; a compressed answer is read whole
	length   int64  // the body's length, or -1
	max, n   int64
	buf      []byte // the compressed or JSON body, or a stream's partial line
	data     []string
	thinking map[string]*[2]strings.Builder // index → thinking text, signature
	done     bool
}

func newObserver(st *store.Store, resp *http.Response, max int64) *observer {
	enc := strings.ToLower(resp.Header.Get("Content-Encoding"))
	if enc == "identity" {
		enc = ""
	}
	return &observer{st: st, sse: isStream(resp), enc: enc,
		length: resp.ContentLength, max: max, thinking: map[string]*[2]strings.Builder{}}
}

func (o *observer) write(p []byte) {
	if o.done {
		return
	}
	if o.n += int64(len(p)); o.n > o.max {
		o.done, o.buf, o.thinking = true, nil, nil
		return
	}
	if o.sse && o.enc == "" {
		o.lines(p)
		return
	}
	o.buf = append(o.buf, p...)
	if o.n == o.length {
		o.finish()
	}
}

// finish reads a whole body; it runs at its last byte, or at EOF.
func (o *observer) finish() {
	if o.done {
		return
	}
	o.done = true
	if o.sse && o.enc == "" {
		o.lines([]byte("\n\n"))
		return
	}
	body, err := readLimited(bytes.NewReader(o.buf), o.enc, o.max)
	o.buf = nil
	if err != nil {
		return
	}
	if o.sse {
		o.lines(append(body, "\n\n"...))
		return
	}
	if v, err := jsontree.Parse(body); err == nil {
		if msg, ok := v.(jsontree.Object); ok {
			for _, b := range objects(msg, "content") {
				o.block(b)
			}
		}
	}
}

// block records the groups of a content block, of the blocks in its
// content (a server tool's results) and of its citations: the places
// Anthropic puts signed and opaque content. Never a tool's input: the
// model writes it, a thinking block or an encrypted field in it included.
func (o *observer) block(b jsontree.Object) {
	o.record(b)
	for _, key := range []string{"content", "citations"} {
		for _, e := range objects(b, key) {
			o.record(e)
		}
	}
}

// objects returns the objects in obj's array member key.
func objects(obj jsontree.Object, key string) []jsontree.Object {
	v, _ := obj.Get(key)
	arr, _ := v.(jsontree.Array)
	var out []jsontree.Object
	for _, e := range arr {
		if eo, ok := e.(jsontree.Object); ok {
			out = append(out, eo)
		}
	}
	return out
}

func (o *observer) record(obj jsontree.Object) {
	for _, g := range relayGroups(obj) {
		o.st.AddRelayed(g.hash)
	}
}

func (o *observer) lines(p []byte) {
	o.buf = append(o.buf, p...)
	for {
		i := bytes.IndexByte(o.buf, '\n')
		if i < 0 {
			return
		}
		line := strings.TrimSuffix(string(o.buf[:i]), "\r")
		o.buf = o.buf[i+1:]
		if line == "" && o.data != nil {
			o.event(strings.Join(o.data, "\n"))
			o.data = nil
		} else if d, ok := strings.CutPrefix(line, "data:"); ok {
			o.data = append(o.data, strings.TrimPrefix(d, " "))
		}
	}
}

// event reads one event of a stream. A thinking block comes in deltas: its
// text and signature are put together and recorded at its end.
func (o *observer) event(data string) {
	v, err := jsontree.Parse([]byte(data))
	ev, _ := v.(jsontree.Object)
	if err != nil || ev == nil {
		return
	}
	idx, _ := ev.Get("index")
	key, _ := idx.(json.Number)
	switch ev.String("type") {
	case "content_block_start":
		cb := ev.Object("content_block")
		if cb.String("type") == "thinking" {
			tb := &[2]strings.Builder{}
			tb[0].WriteString(cb.String("thinking"))
			tb[1].WriteString(cb.String("signature"))
			o.thinking[string(key)] = tb
			return
		}
		o.block(cb)
	case "content_block_delta":
		d := ev.Object("delta")
		if tb := o.thinking[string(key)]; tb != nil {
			switch d.String("type") {
			case "thinking_delta":
				tb[0].WriteString(d.String("thinking"))
			case "signature_delta":
				tb[1].WriteString(d.String("signature"))
			}
			return
		}
		if d.String("type") == "citations_delta" {
			o.record(d.Object("citation"))
		}
	case "content_block_stop":
		if tb := o.thinking[string(key)]; tb != nil {
			o.st.AddRelayed(relayHash("thinking", tb[0].String(), tb[1].String()))
			delete(o.thinking, string(key))
		}
	}
}
