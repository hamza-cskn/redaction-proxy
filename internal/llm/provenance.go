package llm

import (
	"crypto/sha256"
	"encoding/binary"

	"redactproxy/internal/jsontree"
)

// Provenance of signed and opaque content (D-81). Thinking blocks and
// encrypted server-tool content come from Anthropic and must go back
// unmodified. A request is written in the sandbox, though, so a block's type
// proves nothing: only content the proxy itself relayed from Anthropic goes
// back unscanned. Everything else is scanned like any other text.

// opaqueKeys are encrypted fields of server-tool results and citations.
var opaqueKeys = map[string]bool{"encrypted_content": true, "encrypted_index": true}

// relayGroup is a set of members of one object that pass unscanned together,
// identified by the hash of their values.
type relayGroup struct {
	keys []string
	hash [32]byte
}

// relayGroups returns the signed or opaque member groups of obj. A thinking
// block's text and signature form one group, so a genuine signature can't
// carry a different text.
func relayGroups(obj jsontree.Object) []relayGroup {
	var out []relayGroup
	switch obj.String("type") {
	case "thinking":
		th, ok1 := stringMember(obj, "thinking")
		sig, ok2 := stringMember(obj, "signature")
		if ok1 && ok2 {
			out = append(out, relayGroup{[]string{"thinking", "signature"}, thinkingHash(th, sig)})
		}
	case "redacted_thinking":
		if d, ok := stringMember(obj, "data"); ok {
			out = append(out, relayGroup{[]string{"data"}, relayHash("redacted_thinking", d)})
		}
	}
	for _, m := range obj {
		if s, ok := m.Value.(string); ok && opaqueKeys[m.Key] {
			out = append(out, relayGroup{[]string{m.Key}, relayHash(m.Key, s)})
		}
	}
	return out
}

func thinkingHash(thinking, signature string) [32]byte {
	return relayHash("thinking", thinking, signature)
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

func stringMember(obj jsontree.Object, key string) (string, bool) {
	v, ok := obj.Get(key)
	s, isStr := v.(string)
	return s, ok && isStr
}

// unscanned returns the members of obj that pass unscanned. On a response
// every signed or opaque group passes and is recorded as relayed; on a
// request only groups the proxy relayed pass.
func (w *walker) unscanned(obj jsontree.Object) map[string]bool {
	var pass map[string]bool
	for _, g := range relayGroups(obj) {
		if w.fromAnthropic {
			w.h.store.AddRelayed(g.hash)
		} else if !w.h.store.Relayed(g.hash) {
			continue
		}
		if pass == nil {
			pass = map[string]bool{}
		}
		for _, k := range g.keys {
			pass[k] = true
		}
	}
	return pass
}
