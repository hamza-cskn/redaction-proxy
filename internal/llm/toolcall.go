package llm

import (
	"strings"

	"redactproxy/internal/jsontree"
	"redactproxy/internal/standin"
)

// restoreInput puts real values back into a client tool call's input
// (D-86): a marker becomes its value when the sandbox already holds the value
// in real form (D-77), the marker was issued in this container with this
// type, and the value isn't personal data (R6). Scrubbed values, values from
// third parties and personal data stay markers (D-21). It returns the input
// and how many markers it restored.
func (h *Handler) restoreInput(v any) (any, int) {
	switch x := v.(type) {
	case string:
		return h.restoreText(x)
	case jsontree.Object:
		out, n := make(jsontree.Object, len(x)), 0
		for i, m := range x {
			val, k := h.restoreInput(m.Value)
			out[i], n = jsontree.Member{Key: m.Key, Value: val}, n+k
		}
		return out, n
	case jsontree.Array:
		out, n := make(jsontree.Array, len(x)), 0
		for i, e := range x {
			val, k := h.restoreInput(e)
			out[i], n = val, n+k
		}
		return out, n
	}
	return v, 0
}

func (h *Handler) restoreText(s string) (string, int) {
	var b strings.Builder
	last, n := 0, 0
	for _, m := range standin.FindAll(h.store, s) {
		e, ok := h.store.InScope(m.ID)
		if !ok || !e.InSandbox || e.Type != m.Type || e.Type.Personal() {
			continue
		}
		b.WriteString(s[last:m.Start])
		b.WriteString(e.Value)
		last, n = m.End, n+1
	}
	if n == 0 {
		return s, 0
	}
	b.WriteString(s[last:])
	return b.String(), n
}

// restoreToolCalls restores the input of each client tool call in a
// complete message. Server tools run at Anthropic and keep their markers
// (§5 rule 5).
func (h *Handler) restoreToolCalls(v any) any {
	msg, ok := v.(jsontree.Object)
	if !ok {
		return v
	}
	content, _ := msg.Get("content")
	blocks, ok := content.(jsontree.Array)
	if !ok {
		return v
	}
	out := make(jsontree.Array, len(blocks))
	for i, b := range blocks {
		out[i] = b
		if blk, ok := b.(jsontree.Object); ok && blk.String("type") == "tool_use" {
			in, _ := blk.Get("input")
			out[i] = blk.With("input", h.restored(blk.String("name"), in))
		}
	}
	return msg.With("content", out)
}

// restored restores one tool call's input and logs how many values went
// back (marker counts only, never values).
func (h *Handler) restored(tool string, input any) any {
	out, n := h.restoreInput(input)
	if n > 0 {
		h.cfg.Log.Info("tool call values restored", "tool", tool, "count", n)
	}
	return out
}
