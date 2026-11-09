package llm

import (
	"encoding/json"
	"testing"
)

// Reproduces the 400 "tools.1.custom.input_schema: JSON schema is invalid"
// from interactive Claude Code: AskUserQuestion's schema has a property named
// "source" with {"type":"string"}, which the proxy mistook for an attachment
// and replaced with a "withheld" text block.
func TestToolSchemaWithSourcePropertyUnchanged(t *testing.T) {
	fa, _, proxy := setup(t, jsonReply(`{"type":"message","content":[]}`))
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"metadata": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"source": map[string]any{"type": "string", "description": "Optional identifier for the source"},
				},
			},
		},
	}
	body, _ := json.Marshal(map[string]any{
		"model": "claude-x", "max_tokens": 10,
		"tools":    []any{map[string]any{"name": "AskUserQuestion", "description": "d", "input_schema": schema}},
		"messages": []any{map[string]any{"role": "user", "content": "hi"}},
	})
	post(t, proxy, "/v1/messages", string(body))
	got := decode(t, fa.last(t).body)
	want, _ := json.Marshal(schema)
	if have, _ := json.Marshal(at(got, "tools", 0, "input_schema")); string(have) != string(want) {
		t.Fatalf("tool schema changed:\n got %s\nwant %s", have, want)
	}
}
