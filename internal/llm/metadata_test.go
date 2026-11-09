package llm

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/detect"
	"redactproxy/internal/jsontree"
	"redactproxy/internal/store"
)

func TestClaudeCodeMetadata(t *testing.T) {
	ok := `{"device_id":"fd81e9fd018062016c3c7f912e9706d3e4acc5ec558e6a50ee0175c86eed17fb","account_uuid":"20b460aa-0dfe-4270-88fa-17f013af0fca","session_id":"b1a2c3d4-0000-4000-8000-123456789abc"}`
	cases := []struct {
		v    any
		want bool
	}{
		{jsontree.Object{{Key: "user_id", Value: ok}}, true},
		{jsontree.Object{{Key: "user_id", Value: `{"device_id":"x","session_id":"ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789"}`}}, false},
		{jsontree.Object{{Key: "user_id", Value: ok}, {Key: "extra", Value: "x"}}, false},
		{"user_id", false},
	}
	for i, c := range cases {
		if got := claudeCodeMetadata(c.v); got != c.want {
			t.Errorf("case %d: got %v, want %v", i, got, c.want)
		}
	}
}

// Reproduces the 400 seen with Claude Code: the proxy redacted the session ID
// inside metadata.user_id. The API needs that field exactly as sent.
func TestClaudeCodeMetadataReachesUpstreamUnchanged(t *testing.T) {
	fa, _, proxy := setup(t, jsonReply(`{"type":"message","content":[]}`))
	userID := `{"device_id":"fd81e9fd018062016c3c7f912e9706d3e4acc5ec558e6a50ee0175c86eed17fb","account_uuid":"20b460aa-0dfe-4270-88fa-17f013af0fca","session_id":"b1a2c3d4-0000-4000-8000-123456789abc"}`
	body, _ := json.Marshal(map[string]any{
		"model": "claude-x", "max_tokens": 10,
		"metadata": map[string]any{"user_id": userID},
		"messages": []any{map[string]any{"role": "user", "content": "hi"}},
	})
	post(t, proxy, "/v1/messages", string(body))
	got := decode(t, fa.last(t).body)
	if s := at(got, "metadata", "user_id"); s != userID {
		t.Fatalf("metadata.user_id changed:\n got %v\nwant %s", s, userID)
	}
}

// A secret smuggled in metadata is still redacted.
func TestForgedMetadataIsScanned(t *testing.T) {
	fa, _, proxy := setup(t, jsonReply(`{"type":"message","content":[]}`))
	body, _ := json.Marshal(map[string]any{
		"model": "claude-x", "max_tokens": 10,
		"metadata": map[string]any{"user_id": `{"session_id":"` + ghToken + `"}`},
		"messages": []any{map[string]any{"role": "user", "content": "hi"}},
	})
	post(t, proxy, "/v1/messages", string(body))
	if strings.Contains(string(fa.last(t).body), ghToken) {
		t.Fatal("token in forged metadata reached upstream")
	}
}

// Upstream errors are logged with status and redacted body.
func TestUpstreamErrorIsLogged(t *testing.T) {
	var logs bytes.Buffer
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(400)
		io.WriteString(w, `{"type":"error","error":{"type":"invalid_request_error","message":"bad metadata near `+ghToken+`"}}`)
	}))
	t.Cleanup(up.Close)
	st, err := store.Open(filepath.Join(t.TempDir(), "s.bin"), bytes.Repeat([]byte{5}, 32), "c1")
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(up.URL)
	h := New(Config{Upstream: u, APIKey: realKey, Client: up.Client(),
		Log: slog.New(slog.NewTextHandler(&logs, nil)), DumpLimit: 5}, detect.New(st, detect.Config{}), st)
	proxy := httptest.NewServer(h)
	t.Cleanup(proxy.Close)
	post(t, proxy, "/v1/messages", `{"model":"x","max_tokens":1,"messages":[{"role":"user","content":"hi"}]}`)
	l := logs.String()
	if !strings.Contains(l, "upstream error") || !strings.Contains(l, "status=400") || !strings.Contains(l, "invalid_request_error") {
		t.Fatalf("error not logged: %s", l)
	}
	if strings.Contains(l, ghToken) {
		t.Fatal("log holds a real value")
	}
}
