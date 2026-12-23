package vendor

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A model that can't be reached, and a key its maker doesn't take, are said
// on the console, once: OpenCode shows no more than that it failed. The
// agent is told the reason in the answer. The key is in neither.
func TestVendorTroubleIsTold(t *testing.T) {
	r := newRig(t)
	gone := httptest.NewServer(nil)
	at := strings.TrimPrefix(gone.URL, "http://")
	gone.Close()
	r.respond = func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		io.WriteString(w, `{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"}}`)
	}
	ask := func(status int) string {
		t.Helper()
		var got string
		for range 3 {
			resp := r.post(t, "/v/anthropic/v1/messages", r.h.Marker("anthropic"), `{"messages":[]}`)
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if got = string(b); resp.StatusCode != status {
				t.Fatalf("status %d, want %d: %s", resp.StatusCode, status, got)
			}
		}
		return got
	}
	ask(http.StatusUnauthorized)
	r.h.vendors["anthropic"].upstream.Host = at
	if got := ask(http.StatusBadGateway); !strings.Contains(got, "redaction proxy: can't reach "+at+": the connection is refused") {
		t.Errorf("the agent is told: %s", got)
	}
	es := r.bus.Recent(0)
	if len(es) != 2 {
		t.Fatalf("%d lines, want 2: %+v", len(es), es)
	}
	if e := es[0]; e.Kind != "the model's maker doesn't take your key (401)" || !strings.Contains(e.Detail, "redactproxy key forget") || e.Dest == "" {
		t.Errorf("a bad key: %+v", e)
	}
	if e := es[1]; e.Kind != "the model can't be reached: the connection is refused" || e.Dest != at {
		t.Errorf("no way to the model: %+v", e)
	}
}
