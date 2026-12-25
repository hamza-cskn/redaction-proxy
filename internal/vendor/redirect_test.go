package vendor

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

// Go sends X-Api-Key and the body along to where a redirect points. Another host gets
// neither, and the agent isn't told where it was.
func TestProxiedRedirect(t *testing.T) {
	for _, code := range []int{301, 302, 303, 307, 308} {
		r := newProxied(t)
		asked := 0
		other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked++ }))
		defer other.Close()
		r.answer = func(w http.ResponseWriter, _ string) {
			w.Header().Set("Location", other.URL+"/v1/messages")
			w.WriteHeader(code)
		}
		req, _ := http.NewRequest(http.MethodPost, r.url+"/v/anthropic/v1/messages", strings.NewReader(`{"messages":[]}`))
		req.Header.Set("X-Api-Key", "sk-ant-api03-"+testkit.Entropy(80, 11))
		resp, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if asked != 0 || resp.StatusCode != http.StatusBadGateway || resp.Header.Get("Location") != "" || r.told("another host") != 1 {
			t.Errorf("%d: the other host was asked %d times; the agent got %d, Location %q; told %d", code, asked, resp.StatusCode, resp.Header.Get("Location"), r.told("another host"))
		}
	}
}

// The same host may answer at another path. What Go doesn't follow goes on without its address.
func TestProxiedRedirectOnTheSameHost(t *testing.T) {
	r := newProxied(t)
	key := "sk-ant-api03-" + testkit.Entropy(80, 11)
	r.answer = func(w http.ResponseWriter, _ string) {
		if r.req.URL.Path != "/v2" {
			w.Header().Set("Location", "/v2")
			w.WriteHeader(http.StatusTemporaryRedirect)
			return
		}
		writeJSON(w, `{"ok":true}`)
	}
	code, out := r.ask(t, "/v/anthropic/v1/messages", `{"messages":[]}`, "X-Api-Key", key)
	if code != 200 || out != `{"ok":true}` || r.got != `{"messages":[]}` || r.req.Header.Get("X-Api-Key") != key {
		t.Errorf("%d %s, the vendor got %s", code, out, r.got)
	}
	r.answer = func(w http.ResponseWriter, _ string) {
		w.Header().Set("Location", "http://other.example.com/")
		w.WriteHeader(http.StatusMultipleChoices)
	}
	req, _ := http.NewRequest(http.MethodPost, r.url+"/v/anthropic/v1/messages", strings.NewReader(`{}`))
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.Header.Get("Location") != "" {
		t.Error("the agent was sent past the proxy")
	}
}
