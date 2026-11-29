package egress

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

// An issued JWT goes unasked, as a credential, to the host its audience
// names and to no other: not to a host under it either.
func TestIssuedJWTBoundToAudience(t *testing.T) {
	w := strictKubeWorld(t, nil)
	sig := strings.Repeat("s1g-", 40)
	jwts := map[string]string{}
	for name, aud := range map[string]string{"url": `"https://api.test/"`, "list": `["https://vault.test","00000003-0000-0000-c000-000000000000"]`, "id": `"api://4f2a"`, "word": `"test"`} {
		jwts[name] = testkit.JWT(`{"alg":"RS256","typ":"JWT","kid":"`+name+`"}`, `{"aud":`+aud+`,"exp":1900000000}`, sig)
	}
	up := w.serve(true, func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "application/json")
		if name := r.URL.Query().Get("issue"); name != "" {
			io.WriteString(rw, `{"access_token":"`+jwts[name]+`"}`)
			return
		}
		io.WriteString(rw, `{"auth":`+strconv.Quote(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))+`}`)
	})
	issue := func(name string) string {
		t.Helper()
		_, body, err := w.get(endpoint("https", "login.test", up, "/token?issue="+name), nil)
		var tok struct {
			Access string `json:"access_token"`
		}
		if err != nil || json.Unmarshal([]byte(body), &tok) != nil || tok.Access == "" || tok.Access == jwts[name] {
			t.Fatalf("issue %s: %s %v", name, body, err)
		}
		return tok.Access
	}
	for _, c := range []struct {
		jwt, host string
		ok        bool
	}{
		{"url", "api.test", true}, {"url", "eu.api.test", false}, {"url", "other.test", false}, {"url", "evilapi.test", false},
		{"list", "vault.test", true}, {"list", "kv1.vault.test", false}, {"list", "api.test", false},
		{"id", "api.test", false}, {"word", "api.test", false},
	} {
		tok := issue(c.jwt)
		resp, _, err := w.get(endpoint("https", c.host, up, "/v1"), map[string]string{"Authorization": "Bearer " + tok})
		if err != nil {
			t.Fatal(err)
		}
		if c.ok != (resp.StatusCode == 200) {
			t.Errorf("%s toward %s: %d, want allowed %v", c.jwt, c.host, resp.StatusCode, c.ok)
		}
		if r, _ := up.last(t); c.ok && r.Header.Get("Authorization") != "Bearer "+jwts[c.jwt] {
			t.Errorf("%s toward %s: upstream got %q", c.jwt, c.host, r.Header.Get("Authorization"))
		}
	}
}
