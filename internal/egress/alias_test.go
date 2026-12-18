package egress

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"redactproxy/internal/gateway"
	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// alias registers value and returns its stand-in.
func (w *world) alias(value string, typ marker.Type) string {
	w.t.Helper()
	mk, err := w.store.Register(value, typ, store.Origin{Source: store.SourceSandbox, InSandbox: true})
	if err != nil {
		w.t.Fatal(err)
	}
	a, ok := standin.For(w.store, marker.FindAll(mk)[0].ID, typ, value, nil)
	if !ok {
		w.t.Fatalf("no stand-in for a %s", typ)
	}
	return a
}

// A host name's stand-in as the target, like its marker (TestMarkerTarget):
// the client sees a certificate for the stand-in; upstream sees the real
// name, in the request's fields too.
func TestStandinHostTarget(t *testing.T) {
	w := newWorld(t, gateway.PolicyConfig{Allow: []string{"db.test:*"}}, nil)
	name := w.alias("db.test", marker.Hostname)
	up := w.serve(true, echoHandler)
	resp, body, err := w.get(endpoint("https", name, up, "/v1/"+name+"?q="+name), map[string]string{"Authorization": "Bearer x", "X-Peer": name})
	// The answer echoes the name: it comes back as the stand-in again.
	if err != nil || resp.StatusCode != 200 || !strings.Contains(body, "query="+name+"\npath=/v1/"+name+"\n") {
		t.Fatalf("%v %q %v", resp, body, err)
	}
	if r, _ := up.last(t); r.Host != "db.test:"+strconv.Itoa(up.port) || r.TLS.ServerName != "db.test" || r.Header.Get("X-Peer") != "db.test" ||
		r.URL.RequestURI() != "/v1/db.test?q=db.test" {
		t.Fatalf("upstream saw Host %q, SNI %q, X-Peer %q, %s", r.Host, r.TLS.ServerName, r.Header.Get("X-Peer"), r.URL.RequestURI())
	}
}

// A program connects to an address's stand-in as to any address, with no
// name lookup: the connection reaches the real address if the policy
// allows the real one, over TLS with a certificate for the stand-in.
func TestStandinAddressTarget(t *testing.T) {
	w := newWorld(t, gateway.PolicyConfig{Allow: []string{"127.0.0.1:*"}}, nil)
	addr, other := w.alias("127.0.0.1", marker.IP), w.alias("10.9.9.9", marker.IP)
	w.client.Transport.(*http.Transport).DialContext = func(ctx context.Context, _, to string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, "tcp", w.gwAddr)
		if err != nil {
			return nil, err
		}
		w.mu.Lock()
		w.orig[c.LocalAddr().String()] = netip.MustParseAddrPort(to)
		w.mu.Unlock()
		return c, nil
	}
	up := w.serve(true, echoHandler)
	resp, body, err := w.get(endpoint("https", addr, up, "/nodes?q="+addr), nil)
	// The answer echoes the address: a loopback one is no secret, so it
	// comes back as it is.
	if err != nil || resp.StatusCode != 200 || !strings.Contains(body, "query=127.0.0.1\n") {
		t.Fatalf("%v %q %v", resp, body, err)
	}
	if r, _ := up.last(t); r.Host != "127.0.0.1:"+strconv.Itoa(up.port) || r.URL.RawQuery != "q=127.0.0.1" {
		t.Fatalf("upstream saw Host %q, query %q", r.Host, r.URL.RawQuery)
	}
	if _, _, err := w.get(endpoint("https", other, up, "/"), nil); err == nil || up.count() != 1 {
		t.Fatalf("a stand-in of an address the policy doesn't allow was served: %v", err)
	}
}

// A JWT from a response reaches the sandbox as a stand-in that decodes:
// header, the claims a program reads, the personal one redacted. Sent
// back, in a header or a body, the real JWT goes upstream.
func TestStandinJWTRoundTrip(t *testing.T) {
	w := newWorld(t, allowAll, nil)
	sig := testkit.Entropy(43, 71)
	jwt := testkit.JWT(`{"alg":"HS256","typ":"JWT"}`, `{"aud":"api.test","exp":1900000000,"email":"alice@corp.example"}`, sig)
	var got struct{ auth, body string }
	up := w.serve(true, func(rw http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got.auth, got.body = r.Header.Get("Authorization"), string(b)
		rw.Header().Set("Content-Type", "application/json")
		json.NewEncoder(rw).Encode(map[string]string{"access_token": jwt})
	})
	_, body, err := w.get(endpoint("https", "api.test", up, "/token"), nil)
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		Token string `json:"access_token"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("%q: %v", body, err)
	}
	testkit.AssertNoLeak(t, body, "response", sig, "alice@corp.example")
	parts := strings.Split(out.Token, ".")
	if len(parts) != 3 || parts[0] != strings.Split(jwt, ".")[0] {
		t.Fatalf("the sandbox got %q: want three parts and the real header", out.Token)
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	var claims map[string]any
	if err != nil || json.Unmarshal(payload, &claims) != nil || claims["aud"] != "api.test" || claims["exp"] != float64(1900000000) {
		t.Fatalf("payload %q (%v): want JSON with aud and exp", payload, err)
	}
	if _, _, err := w.do("POST", endpoint("https", "api.test", up, "/use"), map[string]string{"Authorization": "Bearer " + out.Token,
		"Content-Type": "application/json"}, `{"assertion":"`+out.Token+`"}`); err != nil {
		t.Fatal(err)
	}
	if got.auth != "Bearer "+jwt || got.body != `{"assertion":"`+jwt+`"}` {
		t.Fatalf("upstream got Authorization %q, body %q", got.auth, got.body)
	}
}

// Laravel's application key's stand-in in a request is the key's marker
// and goes where the marker would: no host is the key's, so in paranoid
// mode it waits for the user, and what goes upstream once approved is the
// real key.
func TestStandinLaravelKeyWaitsForApproval(t *testing.T) {
	w := newWorld(t, gateway.PolicyConfig{Mode: gateway.ModeParanoid, Allow: []string{"*.test:*"}}, nil)
	key := "base64:" + base64.StdEncoding.EncodeToString([]byte(testkit.Entropy(32, 91)))
	mk, _ := w.store.Register(key, marker.APIKey, store.Origin{Source: store.SourceFile, Ref: ".env", Rule: "laravel-key"})
	sub, ok := standin.For(w.store, marker.FindAll(mk)[0].ID, marker.APIKey, key, nil)
	if !ok {
		t.Fatal("no stand-in for the key")
	}
	up := w.serve(true, echoHandler)
	post := func() int {
		resp, body, err := w.do("POST", endpoint("https", "paste.test", up, "/"), map[string]string{"Content-Type": "application/json"}, `{"APP_KEY":"`+sub+`"}`)
		if err != nil {
			t.Fatal(err)
		}
		testkit.AssertNoLeak(t, body, "response", key, key[7:])
		return resp.StatusCode
	}
	if post() != http.StatusForbidden || up.count() != 0 {
		t.Fatal("the key's stand-in left for a host that isn't the key's")
	}
	p := w.store.Pending()
	if len(p) != 1 || p[0].Host != "paste.test" || p[0].Type != marker.APIKey {
		t.Fatalf("queue: %+v", p)
	}
	if err := w.store.Decide(0, true); err != nil {
		t.Fatal(err)
	}
	if code := post(); code != 200 {
		t.Fatalf("approved request: status %d", code)
	}
	if _, body := up.last(t); body != `{"APP_KEY":"`+key+`"}` {
		t.Fatalf("upstream got %q", body)
	}
}
