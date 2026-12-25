package egress

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	neturl "net/url"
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

// Programs write more around an address than a space: a port or an index with
// nothing but a dot between them (tcpdump, an SNMP table), a drawing. Its
// stand-in is told there too: upstream gets the address, and what it answers
// has the stand-in where the sandbox wrote it, never the address.
func TestStandinAddressInText(t *testing.T) {
	w := newWorld(t, allowAll, nil)
	const real = "23.94.71.18"
	addr := w.alias(real, marker.IP)
	up := w.serve(true, func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", r.Header.Get("Content-Type"))
		io.Copy(rw, r.Body)
	})
	for typ, text := range map[string]string{
		"text/plain":       "IP " + addr + ".443 > 192.0.2.7.51234: Flags [S.]\n",
		"application/json": `{"index":"1.3.6.1.2.1.4.20.1.1.` + addr + `","icon":"<path d=\"M` + addr + `\"/>"}`,
		"image/svg+xml":    `<path d="M1 2.` + addr + `.5z"/>`,
	} {
		resp, body, err := w.do("POST", endpoint("https", "api.test", up, "/"), map[string]string{"Content-Type": typ}, text)
		if err != nil || resp.StatusCode != 200 || body != text {
			t.Errorf("%s: the answer has %q, want %q (%v, %v)", typ, body, text, resp, err)
		}
		if _, got := up.last(t); got != strings.ReplaceAll(text, addr, real) {
			t.Errorf("%s: upstream got %q", typ, got)
		}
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

// An address found in a secret file is a token whose stand-in is an address:
// it goes where the token's marker would, and arrives as the field has it.
func TestStandinAddressInSecretFile(t *testing.T) {
	const addr = "shop+noreply@acme-tools.io"
	from := store.Origin{Source: store.SourceFile, Ref: ".env", Rule: "secret-heavy-env"}
	standIn := func(w *world) (string, string) {
		mk, _ := w.store.Register(addr, marker.Token, from)
		id := marker.FindAll(mk)[0].ID
		a, ok := standin.For(w.store, id, marker.Token, addr, nil)
		if !ok {
			t.Fatal("no stand-in for the address")
		}
		return id, a
	}
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	form, js := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, map[string]string{"Content-Type": "application/json"}

	w := newWorld(t, allowAll, nil)
	_, a := standIn(w)
	enc := neturl.QueryEscape(a)
	up := w.serve(true, echoHandler)
	for name, c := range map[string]struct {
		path string
		hdr  map[string]string
		body string
		want string // of the request as the upstream got it
	}{
		"query":            {"/users?email=" + enc, nil, "", "/users?email=shop%2Bnoreply%40acme-tools.io"},
		"query, bare":      {"/users?email=" + a, nil, "", "/users?email=shop%2Bnoreply%40acme-tools.io"},
		"path":             {"/users/" + a, nil, "", "/users/shop+noreply@acme-tools.io"},
		"header":           {"/", map[string]string{"X-From": a}, "", "X-From: " + addr},
		"Basic auth":       {"/", map[string]string{"Authorization": "Basic " + b64(a+":x")}, "", "Authorization: Basic " + b64(addr+":x")},
		"form":             {"/", form, "to=" + enc + "&x=1", "to=shop%2Bnoreply%40acme-tools.io&x=1"},
		"JSON":             {"/", js, `{"from":"` + a + `"}`, `{"from":"` + addr + `"}`},
		"JSON, lower case": {"/", js, `{"from":"` + strings.ToLower(a) + `"}`, `{"from":"` + addr + `"}`},
		"a URL in JSON":    {"/", js, `{"dsn":"smtp://` + enc + `@smtp.test"}`, `{"dsn":"smtp://shop%2Bnoreply%40acme-tools.io@smtp.test"}`},
	} {
		method := "GET"
		if c.body != "" {
			method = "POST"
		}
		resp, body, err := w.do(method, endpoint("https", "api.test", up, c.path), c.hdr, c.body)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Errorf("%s: %v %v", name, resp, err)
			continue
		}
		testkit.AssertNoLeak(t, body, name, addr)
		r, sent := up.last(t)
		var got strings.Builder
		got.WriteString(r.URL.RequestURI() + "\n")
		r.Header.Write(&got)
		if !strings.Contains(got.String()+sent, c.want) {
			t.Errorf("%s: upstream got %s%s\nwant in it %s", name, got.String(), sent, c.want)
		}
	}

	// Where a secret waits for the user, so does the address.
	w = newWorld(t, gateway.PolicyConfig{Mode: gateway.ModeParanoid, Allow: []string{"*.test:*"}}, nil)
	id, a := standIn(w)
	up = w.serve(true, echoHandler)
	send := func() int {
		resp, _, err := w.get(endpoint("https", "api.test", up, "/"), map[string]string{"Authorization": "Basic " + b64(a+":x")})
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode
	}
	if got := send(); got != http.StatusForbidden || up.count() != 0 {
		t.Fatalf("not approved: %d, %d requests upstream", got, up.count())
	}
	ps := w.store.Pending()
	if len(ps) != 1 || ps[0].ID != id {
		t.Fatalf("waiting for approval: %+v, want the address", ps)
	}
	if err := w.store.Decide(0, true); err != nil {
		t.Fatal(err)
	}
	if got := send(); got != http.StatusOK || up.count() != 1 {
		t.Fatalf("approved: %d, %d requests upstream", got, up.count())
	}

	// Under base64, in a body (a Secret's data), it has an approval of its own.
	data := func(s string) string { return `{"data":{"url":"` + b64("smtp://"+s+"@smtp.test\n") + `"}}` }
	for i, want := range []int{http.StatusForbidden, http.StatusOK} {
		resp, _, err := w.do("POST", endpoint("https", "api.test", up, "/"), js, data(neturl.QueryEscape(a)))
		if err != nil || resp.StatusCode != want || i == 0 && w.store.Decide(0, true) != nil {
			t.Fatalf("base64, request %d: %v %v, want %d", i, resp, err, want)
		}
	}
	if _, sent := up.last(t); sent != data("shop%2Bnoreply%40acme-tools.io") {
		t.Errorf("base64: upstream got %s", sent)
	}
}

// An email address's stand-in is personal data like its marker: wherever a
// request holds it, in whatever encoding a program gave it, the request is
// refused and nobody is asked. Under base64 it would otherwise go into a
// cluster's Secret as if it were the address.
func TestStandinEmailRefused(t *testing.T) {
	w := newWorld(t, allowAll, nil)
	const addr = "alice.smith@acme-tools.io"
	a := w.alias(addr, marker.Email)
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	form, js := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, map[string]string{"Content-Type": "application/json"}
	up := w.serve(true, echoHandler)
	for name, c := range map[string]struct {
		path string
		hdr  map[string]string
		body string
	}{
		"query":                 {"/users?email=" + neturl.QueryEscape(a), nil, ""},
		"query, bare":           {"/users?email=" + a, nil, ""},
		"path":                  {"/users/" + a, nil, ""},
		"header":                {"/", map[string]string{"X-User": a}, ""},
		"form":                  {"/", form, "to=" + neturl.QueryEscape(a) + "&x=1"},
		"JSON":                  {"/", js, `{"email":"` + a + `"}`},
		"JSON, in lower case":   {"/", js, `{"email":"` + strings.ToLower(w.alias("Bob@Acme-Tools.io", marker.Email)) + `"}`},
		"base64":                {"/", js, `{"data":{"contact":"` + b64(a) + `"}}`},
		"base64, not alone":     {"/", js, `{"data":{"env":"` + b64("MAIL_TO="+a+"\n") + `"}}`},
		"base64 in base64":      {"/", js, `{"data":{"config":"` + b64(`{"auth":"`+b64("x "+a)+`"}`) + `"}}`},
		"Basic auth, user name": {"/", map[string]string{"Authorization": "Basic " + b64(a+":x")}, ""},
	} {
		method := "GET"
		if c.body != "" {
			method = "POST"
		}
		resp, body, err := w.do(method, endpoint("https", "api.test", up, c.path), c.hdr, c.body)
		if err != nil || resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: %v %v", name, resp, err)
		}
		testkit.AssertNoLeak(t, body, name, addr)
	}
	if up.count() != 0 || len(w.store.Pending()) != 0 {
		t.Errorf("%d requests reached the upstream, %d approvals queued", up.count(), len(w.store.Pending()))
	}
	// An address that is no stand-in of the store is nobody's (example.com).
	for _, body := range []string{`{"email":"jane@example.com"}`, `{"email":"` + strings.Replace(a, "@", "+ci@", 1) + `"}`} {
		if resp, _, err := w.do("POST", endpoint("https", "api.test", up, "/"), js, body); err != nil || resp.StatusCode != 200 {
			t.Errorf("%s: %v %v", body, resp, err)
		} else if _, sent := up.last(t); sent != body {
			t.Errorf("%s: upstream got %s", body, sent)
		}
	}
	// In an answer the address becomes the stand-in the sandbox knows.
	up = w.serve(true, jsonHandler(`{"email":"`+addr+`"}`))
	if _, body, err := w.get(endpoint("https", "api.test", up, "/me"), nil); err != nil || body != `{"email":"`+a+`"}` {
		t.Errorf("answer %q (%v), want the stand-in %s", body, err, a)
	}
}

// keyStandin registers value, a key of the project's, and returns its marker and stand-in.
func (w *world) keyStandin(value string) (mk, a string) {
	w.t.Helper()
	mk, err := w.store.Register(value, marker.APIKey, store.Origin{Source: store.SourceFile, Ref: ".env", Rule: "secret-heavy-env"})
	if err != nil {
		w.t.Fatal(err)
	}
	a, ok := standin.Key(w.store, marker.FindAll(mk)[0].ID, value)
	if !ok {
		w.t.Fatal("no stand-in for the key")
	}
	return mk, a
}

// A key's stand-in in a request is decided on as its marker is, in either mode, wherever
// it stands and however it is written: what is refused for one is for the other, and what
// goes has the real key in both.
func TestKeyStandinGoesWhereItsMarkerDoes(t *testing.T) {
	hexKey := hex.EncodeToString([]byte(testkit.Entropy(32, 501)))
	json := map[string]string{"Content-Type": "application/json"}
	b64 := base64.StdEncoding.EncodeToString
	for _, mode := range []gateway.Mode{gateway.ModeDefault, gateway.ModeParanoid} {
		for _, value := range []string{hexKey, testkit.Entropy(32, 502), b64([]byte(testkit.Entropy(32, 503)))} {
			// In capitals a marker is none, so the stand-in is compared with a whole one.
			for name, send := range map[string]func(s string) (method, path string, headers map[string]string, body string){
				"header": func(s string) (string, string, map[string]string, string) {
					return "GET", "/", map[string]string{"Authorization": "Bearer " + s}, ""
				},
				"another header": func(s string) (string, string, map[string]string, string) {
					return "GET", "/", map[string]string{"X-Api-Key": s}, ""
				},
				"basic": func(s string) (string, string, map[string]string, string) {
					return "GET", "/", map[string]string{"Authorization": "Basic " + b64([]byte("app:"+s))}, ""
				},
				"query": func(s string) (string, string, map[string]string, string) {
					return "GET", "/?q=" + neturl.QueryEscape(s), nil, ""
				},
				"body": func(s string) (string, string, map[string]string, string) {
					return "POST", "/", json, `{"a":"` + s + `"}`
				},
				"body in base64": func(s string) (string, string, map[string]string, string) {
					return "POST", "/", json, `{"a":"` + b64([]byte(s)) + `"}`
				},
				"body in capitals": func(s string) (string, string, map[string]string, string) {
					if strings.HasPrefix(s, standin.KeyHead) {
						s = strings.ToUpper(s)
					}
					return "POST", "/", json, `{"a":"` + s + `"}`
				},
				"body in lines": func(s string) (string, string, map[string]string, string) {
					return "POST", "/", json, `{"a":"` + s[:20] + `\n` + s[20:] + `"}`
				},
				"body in hex": func(s string) (string, string, map[string]string, string) {
					return "POST", "/", json, `{"a":"` + hex.EncodeToString([]byte(s)) + `"}`
				},
				"body cut": func(s string) (string, string, map[string]string, string) {
					return "POST", "/", json, `{"a":"` + s[:20] + `"}`
				},
			} {
				var codes []int
				var asked []int
				var gone []string
				for _, second := range []bool{false, true} {
					w := newWorld(t, gateway.PolicyConfig{Mode: mode, Allow: []string{"*.test:*"}}, nil)
					s, a := w.keyStandin(value)
					if second {
						s = a
					}
					up := w.serve(true, echoHandler)
					method, path, headers, body := send(s)
					resp, answer, err := w.do(method, endpoint("https", "paste.test", up, path), headers, body)
					if err != nil {
						t.Fatal(err)
					}
					testkit.AssertNoLeak(t, answer, name+": the answer", value)
					codes, asked = append(codes, resp.StatusCode), append(asked, len(w.store.Pending()))
					sent := ""
					if up.count() > 0 {
						r, b := up.last(t)
						sent = r.Header.Get("Authorization") + "|" + r.Header.Get("X-Api-Key") + "|" + r.URL.RawQuery + "|" + b
					}
					for _, own := range []string{s, neturl.QueryEscape(s), b64([]byte(s)), b64([]byte("app:" + s)), s[:20], hex.EncodeToString([]byte(s)), strings.TrimPrefix(s, s[:20])} {
						sent = strings.ReplaceAll(sent, own, "(itself)") // what goes as the sandbox wrote it
					}
					gone = append(gone, sent)
				}
				if codes[0] != codes[1] || asked[0] != asked[1] || gone[0] != gone[1] {
					t.Errorf("%s, %s of %d characters: the marker and the stand-in: status %v, asked %v, upstream got %q", mode, name, len(value), codes, asked, gone)
				}
			}
		}
	}
}

// What a server answers with a key in it has the stand-in that the sandbox sent.
func TestKeyStandinInAnswer(t *testing.T) {
	w := newWorld(t, gateway.PolicyConfig{Allow: []string{"*.test:*"}}, nil)
	key := testkit.Entropy(32, 511)
	mk, a := w.keyStandin(key)
	w.store.Bind(marker.FindAll(mk)[0].ID, store.Binding{Host: "api.test", Position: "auth", Ref: "test"})
	up := w.serve(true, func(rw http.ResponseWriter, r *http.Request) {
		io.WriteString(rw, "you sent "+r.Header.Get("X-Api-Key"))
	})
	resp, body, err := w.get(endpoint("https", "api.test", up, "/"), map[string]string{"X-Api-Key": a})
	if err != nil || resp.StatusCode != 200 || body != "you sent "+a {
		t.Fatalf("%v %q %v", resp, body, err)
	}
	if r, _ := up.last(t); r.Header.Get("X-Api-Key") != key {
		t.Fatalf("upstream got %q", r.Header.Get("X-Api-Key"))
	}
}

// AWS's secret key is a key as well: what is signed with its stand-in is signed again as
// what is signed with its marker.
func TestSigV4SignedWithStandin(t *testing.T) {
	w, _ := strictWorld(t, awsPolicy)
	k := newAWSKey(w, 60, true, true)
	a, ok := standin.Key(w.store, k.secretID, k.secret)
	if !ok {
		t.Fatal("no stand-in for the secret key")
	}
	up := w.serve(true, fakeAWS(k.id, k.secret, k.token, callerIdentity))
	sts := endpoint("https", "sts.us-east-1.amazonaws.com", up, "/")
	form := map[string]string{"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"}
	for _, secret := range []string{a, k.secretMk} {
		resp, body := awsCall(w, "POST", sts, "Action=GetCallerIdentity&Version=2011-06-15", k.idMk, secret, k.tokenMk, stsScope, form)
		if resp.StatusCode != 200 || !strings.Contains(body, "arn:aws:iam::123456789012:user/dev") {
			t.Fatalf("status %d: %s\n%s", resp.StatusCode, body, w.logs)
		}
	}
}
