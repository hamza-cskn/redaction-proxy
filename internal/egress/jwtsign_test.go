package egress

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/scrub"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// mountKey scrubs file as the launcher scrubs a credential file whose key
// signs assertions for host, and returns the sandbox's copy: the key as a
// stand-in, the file's values bound to host for signing.
func mountKey(t *testing.T, w *world, target, file, host string) string {
	t.Helper()
	b, err := scrub.File(target, []byte(file), detect.New(w.store, detect.Config{}))
	if err != nil {
		t.Fatal(err)
	}
	if host != "" {
		for _, m := range standin.FindAll(w.store, string(b)) {
			w.store.Bind(m.ID, store.Binding{Host: host, Position: PosSign.String(), Ref: target})
		}
	}
	out, err := (&scrub.Standins{Store: w.store}).Data(string(b))
	if err != nil || strings.Contains(out, "__redacted_privatekey_") {
		t.Fatalf("no stand-in key: %v\n%s", err, out)
	}
	return out
}

func rsaPEM(t *testing.T) (*rsa.PrivateKey, string) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	return k, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE" + " KEY", Bytes: der}))
}

// rs256 signs header and claims, JSON, as a JWT library does.
func rs256(t *testing.T, keyPEM, header, claims string) string {
	t.Helper()
	k := rsaKey([]byte(keyPEM))
	if k == nil {
		t.Fatalf("no RSA key in %q", keyPEM)
	}
	in := testkit.B64URL(header) + "." + testkit.B64URL(claims)
	sum := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return in + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// verified reports whether pub signed jwt (RS256), and returns its header
// and claims.
func verified(jwt string, pub *rsa.PublicKey) (bool, string, string) {
	p := strings.Split(jwt, ".")
	if len(p) != 3 {
		return false, "", ""
	}
	hdr, _ := base64.RawURLEncoding.DecodeString(p[0])
	claims, _ := base64.RawURLEncoding.DecodeString(p[1])
	sig, _ := base64.RawURLEncoding.DecodeString(p[2])
	sum := sha256.Sum256([]byte(p[0] + "." + p[1]))
	return rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig) == nil, string(hdr), string(claims)
}

const jwtBearer = "urn:ietf:params:oauth:grant-type:jwt-bearer"

// A service account's JSON, mounted: the sandbox signs the assertion with
// the stand-in key and the file's markers and stand-ins in it, and the
// token endpoint the file names gets one the real key signed, with the real
// values, and nobody is asked. Toward another host the user is asked for the key; a
// JWT no stand-in signed is not signed again.
func TestServiceAccountAssertion(t *testing.T) {
	w := strictKubeWorld(t, nil)
	real, realPEM := rsaPEM(t)
	const email, keyID = "deployer@acme-prod.iam.example.com", "3f9a1c2b4d5e6f708192a3b4c5d6e7f8091a2b3c"
	file, _ := json.Marshal(map[string]string{"type": "service_account", "project_id": "acme-prod", "private_key_id": keyID, "private_key": realPEM,
		"client_email": email, "token_uri": "https://oauth2.test/token"})
	var sa map[string]string
	if err := json.Unmarshal([]byte(mountKey(t, w, "/home/sandbox/sa.json", string(file), "oauth2.test")), &sa); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sa["private_key"], realPEM[200:240]) || !strings.HasSuffix(sa["client_email"], "@"+standin.EmailDomain) || !strings.HasPrefix(sa["private_key_id"], "__redacted_") {
		t.Fatalf("the sandbox's copy: %v", sa)
	}
	access := "ya29." + testkit.Entropy(60, 7)
	token := func(rw http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		ok, hdr, claims := verified(r.PostForm.Get("assertion"), &real.PublicKey)
		if r.PostForm.Get("grant_type") != jwtBearer || !ok || !strings.Contains(hdr, `"kid":"`+keyID+`"`) || !strings.Contains(claims, `"iss":"`+email+`"`) {
			http.Error(rw, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
		rw.Header().Set("Content-Type", "application/json")
		io.WriteString(rw, `{"access_token":"`+access+`","expires_in":3599,"token_type":"Bearer"}`)
	}
	up := w.serve(true, token)
	hdr := `{"alg":"RS256","typ":"JWT","kid":"` + sa["private_key_id"] + `"}`
	claims := `{"iss":"` + sa["client_email"] + `","scope":"https://www.example.com/auth/cloud-platform","aud":"https://oauth2.test/token","exp":1900003600,"iat":1900000000}`
	assertion := rs256(t, sa["private_key"], hdr, claims)
	form := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	post := func(host, assertion string) (*http.Response, string) {
		t.Helper()
		resp, body, err := w.do(http.MethodPost, endpoint("https", host, up, "/token"), form,
			url.Values{"grant_type": {jwtBearer}, "assertion": {assertion}}.Encode())
		if err != nil {
			t.Fatal(err)
		}
		return resp, body
	}
	resp, body := post("oauth2.test", assertion)
	if resp.StatusCode != 200 || len(w.store.Pending()) != 0 {
		t.Fatalf("the exchange: %d %s, pending %+v", resp.StatusCode, body, w.store.Pending())
	}
	testkit.AssertNoLeak(t, body, "the token response", access, email, keyID)

	// Another host: the user is asked for the key, for signing.
	n := up.count()
	if resp, body := post("other.test", assertion); resp.StatusCode != http.StatusForbidden || up.count() != n {
		t.Fatalf("toward another host: %d %s", resp.StatusCode, body)
	}
	if ps := w.store.Pending(); len(ps) != 1 || ps[0].Position != "jwt-sign" || ps[0].Host != "other.test" || ps[0].Type != marker.PrivateKey {
		t.Fatalf("want the key's approval for signing queued: %+v", ps)
	}

	// A JWT that no stand-in signed is not signed again. One another key
	// signed goes as it is; one whose claims were changed after the
	// stand-in signed keeps its markers, and is refused as base64 of
	// markers is.
	_, otherPEM := rsaPEM(t)
	tok := rs256(t, otherPEM, `{"alg":"RS256"}`, `{"iss":"x"}`)
	if resp, _ := post("oauth2.test", tok); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("another key: %d", resp.StatusCode)
	}
	if _, body := up.last(t); !strings.Contains(body, url.QueryEscape(tok)) {
		t.Errorf("another key: upstream got %s", body)
	}
	forged := strings.Split(assertion, ".")
	forged[1] = testkit.B64URL(`{"iss":"someone-else","aud":"https://oauth2.test/token"}`)
	n = up.count()
	if resp, _ := post("oauth2.test", strings.Join(forged, ".")); resp.StatusCode != http.StatusForbidden || up.count() != n {
		t.Errorf("changed claims: %d", resp.StatusCode)
	}
}

// A JWT as a bearer token. A key bound to the host for signing signs
// unasked; one no mounted file binds to the host (a GitHub App's key file,
// a workspace file's) signs only once the user approved it for that host.
func TestBearerAssertion(t *testing.T) {
	w := strictKubeWorld(t, nil)
	real, realPEM := rsaPEM(t)
	standinPEM := mountKey(t, w, "/home/sandbox/app.pem", realPEM, "api.test")
	other, otherPEM := rsaPEM(t)
	unbound := mountKey(t, w, "/workspace/deploy.pem", otherPEM, "")
	var mu sync.Mutex
	got := ""
	up := w.serve(true, func(rw http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		mu.Unlock()
		io.WriteString(rw, "ok")
	})
	const claims = `{"iat":1900000000,"exp":1900000600,"iss":"1234567"}`
	send := func(keyPEM string) int {
		t.Helper()
		resp, _, err := w.get(endpoint("https", "api.test", up, "/app"), map[string]string{"Authorization": "Bearer " + rs256(t, keyPEM, `{"alg":"RS256","typ":"JWT"}`, claims)})
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode
	}
	if code := send(standinPEM); code != 200 || len(w.store.Pending()) != 0 {
		t.Fatalf("mounted key: %d, pending %+v", code, w.store.Pending())
	}
	if ok, _, c := verified(got, &real.PublicKey); !ok || c != claims {
		t.Fatalf("upstream got a JWT the real key didn't sign, or other claims: %s", c)
	}
	if code := send(unbound); code != http.StatusForbidden {
		t.Fatalf("unbound key: %d", code)
	}
	if ps := w.store.Pending(); len(ps) != 1 || ps[0].Position != "jwt-sign" {
		t.Fatalf("want the key's approval queued: %+v", ps)
	}
	approve(t, w, "api.test")
	if code := send(unbound); code != 200 {
		t.Fatalf("approved key: %d", code)
	}
	if ok, _, _ := verified(got, &other.PublicKey); !ok {
		t.Fatal("upstream got a JWT the approved key didn't sign")
	}
}

func TestSigningKey(t *testing.T) {
	_, keyPEM := rsaPEM(t)
	sa := func(typ, uri string) string {
		b, _ := json.Marshal(map[string]string{"type": typ, "private_key": keyPEM, "token_uri": uri})
		return string(b)
	}
	for _, c := range []struct {
		name, file, hosts string
		ok                bool
	}{
		{"service account", sa("service_account", "https://oauth2.googleapis.com/token"), "oauth2.googleapis.com", true},
		{"another kind of JSON", sa("authorized_user", "https://oauth2.googleapis.com/token"), "", false},
		{"token endpoint without TLS", sa("service_account", "http://oauth2.googleapis.com/token"), "", false},
		{"a key alone: no host, whoever it is for", keyPEM, "", true},
		{"a key and more", keyPEM + keyPEM, "", false},
		{"no key", "token: abc\n", "", false},
	} {
		if hosts, ok := SigningKey([]byte(c.file)); strings.Join(hosts, ",") != c.hosts || ok != c.ok {
			t.Errorf("%s: %q %v, want %q %v", c.name, hosts, ok, c.hosts, c.ok)
		}
	}
	// A provider's hosts go together; no other host does.
	bs := []store.Binding{{Host: "oauth2.googleapis.com", Position: "jwt-sign"}, {Host: "evil.test", Position: "auth"}}
	for host, want := range map[string]bool{"oauth2.googleapis.com": true, "storage.googleapis.com": true, "googleapis.com.evil.test": false, "evil.test": false} {
		if signsFor(bs, host) != want {
			t.Errorf("signsFor %s: want %v", host, want)
		}
	}
}
