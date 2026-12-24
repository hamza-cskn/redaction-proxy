package egress

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"strings"
	"testing"

	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/scrub"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// kubectl create secret tls reads the workspace's certificate and key,
// which the sandbox has as stand-ins, and sends base64 of each. The
// stand-ins go on as the real pair, once the user approved each as a
// marker in base64 needs; unapproved, nothing leaves. A stand-in sent as
// PEM in a JSON string goes back the same way.
func TestStandinInRequestBody(t *testing.T) {
	w := strictKubeWorld(t, nil)
	real := newPKI(t, "corp-ca", "web")
	certPEM, keyPEM := real.cert, real.key
	eng := detect.New(w.store, detect.Config{})
	sd := &scrub.Standins{Store: w.store}
	project := func(name, in string) string {
		t.Helper()
		res, err := eng.Redact(in, detect.ProfileSecretHeavy, store.Origin{Source: store.SourceFile, Ref: name})
		if err != nil {
			t.Fatal(err)
		}
		out, err := sd.Data(res.Text)
		if err != nil || strings.Contains(out, "__redacted_") {
			t.Fatalf("%s got no stand-in: %v\n%s", name, err, out)
		}
		return out
	}
	crt, key := project("tls.crt", certPEM), project("tls.key", keyPEM)
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	up := w.serve(true, jsonHandler(`{"kind":"Status","apiVersion":"v1","status":"Success"}`))
	send := func(body string) (*http.Response, string) {
		t.Helper()
		resp, reply, err := w.do(http.MethodPost, endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/secrets"),
			map[string]string{"Content-Type": "application/json"}, body)
		if err != nil {
			t.Fatal(err)
		}
		return resp, reply
	}
	secret := `{"apiVersion":"v1","kind":"Secret","metadata":{"name":"web"},"type":"kubernetes.io/tls","data":{"tls.crt":"` + b64(crt) + `","tls.key":"` + b64(key) + `"}}`
	for i := 0; i < 2; i++ { // one approval for each value
		if resp, reply := send(secret); resp.StatusCode != http.StatusForbidden || up.count() != 0 {
			t.Fatalf("unapproved: %d %s", resp.StatusCode, reply)
		}
		if ps := w.store.Pending(); len(ps) != 1 || ps[0].Position != "body-base64" {
			t.Fatalf("want one marker's approval queued: %+v", ps)
		}
		approve(t, w, "k8s.test")
	}
	if resp, reply := send(secret); resp.StatusCode != 200 {
		t.Fatalf("approved: %d %s", resp.StatusCode, reply)
	}
	_, body := up.last(t)
	var s struct {
		Data map[string][]byte `json:"data"`
	}
	if err := json.Unmarshal([]byte(body), &s); err != nil {
		t.Fatalf("the cluster got %s (%v)", body, err)
	}
	if string(s.Data["tls.crt"]) != certPEM || string(s.Data["tls.key"]) != keyPEM {
		t.Errorf("the cluster got\n%s\n%s\nwant the real pair", s.Data["tls.crt"], s.Data["tls.key"])
	}

	// As kubectl sends it, protobuf with the files' bytes as they are: the
	// Secret goes on as JSON, as one with a marker does.
	f := func(n int, b string) string {
		return string(binary.AppendUvarint([]byte{byte(n<<3 | 2)}, uint64(len(b)))) + b
	}
	entry := func(k, v string) string { return f(1, k) + f(2, v) }
	proto := "k8s\x00" + f(1, f(1, "v1")+f(2, "Secret")) + f(2, f(1, f(1, "web"))+f(2, entry("tls.crt", crt))+f(2, entry("tls.key", key))+f(3, "kubernetes.io/tls")) + f(3, "") + f(4, "")
	resp, reply, err := w.do(http.MethodPost, endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/secrets"),
		map[string]string{"Content-Type": "application/vnd.kubernetes.protobuf"}, proto)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("protobuf: %v %v %s", resp, err, reply)
	}
	r, body := up.last(t)
	s.Data = nil
	if err := json.Unmarshal([]byte(body), &s); err != nil || r.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("protobuf: the cluster got %q %q (%v)", r.Header.Get("Content-Type"), body, err)
	}
	if string(s.Data["tls.crt"]) != certPEM || string(s.Data["tls.key"]) != keyPEM {
		t.Errorf("protobuf: the cluster got\n%s\n%s\nwant the real pair", s.Data["tls.crt"], s.Data["tls.key"])
	}

	// As PEM in a JSON string: a marker in a body, with its own approval.
	doc, _ := json.Marshal(map[string]string{"certificate": crt})
	n := up.count()
	if resp, reply := send(string(doc)); resp.StatusCode != http.StatusForbidden || up.count() != n {
		t.Fatalf("PEM, unapproved: %d %s", resp.StatusCode, reply)
	}
	approve(t, w, "k8s.test")
	if resp, reply := send(string(doc)); resp.StatusCode != 200 {
		t.Fatalf("PEM, approved: %d %s", resp.StatusCode, reply)
	}
	_, body = up.last(t)
	var got map[string]string
	if err := json.Unmarshal([]byte(body), &got); err != nil || got["certificate"] != certPEM {
		t.Errorf("the service got %s (%v)", body, err)
	}
}

// A public key from a workspace file goes to a service as a certificate does: the
// sandbox sends its stand-in, which leaves as the real key by the user's approval, and
// not at all without it.
func TestPublicKeyStandinInRequestBody(t *testing.T) {
	w := strictKubeWorld(t, nil)
	k, _ := rsaPEM(t)
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	real := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	res, err := detect.New(w.store, detect.Config{}).Redact(real, detect.ProfileSecretHeavy, store.Origin{Source: store.SourceFile, Ref: "jwt.key.pub"})
	if err != nil {
		t.Fatal(err)
	}
	pub, err := (&scrub.Standins{Store: w.store}).Data(res.Text)
	if err != nil || strings.Contains(pub, "__redacted_") {
		t.Fatalf("no stand-in: %v\n%s", err, pub)
	}
	testkit.AssertNoKeyMaterial(t, pub, "the sandbox's copy", der)
	up := w.serve(true, jsonHandler(`{"kind":"Status","apiVersion":"v1","status":"Success"}`))
	doc, _ := json.Marshal(map[string]string{"publicKey": pub})
	send := func() (int, string) {
		t.Helper()
		resp, reply, err := w.do(http.MethodPost, endpoint("https", "k8s.test", up, "/keys"), map[string]string{"Content-Type": "application/json"}, string(doc))
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, reply
	}
	if code, reply := send(); code != http.StatusForbidden || up.count() != 0 {
		t.Fatalf("unapproved: %d %s", code, reply)
	}
	approve(t, w, "k8s.test")
	if code, reply := send(); code != 200 {
		t.Fatalf("approved: %d %s", code, reply)
	}
	var got map[string]string
	if _, body := up.last(t); json.Unmarshal([]byte(body), &got) != nil || got["publicKey"] != real {
		t.Errorf("the service got %s", body)
	}
}

// A body with a certificate stand-in and an address's stand-in: each goes
// back as its real value.
func TestStandinAndAliasInRequestBody(t *testing.T) {
	w := strictKubeWorld(t, nil)
	certPEM := newPKI(t, "corp-ca", "web").cert
	res, err := detect.New(w.store, detect.Config{}).Redact(certPEM, detect.ProfileSecretHeavy, store.Origin{Source: store.SourceFile, Ref: "tls.crt"})
	if err != nil {
		t.Fatal(err)
	}
	crt, err := (&scrub.Standins{Store: w.store}).Data(res.Text)
	if err != nil || strings.Contains(crt, "__redacted_") {
		t.Fatalf("no stand-in: %v\n%s", err, crt)
	}
	addr := w.alias("10.9.9.9", marker.IP)
	pem, _ := json.Marshal(crt)
	body := `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"web"},"data":{"upstream":"` + addr + `","ca.crt":` + string(pem) + `}}`
	up := w.serve(true, jsonHandler(`{"kind":"Status","apiVersion":"v1","status":"Success"}`))
	var resp *http.Response
	for i := 0; i < 3; i++ {
		var reply string
		if resp, reply, err = w.do(http.MethodPost, endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/configmaps"),
			map[string]string{"Content-Type": "application/json"}, body); err != nil {
			t.Fatal(err)
		} else if resp.StatusCode != http.StatusForbidden {
			break
		} else if up.count() != 0 {
			t.Fatalf("unapproved, yet sent: %s", reply)
		}
		approve(t, w, "k8s.test")
	}
	if resp.StatusCode != 200 {
		t.Fatalf("approved: %d", resp.StatusCode)
	}
	_, got := up.last(t)
	var cm struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal([]byte(got), &cm); err != nil || cm.Data["upstream"] != "10.9.9.9" || cm.Data["ca.crt"] != certPEM {
		t.Errorf("the cluster got %s (%v)", got, err)
	}
}
