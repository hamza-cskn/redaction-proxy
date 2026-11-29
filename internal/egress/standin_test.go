package egress

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"redactproxy/internal/detect"
	"redactproxy/internal/scrub"
	"redactproxy/internal/store"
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
