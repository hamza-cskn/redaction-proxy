package egress

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// kubectlBody is a request body captured from kubectl 1.34 (testdata; the
// command is in each test), where the value given on the command line was
// kubectlPlaceholder: a marker's shape, replaced here by mk, a token's
// marker, in clear and where kubectl wrote it in base64 after "robot:".
func kubectlBody(t *testing.T, name, mk string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/kubectl-1.34/" + name + ".bin")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(b, []byte(kubectlPlaceholder)) || len(mk) != len(kubectlPlaceholder) {
		t.Fatalf("%s: no placeholder, or a marker of another length", name)
	}
	b = bytes.ReplaceAll(b, []byte(kubectlPlaceholder), []byte(mk))
	b64 := func(s string) []byte { return []byte(base64.StdEncoding.EncodeToString([]byte(s))) }
	return string(bytes.ReplaceAll(b, b64("robot:"+kubectlPlaceholder), b64("robot:"+mk)))
}

const kubectlPlaceholder = "__redacted_token_00000000000000000000000000000000__"

type sentSecret struct {
	Kind, APIVersion, Type string
	Metadata               struct{ Name, Namespace string }
	Data                   map[string][]byte
}

// kubectl create secret sends protobuf. A marker in it can't be put back
// in place, so the Secret goes on as JSON, where its data is base64: the
// marker resolves by the approval any marker in base64 needs, and the
// cluster gets the real value.
func TestKubectlCreateSecretProtobuf(t *testing.T) {
	w := strictKubeWorld(t, nil)
	pw := "Pl41n-" + testkit.Entropy(16, 911)
	mk, _ := w.store.Register(pw, marker.Token, store.Origin{Source: store.SourceFile, Ref: ".env"})
	id := marker.FindAll(mk)[0].ID
	up := w.serve(true, jsonHandler(`{"kind":"Secret","apiVersion":"v1","metadata":{"name":"db"}}`))
	create := func(name, ns string) (*http.Response, string) {
		t.Helper()
		resp, reply, err := w.do(http.MethodPost, endpoint("https", "k8s.test", up, "/api/v1/namespaces/"+ns+"/secrets?fieldManager=kubectl-create&fieldValidation=Strict"),
			map[string]string{"Content-Type": "application/vnd.kubernetes.protobuf", "Accept": "application/vnd.kubernetes.protobuf,application/json"},
			kubectlBody(t, name, mk))
		if err != nil {
			t.Fatal(err)
		}
		return resp, reply
	}
	sent := func() sentSecret {
		t.Helper()
		r, body := up.last(t)
		var s sentSecret
		if ct := r.Header.Get("Content-Type"); ct != "application/json" {
			t.Fatalf("the cluster got Content-Type %q", ct)
		}
		if err := json.Unmarshal([]byte(body), &s); err != nil || s.Kind != "Secret" || s.APIVersion != "v1" {
			t.Fatalf("the cluster got %s (%v)", body, err)
		}
		if strings.Contains(r.Header.Get("Accept"), "protobuf") {
			t.Errorf("Accept: %q", r.Header.Get("Accept"))
		}
		return s
	}

	// kubectl create secret generic db --from-literal=password=<marker> --from-literal=user=app
	if resp, reply := create("generic", "default"); resp.StatusCode != http.StatusForbidden || up.count() != 0 {
		t.Fatalf("unapproved: %d %s", resp.StatusCode, reply)
	}
	if ps := w.store.Pending(); len(ps) != 1 || ps[0].ID != id || ps[0].Host != "k8s.test" || ps[0].Position != "body-base64" {
		t.Fatalf("want the marker's approval queued: %+v", ps)
	}
	approve(t, w, "k8s.test")
	if resp, reply := create("generic", "default"); resp.StatusCode != 200 {
		t.Fatalf("approved: %d %s", resp.StatusCode, reply)
	}
	if s := sent(); s.Metadata.Name != "db" || s.Type != "" || len(s.Data) != 2 || string(s.Data["password"]) != pw || string(s.Data["user"]) != "app" {
		t.Errorf("generic: the cluster got %+v", s)
	}

	// kubectl -n prod create secret generic db --from-literal=password=<marker>
	if resp, reply := create("generic-ns", "prod"); resp.StatusCode != 200 {
		t.Fatalf("with a namespace: %d %s", resp.StatusCode, reply)
	}
	if s := sent(); s.Metadata.Name != "db" || s.Metadata.Namespace != "prod" || string(s.Data["password"]) != pw {
		t.Errorf("with a namespace: the cluster got %+v", s)
	}

	// kubectl create secret generic app --from-env-file=.env (API_KEY=<marker>, MODE=fast)
	if resp, reply := create("envfile", "default"); resp.StatusCode != 200 {
		t.Fatalf("from an env file: %d %s", resp.StatusCode, reply)
	}
	if s := sent(); s.Metadata.Name != "app" || len(s.Data) != 2 || string(s.Data["API_KEY"]) != pw || string(s.Data["MODE"]) != "fast" {
		t.Errorf("from an env file: the cluster got %+v", s)
	}

	// kubectl create secret docker-registry regcred --docker-server=ghcr.other.example
	// --docker-username=robot --docker-password=<marker>: the password, and
	// "auth", base64 of robot:<marker>.
	if resp, reply := create("registry", "default"); resp.StatusCode != 200 {
		t.Fatalf("docker-registry: %d %s", resp.StatusCode, reply)
	}
	s := sent()
	want := `{"auths":{"ghcr.other.example":{"username":"robot","password":"` + pw + `","auth":"` + base64.StdEncoding.EncodeToString([]byte("robot:"+pw)) + `"}}}`
	if s.Metadata.Name != "regcred" || s.Type != "kubernetes.io/dockerconfigjson" || string(s.Data[".dockerconfigjson"]) != want {
		t.Errorf("docker-registry: the cluster got %+v\n%s\nwant\n%s", s, s.Data[".dockerconfigjson"], want)
	}

	// Without a marker the body goes on as kubectl sent it.
	plain := strings.ReplaceAll(kubectlBody(t, "generic", mk), mk, "blue")
	resp, _, err := w.do(http.MethodPost, endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/secrets"),
		map[string]string{"Content-Type": "application/vnd.kubernetes.protobuf"}, plain)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("no marker: %v %v", resp, err)
	}
	if r, body := up.last(t); r.Header.Get("Content-Type") != "application/vnd.kubernetes.protobuf" || body != plain {
		t.Errorf("no marker: the cluster got %q %q", r.Header.Get("Content-Type"), body)
	}
}

// A marker in any other protobuf body can't be put back: refused with a
// reason that says what to do, and no approval queued, since none helps.
func TestKubeProtobufMarkerRefused(t *testing.T) {
	w := strictKubeWorld(t, nil)
	mk, _ := w.store.Register("Pl41n-"+testkit.Entropy(16, 912), marker.Token, store.Origin{Source: store.SourceFile, Ref: ".env"})
	up := w.serve(true, jsonHandler(`{}`))
	secret := kubectlBody(t, "generic", mk)
	i := strings.Index(secret, "\x12\x0b\x0a\x04user") // the data entry user=app
	if i < 0 {
		t.Fatal("the captured body changed")
	}
	for name, body := range map[string]string{
		// kubectl create configmap cm --from-literal=k=<marker>
		"a ConfigMap": kubectlBody(t, "configmap", mk),
		// The entry's field number changed from 2 (data) to 6, which no Secret has.
		"a Secret with a field that isn't read": secret[:i] + "\x32" + secret[i+1:],
		"a Secret cut short":                    secret[:len(secret)-9],
	} {
		resp, reply, err := w.do(http.MethodPost, endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/configmaps"),
			map[string]string{"Content-Type": "application/vnd.kubernetes.protobuf"}, body)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(reply, "protobuf") || !strings.Contains(reply, "kubectl apply") {
			t.Errorf("%s: %d %s", name, resp.StatusCode, reply)
		}
	}
	if up.count() != 0 || len(w.store.Pending()) != 0 {
		t.Errorf("sent %d, queued %+v", up.count(), w.store.Pending())
	}
}

// Fields of a Secret and its metadata that kubectl create secret doesn't
// write, but a typed client may: labels, annotations, stringData,
// immutable. A field with a value that would be dropped is an error.
func TestKubeProtoSecretJSON(t *testing.T) {
	f := func(n int, b string) string { return string(rune(n<<3|2)) + string(rune(len(b))) + b }
	entry := func(k, v string) string { return f(1, k) + f(2, v) }
	meta := f(1, "s") + f(3, "ns") + f(4, "") + "\x38\x00" + f(8, "") + f(11, entry("app", "x")) + f(12, entry("note", "y"))
	envelope := func(secret string) []byte {
		return []byte("k8s\x00" + f(1, f(1, "v1")+f(2, "Secret")) + f(2, secret) + f(3, "") + f(4, ""))
	}
	got, err := kubeProtoSecretJSON(envelope(f(1, meta) + f(2, entry("k", "\xff\x00")) + f(3, "Opaque") + f(4, entry("s", "t")) + "\x28\x01"))
	want := `{"kind":"Secret","apiVersion":"v1","metadata":{"name":"s","namespace":"ns","labels":{"app":"x"},"annotations":{"note":"y"}},"immutable":true,"data":{"k":"/wA="},"stringData":{"s":"t"},"type":"Opaque"}`
	if err != nil || string(got) != want {
		t.Errorf("got %s (%v)\nwant %s", got, err, want)
	}
	for name, secret := range map[string]string{
		"a uid":                f(1, f(1, "s")+f(5, "1234")),
		"an owner reference":   f(1, f(1, "s")+f(13, f(1, "Pod"))),
		"a creation time":      f(1, f(1, "s")+f(8, "\x08\x01")),
		"a field of no Secret": f(1, f(1, "s")) + f(9, "x"),
		"a fixed64 field":      f(1, f(1, "s")) + "\x1912345678",
	} {
		if got, err := kubeProtoSecretJSON(envelope(secret)); err == nil {
			t.Errorf("%s: read as %s", name, got)
		}
	}
	if _, err := kubeProtoSecretJSON([]byte("k8s\x00" + f(1, f(1, "v1")+f(2, "ConfigMap")) + f(2, f(1, f(1, "s"))))); err == nil {
		t.Error("a ConfigMap was read as a Secret")
	}
}
