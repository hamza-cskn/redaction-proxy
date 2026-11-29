package egress

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// helmFile is a template or file of a chart, as helm reads it.
type helmFile struct {
	Name string `json:"name"`
	Data []byte `json:"data"`
}

// helmRel is what helm reads of a release.
type helmRel struct {
	Name  string `json:"name"`
	Chart struct {
		Templates []helmFile `json:"templates"`
		Files     []helmFile `json:"files"`
	} `json:"chart"`
	Config   map[string]any `json:"config"`
	Manifest string         `json:"manifest"`
	Version  int            `json:"version"`
}

// helmPack encodes a release as helm stores it and the API server returns
// it: base64 of base64 of gzip of JSON.
func helmPack(t *testing.T, rel any) string {
	t.Helper()
	js, err := json.Marshal(rel)
	if err != nil {
		t.Fatal(err)
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write(js)
	zw.Close()
	return base64.StdEncoding.EncodeToString([]byte(base64.StdEncoding.EncodeToString(gz.Bytes())))
}

// helmUnpack decodes a release as helm does, and returns its JSON too.
func helmUnpack(t *testing.T, data string) (helmRel, string) {
	t.Helper()
	var rel helmRel
	inner, err := base64.StdEncoding.DecodeString(data)
	if err != nil {
		t.Fatalf("the Secret's value is not base64: %v", err)
	}
	raw, err := base64.StdEncoding.DecodeString(string(inner))
	if err != nil {
		t.Fatalf("the release is not base64: %v (%.80q)", err, inner)
	}
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("the release is not gzip: %v", err)
	}
	js, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(js, &rel); err != nil {
		t.Fatalf("helm can't read the release: %v\n%s", err, js)
	}
	return rel, string(js)
}

func helmSecretJSON(release string) string {
	return `{"kind":"Secret","apiVersion":"v1","metadata":{"name":"sh.helm.release.v1.web.v1","labels":{"owner":"helm"}},"type":"helm.sh/release.v1","data":{"release":"` + release + `"}}`
}

// helmGet reads a release Secret through the proxy and returns its value.
func helmGet(t *testing.T, w *world, body string) string {
	t.Helper()
	up := w.serve(true, jsonHandler(body))
	resp, got, err := w.get(endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/secrets/sh.helm.release.v1.web.v1"), nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("%v %v", resp, err)
	}
	var s struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal([]byte(got), &s); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, got)
	}
	return s.Data["release"]
}

// A helm release reaches the sandbox as a release helm reads: its values,
// its manifest and its chart's files redacted as text, a Secret in the
// manifest by its structure, however plain its values, and the rest as it
// was.
func TestHelmReleaseRedactedInside(t *testing.T) {
	pw, token, known := testkit.Entropy(24, 91), testkit.GitHub(92), testkit.GitHub(93)
	weak, conn, block := "letmein-2024", "plain-conn-2024", "first-line-2024\nsecond-line-2024"
	manifest := "---\n# Source: web/templates/cm.yaml\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: web\ndata:\n  mode: fast\n" +
		"---\n# Source: web/templates/secret.yaml\napiVersion: v1\nkind: Secret\nmetadata:\n  name: web\n  labels:\n    app: web\ntype: Opaque\n" +
		"data:\n  password: " + base64.StdEncoding.EncodeToString([]byte(weak)) + "\n  \"quoted.key\": \"" + base64.StdEncoding.EncodeToString([]byte(conn)) + "\" # a comment\n" +
		"stringData:\n  conn: " + conn + "\n  notes: |\n    first-line-2024\n    second-line-2024\n  empty: \"\"\n" +
		"---\n# Source: web/templates/deploy.yaml\napiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n"
	binary := append([]byte{0, 1, 2, 0xff, 0xfe, 0, 0x9c}, []byte(known+"\x00\xff")...)
	rel := map[string]any{"name": "web", "version": 1, "namespace": "default",
		"chart": map[string]any{"metadata": map[string]any{"name": "web", "version": "0.1.0"},
			"templates": []helmFile{{"templates/cm.yaml", []byte("kind: ConfigMap\ndata:\n  mode: {{ .Values.mode }}\n  token: " + token + "\n")}},
			"files":     []helmFile{{"logo.bin", binary}}},
		"config": map[string]any{"mode": "fast", "db": map[string]any{"password": pw}}, "manifest": manifest}
	w := strictKubeWorld(t, nil)
	if _, err := w.store.Register(known, marker.Token, store.Origin{Source: store.SourceFile, Rule: "github-token"}); err != nil {
		t.Fatal(err)
	}
	data := helmGet(t, w, helmSecretJSON(helmPack(t, rel)))
	got, js := helmUnpack(t, data)
	noKubeLeak(t, js+got.Manifest, "release", pw, token, known, weak, conn, "first-line-2024", "second-line-2024", block)
	if got.Name != "web" || got.Version != 1 || got.Config["mode"] != "fast" {
		t.Errorf("the release changed where nothing is secret: %s", js)
	}
	if db, _ := got.Config["db"].(map[string]any); db == nil || testkit.Markers(fmt.Sprint(db["password"])) != 1 {
		t.Errorf("config: %v, want the password as a marker", got.Config)
	}
	if tpl := string(got.Chart.Templates[0].Data); !strings.HasPrefix(tpl, "kind: ConfigMap\ndata:\n  mode: {{ .Values.mode }}\n  token: __redacted_") {
		t.Errorf("template: %q, want its text with the token as a marker", tpl)
	}
	if f := string(got.Chart.Files[0].Data); len(marker.FindAll(f)) != 1 {
		t.Errorf("binary file: %q, want one marker", f)
	}
	for _, keep := range []string{"# Source: web/templates/cm.yaml\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: web\ndata:\n  mode: fast\n---\n",
		"kind: Secret\nmetadata:\n  name: web\n  labels:\n    app: web\ntype: Opaque\ndata:\n  password: ", "  empty: \"\"\n---\n",
		"---\n# Source: web/templates/deploy.yaml\napiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n"} {
		if !strings.Contains(got.Manifest, keep) {
			t.Errorf("manifest lost %q:\n%s", keep, got.Manifest)
		}
	}
	// Each value of the Secret is one marker, in base64 under data.
	for _, l := range strings.Split(got.Manifest, "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(l), ": ")
		switch k {
		case "password", `"quoted.key"`:
			dec, err := base64.StdEncoding.DecodeString(v)
			if ms := marker.FindAll(string(dec)); err != nil || len(ms) != 1 || ms[0].End != len(dec) {
				t.Errorf("data line %q: want base64 of a marker", l)
			}
		case "conn", "notes":
			if ms := marker.FindAll(v); len(ms) != 1 || ms[0].Start != 0 || ms[0].End != len(v) {
				t.Errorf("stringData line %q: want a marker", l)
			}
		}
	}
	if n := strings.Count(got.Manifest, "\n"); n != strings.Count(manifest, "\n")-2 {
		t.Errorf("manifest has %d lines:\n%s", n, got.Manifest)
	}

	// Read again, it is the same release: what helm rendered from a marker stays.
	again, _ := helmUnpack(t, helmGet(t, w, helmSecretJSON(data)))
	if again.Manifest != got.Manifest || fmt.Sprint(again.Config) != fmt.Sprint(got.Config) {
		t.Errorf("read again, the release changed:\n%s", again.Manifest)
	}
}

// A release with nothing to hide comes back as it was; a Secret in a
// manifest that isn't written a key a line becomes one marker in a comment;
// and what isn't a release helm could read is hidden whole.
func TestHelmReleaseEdges(t *testing.T) {
	w := strictKubeWorld(t, nil)
	plain := helmPack(t, map[string]any{"name": "web", "version": 2, "config": map[string]any{"mode": "fast"}, "manifest": "---\nkind: ConfigMap\ndata:\n  mode: fast\n"})
	if got := helmGet(t, w, helmSecretJSON(plain)); got != plain {
		t.Errorf("a release with nothing to hide changed")
	}
	for name, doc := range map[string]string{
		"flow":   "\napiVersion: v1\nkind: Secret\nmetadata: {name: web}\ndata: {password: bGV0bWVpbi0yMDI0}\n",
		"json":   "\n{\"apiVersion\":\"v1\",\"kind\":\"Secret\",\"stringData\":{\"password\":\"letmein-2024\"}}\n",
		"list":   "\napiVersion: v1\nkind: List\nitems:\n- kind: Secret\n  stringData:\n    password: letmein-2024\n",
		"anchor": "\napiVersion: v1\nkind: Secret\nstringData:\n  password: &pw letmein-2024\n",
		"nested": "\napiVersion: v1\nkind: Secret\nstringData:\n    password: letmein-2024\n  odd: letmein-2024\n",
	} {
		got, js := helmUnpack(t, helmGet(t, w, helmSecretJSON(helmPack(t, map[string]any{"name": "web", "manifest": "---" + doc + "---\nkind: Service\n"}))))
		noKubeLeak(t, js, name, "letmein-2024")
		rest := strings.TrimSuffix(strings.TrimPrefix(got.Manifest, "---\n# "), "\n---\nkind: Service\n")
		if ms := marker.FindAll(rest); len(ms) != 1 || ms[0].Start != 0 || ms[0].End != len(rest) {
			t.Errorf("%s: manifest %q, want the Secret as one marker in a comment", name, got.Manifest)
		}
	}
	for name, v := range map[string]string{"not gzip or JSON": base64.StdEncoding.EncodeToString([]byte("letmein-2024 and more text")), "not base64": "letmein-2024 !!"} {
		got := helmGet(t, w, helmSecretJSON(base64.StdEncoding.EncodeToString([]byte(v))))
		dec, err := base64.StdEncoding.DecodeString(got)
		if ms := marker.FindAll(string(dec)); err != nil || len(ms) != 1 || ms[0].End != len(dec) {
			t.Errorf("%s: %q, want base64 of one marker", name, got)
		}
	}
}

// What helm writes goes to the API server as it is: the proxy doesn't
// open a release on the way out, so the bytes helm packed arrive, a marker
// among them included.
func TestHelmReleaseWrittenAsItIs(t *testing.T) {
	w := strictKubeWorld(t, nil)
	_, mk := bindToken(t, w, "other.test", 95)
	body := helmSecretJSON(helmPack(t, map[string]any{"name": "web", "version": 3, "config": map[string]any{"token": mk}, "manifest": "---\nkind: Secret\nstringData:\n  token: " + mk + "\n"}))
	up := w.serve(true, jsonHandler(`{"kind":"Status","status":"Success"}`))
	for _, method := range []string{http.MethodPost, http.MethodPut} {
		resp, reply, err := w.do(method, endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/secrets"), map[string]string{"Content-Type": "application/json"}, body)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("%s: %v %v %s", method, resp, err, reply)
		}
		if _, sent := up.last(t); sent != body {
			t.Errorf("%s: the release was changed on its way to the API server", method)
		}
	}
}
