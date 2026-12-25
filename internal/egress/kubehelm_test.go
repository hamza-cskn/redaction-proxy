package egress

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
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

// packRelease encodes a release as helm stores it and the API server returns
// it: base64 of base64 of gzip of JSON.
func packRelease(t *testing.T, rel any) string {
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

// unpackRelease decodes a release as helm does, and returns its JSON too.
func unpackRelease(t *testing.T, data string) (helmRel, string) {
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

// helmContact is an address in the release of helmFixture.
const helmContact = "ops.team@acme-tools.io"

// helmFixture is a release with secrets in its values, its manifest and its
// chart's files, and those secrets.
func helmFixture() (rel map[string]any, manifest string, secrets []string, known string) {
	pw, token, known := testkit.Entropy(24, 91), testkit.GitHub(92), testkit.GitHub(93)
	weak, conn := "letmein-2024", "plain-conn-2024"
	manifest = "---\n# Source: web/templates/cm.yaml\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: web\ndata:\n  mode: fast\n" +
		"---\n# Source: web/templates/secret.yaml\napiVersion: v1\nkind: Secret\nmetadata:\n  name: web\n  labels:\n    app: web\ntype: Opaque\n" +
		"data:\n  password: " + base64.StdEncoding.EncodeToString([]byte(weak)) + "\n  \"quoted.key\": \"" + base64.StdEncoding.EncodeToString([]byte(conn)) + "\" # a comment\n" +
		"  contact: " + base64.StdEncoding.EncodeToString([]byte(helmContact)) + "\n" +
		"stringData:\n  conn: " + conn + "\n  notes: |\n    first-line-2024\n    second-line-2024\n  empty: \"\"\n" +
		"---\n# Source: web/templates/deploy.yaml\napiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n"
	binary := append([]byte{0, 1, 2, 0xff, 0xfe, 0, 0x9c}, []byte(known+"\x00\xff")...)
	// JSON in a string, its password with characters JSON escapes.
	odd := `Qu"ote\back-` + testkit.Entropy(20, 94)
	extra, _ := json.Marshal(map[string]any{"mode": "fast", "auth": map[string]any{"password": odd}})
	rel = map[string]any{"name": "web", "version": 1, "namespace": "default",
		"chart": map[string]any{"metadata": map[string]any{"name": "web", "version": "0.1.0"},
			"templates": []helmFile{{"templates/cm.yaml", []byte("kind: ConfigMap\ndata:\n  mode: {{ .Values.mode }}\n  token: " + token + "\n")}},
			"files":     []helmFile{{"logo.bin", binary}}},
		"config": map[string]any{"mode": "fast", "contact": helmContact, "db": map[string]any{"password": pw}, "extra": string(extra)}, "manifest": manifest}
	return rel, manifest, []string{pw, token, known, weak, conn, helmContact, "first-line-2024", "second-line-2024", odd}, known
}

// A helm release reaches the sandbox as a release helm reads: its values,
// its manifest and its chart's files redacted as text, a Secret in the
// manifest by its structure, however plain its values, and the rest as it
// was.
func TestHelmReleaseRedactedInside(t *testing.T) {
	rel, manifest, secrets, known := helmFixture()
	w := strictKubeWorld(t, nil)
	if _, err := w.store.Register(known, marker.Token, store.Origin{Source: store.SourceFile, Rule: "github-token"}); err != nil {
		t.Fatal(err)
	}
	contact := w.alias(helmContact, marker.Email)
	data := helmGet(t, w, helmSecretJSON(packRelease(t, rel)))
	got, js := unpackRelease(t, data)
	noKubeLeak(t, js+got.Manifest, "release", secrets...)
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
			v = strings.Trim(strings.TrimSuffix(v, " # a comment"), `"`)
			dec, err := base64.StdEncoding.DecodeString(v)
			if ms := marker.FindAll(string(dec)); err != nil || len(ms) != 1 || ms[0].End != len(dec) {
				t.Errorf("data line %q: want base64 of a marker", l)
			}
		case "contact":
			dec, err := base64.StdEncoding.DecodeString(v)
			if err != nil || string(dec) != contact || got.Config["contact"] != contact {
				t.Errorf("data line %q (%s), config %v: want the address's stand-in, in base64 under data", l, dec, got.Config["contact"])
			}
		case "conn":
			if ms := marker.FindAll(v); len(ms) != 1 || ms[0].Start != 0 || ms[0].End != len(v) {
				t.Errorf("stringData line %q: want a marker", l)
			}
		}
	}
	if !strings.Contains(got.Manifest, "  notes: |\n    __redacted_") {
		t.Errorf("manifest, want the block under notes as a marker:\n%s", got.Manifest)
	}
	if n := strings.Count(got.Manifest, "\n"); n != strings.Count(manifest, "\n")-1 {
		t.Errorf("manifest has %d lines:\n%s", n, got.Manifest)
	}

	// Read again, it is the same release: what helm rendered from a marker stays.
	again, _ := unpackRelease(t, helmGet(t, w, helmSecretJSON(data)))
	if again.Manifest != got.Manifest || fmt.Sprint(again.Config) != fmt.Sprint(got.Config) {
		t.Errorf("read again, the release changed:\n%s", again.Manifest)
	}
}

// A release with nothing to hide comes back as it was; a Secret in a
// manifest that isn't written a key a line becomes one marker in a comment;
// and what isn't a release helm could read is hidden whole.
func TestHelmReleaseEdges(t *testing.T) {
	w := strictKubeWorld(t, nil)
	plain := packRelease(t, map[string]any{"name": "web", "version": 2, "config": map[string]any{"mode": "fast"}, "manifest": "---\nkind: ConfigMap\ndata:\n  mode: fast\n"})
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
		got, js := unpackRelease(t, helmGet(t, w, helmSecretJSON(packRelease(t, map[string]any{"name": "web", "manifest": "---" + doc + "---\nkind: Service\n"}))))
		noKubeLeak(t, js, name, "letmein-2024")
		rest := strings.TrimSuffix(strings.TrimPrefix(got.Manifest, "---\n#"), "\n---\nkind: Service\n")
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

// pbField is a length-delimited protobuf field.
func pbField(n int, b []byte) []byte {
	return append(binary.AppendUvarint(binary.AppendUvarint(nil, uint64(n)<<3|2), uint64(len(b))), b...)
}

// helmProtobuf is a release Secret as helm's client writes it: protobuf.
func helmProtobuf(release string) string {
	entry := func(k string, v []byte) []byte { return append(pbField(1, []byte(k)), pbField(2, v)...) }
	meta := pbField(1, []byte("sh.helm.release.v1.web.v1"))
	for _, n := range []int{4, 5, 6} {
		meta = append(meta, pbField(n, nil)...) // as the client leaves them: empty
	}
	meta = append(meta, pbField(11, entry("owner", []byte("helm")))...)
	inner, _ := base64.StdEncoding.DecodeString(release)
	secret := append(pbField(1, meta), pbField(2, entry("release", inner))...)
	secret = append(secret, pbField(3, []byte(helmReleaseType))...)
	typeMeta := append(pbField(1, []byte("v1")), pbField(2, []byte("Secret"))...)
	return "k8s\x00" + string(append(pbField(1, typeMeta), pbField(2, secret)...))
}

// sentRelease is the release in the Secret the API server got, as JSON.
func sentRelease(t *testing.T, up *upstream) (map[string]any, string) {
	t.Helper()
	r, sent := up.last(t)
	if ct := r.Header.Get("Content-Type"); ct != "application/json" {
		t.Fatalf("sent as %q", ct)
	}
	var s struct {
		Type     string
		Metadata struct{ Name string }
		Data     map[string]string
	}
	if err := json.Unmarshal([]byte(sent), &s); err != nil || s.Type != helmReleaseType || s.Metadata.Name != "sh.helm.release.v1.web.v1" {
		t.Fatalf("sent %.200q (%v)", sent, err)
	}
	_, js := unpackRelease(t, s.Data["release"])
	var rel map[string]any
	if err := json.Unmarshal([]byte(js), &rel); err != nil {
		t.Fatal(err)
	}
	return rel, js
}

// Helm writes back the release it read: an upgrade marks the release
// before it superseded. On its way to the API server it came from, the
// release gets its real values back, nobody asked, so the record on the
// cluster is the one that was there: values, manifest and chart files, as
// JSON or as helm's client sends it, protobuf.
func TestHelmReleaseWrittenBackReal(t *testing.T) {
	rel, _, secrets, known := helmFixture()
	orig, _ := json.Marshal(rel)
	var want map[string]any
	json.Unmarshal(orig, &want)
	w := strictKubeWorld(t, nil)
	if _, err := w.store.Register(known, marker.Token, store.Origin{Source: store.SourceFile, Rule: "github-token"}); err != nil {
		t.Fatal(err)
	}
	w.alias(helmContact, marker.Email)
	for _, v := range []string{known, helmContact} {
		w.store.Bind(marker.FindAll(mustMarker(t, w, v))[0].ID, store.Binding{Host: "k8s.test", Position: "auth", Ref: "kubeconfig"})
	}
	data := helmGet(t, w, helmSecretJSON(packRelease(t, rel)))
	_, read := unpackRelease(t, data)
	noKubeLeak(t, read, "release read", secrets...)

	up := w.serve(true, jsonHandler(`{"kind":"Status","status":"Success"}`))
	url := endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/secrets/sh.helm.release.v1.web.v1")
	for name, c := range map[string]struct{ ct, body string }{
		"json":     {"application/json", helmSecretJSON(data)},
		"protobuf": {kubeProtobufType, helmProtobuf(data)},
	} {
		resp, reply, err := w.do(http.MethodPut, url, map[string]string{"Content-Type": c.ct, "Accept": kubeProtobufType + ",application/json"}, c.body)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("%s: %v %v %s", name, resp, err, reply)
		}
		got, js := sentRelease(t, up)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: the cluster got another release than it had:\n%s\nwant\n%s", name, js, orig)
		}
		if len(w.store.Pending()) != 0 {
			t.Errorf("%s: an approval was asked for: %+v", name, w.store.Pending())
		}
	}

	// A release with nothing to put back goes on as it is, byte for byte.
	plain := helmProtobuf(packRelease(t, map[string]any{"name": "web", "config": map[string]any{"mode": "fast"}}))
	if resp, _, err := w.do(http.MethodPut, url, map[string]string{"Content-Type": kubeProtobufType}, plain); err != nil || resp.StatusCode != 200 {
		t.Fatalf("%v %v", resp, err)
	}
	if r, sent := up.last(t); sent != plain || r.Header.Get("Content-Type") != kubeProtobufType {
		t.Errorf("a release with nothing to put back was changed")
	}
}

// mustMarker returns the marker of a registered value.
func mustMarker(t *testing.T, w *world, value string) string {
	t.Helper()
	mk, err := w.store.Register(value, marker.Token, store.Origin{Source: store.SourceFile})
	if err != nil {
		t.Fatal(err)
	}
	return mk
}

// A marker that isn't the API server's own (a value of the workspace, in
// the values helm was given) goes into a release by the approval a marker
// in a request body needs, and a release is never written with a marker
// left in it: the write is refused, in base64 too, and nothing reaches the
// API server.
func TestHelmReleaseForeignMarker(t *testing.T) {
	w := strictKubeWorld(t, nil)
	token, mk := bindToken(t, w, "other.test", 95)
	id := marker.FindAll(mk)[0].ID
	up := w.serve(true, jsonHandler(`{"kind":"Status","status":"Success"}`))
	url := endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/secrets")
	rel := map[string]any{"name": "web", "version": 3, "config": map[string]any{"token": mk},
		"manifest": "---\nkind: Secret\ndata:\n  token: " + base64.StdEncoding.EncodeToString([]byte(mk)) + "\n"}
	body := helmProtobuf(packRelease(t, rel))
	post := func() (*http.Response, string) {
		t.Helper()
		resp, reply, err := w.do(http.MethodPost, url, map[string]string{"Content-Type": kubeProtobufType}, body)
		if err != nil {
			t.Fatal(err)
		}
		return resp, reply
	}
	if resp, reply := post(); resp.StatusCode != http.StatusForbidden || up.count() != 0 || !strings.Contains(reply, "helm release") {
		t.Fatalf("before the approval: %d %s (%d requests reached the API server)", resp.StatusCode, reply, up.count())
	}
	if p := w.store.Pending(); len(p) != 1 || p[0].ID != id || p[0].Host != "k8s.test" {
		t.Fatalf("pending: %+v", p)
	}
	approve(t, w, "k8s.test")
	if resp, reply := post(); resp.StatusCode != 200 {
		t.Fatalf("after the approval: %d %s", resp.StatusCode, reply)
	}
	got, js := sentRelease(t, up)
	if cfg, _ := got["config"].(map[string]any); cfg["token"] != token ||
		got["manifest"] != "---\nkind: Secret\ndata:\n  token: "+base64.StdEncoding.EncodeToString([]byte(token))+"\n" || testkit.Markers(js) != 0 {
		t.Errorf("the cluster got %s", js)
	}

	b64 := func(s string, n int) string {
		for ; n > 0; n-- {
			s = base64.StdEncoding.EncodeToString([]byte(s))
		}
		return s
	}
	long := func(s string) string {
		return b64(strings.Repeat("some text ", 6000)+"token: "+s+" and more", 1)
	}
	blobs := func(blob string) string {
		return helmProtobuf(packRelease(t, map[string]any{"name": "web", "config": map[string]any{"blob": blob}}))
	}
	// A base64 run is read whatever its length.
	body = blobs(long(mk))
	if resp, reply := post(); resp.StatusCode != 200 {
		t.Fatalf("a long run: %d %s", resp.StatusCode, reply)
	}
	got, _ = sentRelease(t, up)
	if cfg, _ := got["config"].(map[string]any); cfg["blob"] != long(token) {
		t.Error("the cluster didn't get the value in a long run")
	}

	// A marker that isn't approved for this cluster, in a run of any length, or one under more base64
	// than is read, can't be put back: such a release isn't written. Nor is one whose base64 goes
	// deeper than can be checked.
	n := up.count()
	_, other := bindToken(t, w, "third.test", 96)
	for name, blob := range map[string]string{
		"another one, in a long run": long(other),
		"three levels":               b64("token: "+mk+" and more", 3),
		"too deep":                   b64("nothing here but text, and enough of it to be a run", 9),
	} {
		body = blobs(blob)
		if resp, reply := post(); resp.StatusCode != http.StatusForbidden || up.count() != n {
			t.Errorf("%s: %d %s", name, resp.StatusCode, reply)
		}
	}
}
