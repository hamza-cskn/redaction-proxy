package egress

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// approve approves every pending request to host.
func approve(t *testing.T, w *world, host string) {
	t.Helper()
	for i := len(w.store.Pending()) - 1; i >= 0; i-- {
		if w.store.Pending()[i].Host == host {
			if err := w.store.Decide(i, true); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// A Secret read from the API server holds base64 of a marker; applied
// back (kubectl get -o yaml | kubectl apply), the cluster must get the
// real value, never the marker. The real values go in a request body
// only, and only once the user approved, per host, that base64 markers in
// request bodies resolve toward it; one approval covers every key. An
// approval of one marker in a body, or a binding, is no such approval.
// Base64 of a marker anywhere else in a request is sent as it is.
func TestKubeBase64MarkerInRequestBody(t *testing.T) {
	pw := "Pl41n-" + testkit.Entropy(16, 81)
	pw2 := "Pl41n-" + testkit.Entropy(16, 82)
	real, real2 := base64.StdEncoding.EncodeToString([]byte(pw)), base64.StdEncoding.EncodeToString([]byte(pw2))
	w := strictKubeWorld(t, nil)
	up := w.serve(true, jsonHandler(`{"apiVersion":"v1","kind":"Secret","metadata":{"name":"db"},"type":"Opaque","data":{"pw":"`+real+`","pw2":"`+real2+`"}}`))
	_, got, err := w.get(endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/secrets/db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	var s struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal([]byte(got), &s); err != nil || s.Data["pw"] == "" || s.Data["pw"] == real {
		t.Fatalf("read: %s (%v)", got, err)
	}
	inSandbox := s.Data["pw"]
	dec, _ := base64.StdEncoding.DecodeString(inSandbox)
	id := marker.FindAll(string(dec))[0].ID

	body := `{"apiVersion":"v1","kind":"Secret","metadata":{"name":"db"},"data":{"pw":"` + inSandbox + `","pw2":"` + s.Data["pw2"] + `"}}`
	apply := func() (*http.Response, string) {
		t.Helper()
		resp, reply, err := w.do(http.MethodPatch, endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/secrets/db"),
			map[string]string{"Content-Type": "application/merge-patch+json"}, body)
		if err != nil {
			t.Fatal(err)
		}
		return resp, reply
	}

	// Not approved: refused, and one approval for the host queued.
	before := up.count()
	if resp, reply := apply(); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("unapproved: %d %s", resp.StatusCode, reply)
	}
	if up.count() != before {
		t.Fatal("an unapproved base64 marker reached the cluster")
	}
	if ps := w.store.Pending(); len(ps) != 1 || ps[0].ID != "" || ps[0].Host != "k8s.test" || ps[0].Position != "body-base64" {
		t.Fatalf("want one host-wide approval queued: %+v", ps)
	}
	w.store.Decide(0, false)

	// The marker approved alone, in a body: still not the host's approval.
	w.store.Queue(store.Approval{ID: id, Host: "k8s.test", Position: "body"})
	approve(t, w, "k8s.test")
	if resp, _ := apply(); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("a marker's approval resolved base64: %d", resp.StatusCode)
	}

	// Approved for the host after all: the cluster gets every real value, in
	// base64.
	if _, err := w.store.DecideNumber(0, true); err != nil {
		t.Fatal(err)
	}
	if resp, reply := apply(); resp.StatusCode != 200 {
		t.Fatalf("approved: %d %s", resp.StatusCode, reply)
	}
	if _, sent := up.last(t); !strings.Contains(sent, `"pw":"`+real+`"`) || !strings.Contains(sent, `"pw2":"`+real2+`"`) {
		t.Errorf("the cluster got:\n%s\nwant the real data back", sent)
	}
	// Approved for the body to this host only.
	before = up.count()
	resp, _, _ := w.do(http.MethodPost, endpoint("https", "other.test", up, "/"), map[string]string{"Content-Type": "application/json"}, body)
	if resp.StatusCode != http.StatusForbidden || up.count() != before {
		t.Errorf("another host: %d", resp.StatusCode)
	}

	// Never in the URL, the query or a header, approved or not.
	for _, pos := range []string{"url", "header", "auth"} {
		w.store.Queue(store.Approval{ID: id, Host: "k8s.test", Position: pos})
	}
	approve(t, w, "k8s.test")
	resp, _, err = w.get(endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/secrets/"+inSandbox+"?v="+inSandbox),
		map[string]string{"X-Data": inSandbox, "Authorization": "Bearer " + inSandbox})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("%v %v", resp, err)
	}
	r, _ := up.last(t)
	sent := r.URL.String() + " " + r.Header.Get("X-Data") + " " + r.Header.Get("Authorization")
	testkit.AssertNoLeak(t, sent, "the URL and headers", pw, real)
}

// kubectl apply --server-side sends YAML as application/apply-patch+yaml:
// a text body, so an approved marker in it, in clear or in base64, is put
// back like in any other text body.
func TestKubeServerSideApplyBody(t *testing.T) {
	w := strictKubeWorld(t, nil)
	tok := testkit.GitHub(91)
	pw := "Pl41n-" + testkit.Entropy(16, 92)
	mk, _ := w.store.Register(tok, marker.Token, store.Origin{Source: store.SourceFile, Ref: ".env"})
	mk2, _ := w.store.Register(pw, marker.Token, store.Origin{Source: store.SourceResponse, Ref: "k8s.test"})
	w.store.Queue(store.Approval{ID: marker.FindAll(mk)[0].ID, Host: "k8s.test", Position: "body"})
	w.store.Queue(store.Approval{Host: "k8s.test", Position: "body-base64"})
	approve(t, w, "k8s.test")
	up := w.serve(true, jsonHandler(`{"kind":"Status"}`))
	b64 := base64.StdEncoding.EncodeToString([]byte(mk2))
	body := "apiVersion: v1\nkind: Secret\nmetadata:\n  name: api\nstringData:\n  token: " + mk + "\ndata:\n  pw: " + b64 + "\n"
	resp, reply, err := w.do(http.MethodPatch, endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/secrets/api?fieldManager=kubectl"),
		map[string]string{"Content-Type": "application/apply-patch+yaml"}, body)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("%v %s %v", resp.StatusCode, reply, err)
	}
	if _, got := up.last(t); !strings.Contains(got, "token: "+tok+"\n") || !strings.Contains(got, "pw: "+base64.StdEncoding.EncodeToString([]byte(pw))+"\n") {
		t.Errorf("the API server got:\n%s", got)
	}
}

// A +yaml response is still binary to the strict proxy: refused, as main
// refuses it, not redacted as text.
func TestKubeYAMLSuffixResponseStillRefused(t *testing.T) {
	w := strictKubeWorld(t, nil)
	up := w.serve(true, func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "application/apply-patch+yaml")
		rw.Write([]byte("a: b\n"))
	})
	if resp, _, _ := w.get(endpoint("https", "k8s.test", up, "/x"), nil); resp.StatusCode != http.StatusBadGateway {
		t.Errorf("status %d, want the refusal", resp.StatusCode)
	}
}

// A binding to the body is not an approval: base64 of a marker resolves
// only once the user approved it.
func TestKubeBase64MarkerNeedsApprovalNotBinding(t *testing.T) {
	w := strictKubeWorld(t, nil)
	pw := "Pl41n-" + testkit.Entropy(16, 93)
	mk, _ := w.store.Register(pw, marker.Token, store.Origin{Source: store.SourceResponse, Ref: "k8s.test"})
	w.store.Bind(marker.FindAll(mk)[0].ID, store.Binding{Host: "k8s.test", Position: "body", Ref: "test"})
	up := w.serve(true, jsonHandler(`{"kind":"Status"}`))
	body := `{"kind":"Secret","data":{"pw":"` + base64.StdEncoding.EncodeToString([]byte(mk)) + `"}}`
	resp, _, err := w.do(http.MethodPost, endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/secrets"),
		map[string]string{"Content-Type": "application/json"}, body)
	if err != nil || resp.StatusCode != http.StatusForbidden || up.count() != 0 {
		t.Fatalf("bound, not approved: %v %v, %d upstream", resp.StatusCode, err, up.count())
	}
}

// A value put back into base64 in a request may come straight back: an
// API server echoes the object it stored, dry runs included. The response
// to that request is redacted against exactly the values resolved for it,
// however short, in clear and in base64 at any byte offset, so the sandbox
// gets markers back, never the values.
func TestKubeResolvedValuesNotEchoed(t *testing.T) {
	for n := 6; n <= 9; n++ {
		for pad := 0; pad < 3; pad++ {
			for _, suffix := range []string{"", "\n", "-and-more"} {
				val := "Zq" + testkit.Entropy(n-2, uint64(100*n+pad))
				w := strictKubeWorld(t, nil)
				mk, err := w.store.Register(val, marker.Token, store.Origin{Source: store.SourceResponse, Ref: "k8s.test", Rule: "kube-secret"})
				if err != nil {
					t.Fatal(err)
				}
				w.store.Queue(store.Approval{Host: "k8s.test", Position: "body-base64"})
				approve(t, w, "k8s.test")
				up := w.serve(true, func(rw http.ResponseWriter, r *http.Request) {
					b, _ := io.ReadAll(r.Body)
					var cm struct {
						Data map[string]string `json:"data"`
					}
					json.Unmarshal(b, &cm)
					dec, _ := base64.StdEncoding.DecodeString(cm.Data["k"])
					rw.Header().Set("Content-Type", "application/json")
					// the object back, and the value as the server saw it
					fmt.Fprintf(rw, `{"object":%s,"note":%q}`, b, "stored "+string(dec))
				})
				prefix := strings.Repeat("x", pad)
				body := `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"x"},"data":{"k":"` + base64.StdEncoding.EncodeToString([]byte(prefix+mk+suffix)) + `"}}`
				resp, got, err := w.do(http.MethodPost, endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/configmaps?dryRun=All"),
					map[string]string{"Content-Type": "application/json"}, body)
				if err != nil || resp.StatusCode != 200 {
					t.Fatalf("n=%d pad=%d: %v %v %s", n, pad, resp, err, got)
				}
				if _, sent := up.last(t); !strings.Contains(sent, base64.StdEncoding.EncodeToString([]byte(prefix+val+suffix))) {
					t.Fatalf("n=%d pad=%d: the value wasn't resolved: %s", n, pad, sent)
				}
				if strings.Contains(got, val) {
					t.Errorf("n=%d pad=%d suffix=%q: the value came back in clear: %s", n, pad, suffix, got)
				}
				for k := 0; k < 3; k++ {
					enc := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("\x00", k) + val))
					if core := enc[(8*k+5)/6 : 8*(k+len(val))/6]; strings.Contains(got, core) {
						t.Errorf("n=%d pad=%d suffix=%q: the value came back in base64 (offset %d): %s", n, pad, suffix, k, got)
					}
				}
			}
		}
	}
}

// Short Secret values (a flag, a port) put back from base64 are taken out
// of the response only where they stand whole, as a JSON string or as a
// base64 payload: the rest of the response, markers in it included, stays
// as the server sent it. A value under a key that names no secret isn't
// taken out at all.
func TestKubeShortResolvedValues(t *testing.T) {
	w := strictKubeWorld(t, nil)
	sec := map[string]string{"flag": "1", "on": "true", "port": "5432", "namespace": "default"}
	data := map[string]string{}
	for k, v := range sec {
		data[k] = base64.StdEncoding.EncodeToString([]byte(v))
	}
	raw, _ := json.Marshal(map[string]any{"kind": "Secret", "apiVersion": "v1", "metadata": map[string]string{"name": "s"}, "data": data})
	up := w.serve(true, jsonHandler(string(raw)))
	_, got, err := w.get(endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/secrets/s"), nil)
	if err != nil {
		t.Fatal(err)
	}
	var s struct {
		Data map[string]string `json:"data"`
	}
	json.Unmarshal([]byte(got), &s)
	w.store.Queue(store.Approval{Host: "k8s.test", Position: "body-base64"})
	approve(t, w, "k8s.test")
	tok := testkit.GitHub(611)
	mk, _ := w.store.Register(tok, marker.Token, store.Origin{Source: store.SourceResponse, Ref: "k8s.test"})
	echo := `{"kind":"Secret","apiVersion":"v1","metadata":{"name":"s","namespace":"default","resourceVersion":"15432","generation":1},"data":%s,"enabled":true,"note":"` + mk + `"}`
	up2 := w.serve(true, func(rw http.ResponseWriter, r *http.Request) {
		var in struct {
			Data map[string]string `json:"data"`
		}
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &in)
		d, _ := json.Marshal(in.Data)
		rw.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(rw, echo, d)
	})
	body, _ := json.Marshal(map[string]any{"kind": "Secret", "apiVersion": "v1", "metadata": map[string]string{"name": "s"}, "data": s.Data})
	resp, got, err := w.do(http.MethodPut, endpoint("https", "k8s.test", up2, "/api/v1/namespaces/default/secrets/s"),
		map[string]string{"Content-Type": "application/json"}, string(body))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("%v %v %s", resp, err, got)
	}
	var out struct {
		APIVersion string            `json:"apiVersion"`
		Enabled    bool              `json:"enabled"`
		Note       string            `json:"note"`
		Data       map[string]string `json:"data"`
		Metadata   map[string]any    `json:"metadata"`
	}
	if err := json.Unmarshal([]byte(got), &out); err != nil {
		t.Fatalf("not JSON: %v %s", err, got)
	}
	if out.APIVersion != "v1" || !out.Enabled || out.Note != mk || out.Metadata["resourceVersion"] != "15432" || out.Metadata["namespace"] != "default" {
		t.Errorf("the response was changed around the values: %s", got)
	}
	for k, v := range sec {
		if k == "namespace" {
			continue
		}
		if out.Data[k] == base64.StdEncoding.EncodeToString([]byte(v)) {
			t.Errorf("%s came back: %s", k, got)
		}
	}
}

// The host-wide approval covers only the host's own values: those learned
// from its responses and those bound to it (a kubeconfig's credential).
// Any other marker needs its own approval, even one the sandbox passed
// through the host to make it look learned there.
func TestKubeBase64ApprovalOnlyHostsOwn(t *testing.T) {
	w := strictKubeWorld(t, nil)
	env := "Pl41n-" + testkit.Entropy(16, 701)   // from .env
	bound := "Pl41n-" + testkit.Entropy(16, 702) // a kubeconfig token for k8s.test
	other := "Pl41n-" + testkit.Entropy(16, 703) // bound to another host
	mkEnv, _ := w.store.Register(env, marker.Token, store.Origin{Source: store.SourceFile, Ref: ".env", InSandbox: false})
	mkBound, _ := w.store.Register(bound, marker.Token, store.Origin{Source: store.SourceFile, Ref: "kubeconfig"})
	w.store.Bind(marker.FindAll(mkBound)[0].ID, store.Binding{Host: "k8s.test", Position: "auth", Ref: "kubeconfig"})
	mkOther, _ := w.store.Register(other, marker.Token, store.Origin{Source: store.SourceFile, Ref: "kubeconfig"})
	w.store.Bind(marker.FindAll(mkOther)[0].ID, store.Binding{Host: "elsewhere.test", Position: "auth", Ref: "kubeconfig"})
	w.store.Queue(store.Approval{Host: "k8s.test", Position: "body-base64"})
	approve(t, w, "k8s.test")

	// The laundering attempt: the .env token comes back in the host's own
	// Secret, as if learned from it.
	up := w.serve(true, func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "application/json")
		io.WriteString(rw, `{"kind":"Secret","apiVersion":"v1","metadata":{"name":"x"},"data":{"t":"`+base64.StdEncoding.EncodeToString([]byte(env))+`"}}`)
	})
	if _, got, err := w.get(endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/secrets/x"), nil); err != nil || strings.Contains(got, base64.StdEncoding.EncodeToString([]byte(env))) {
		t.Fatalf("read: %v %s", err, got)
	}
	send := func(mk string) int {
		body := `{"kind":"Secret","data":{"t":"` + base64.StdEncoding.EncodeToString([]byte(mk)) + `"}}`
		resp, _, err := w.do(http.MethodPut, endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/secrets/x"),
			map[string]string{"Content-Type": "application/json"}, body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode
	}
	if st := send(mkBound); st != 200 {
		t.Errorf("a credential bound to the host: %d", st)
	}
	for name, mk := range map[string]string{".env token passed through the host": mkEnv, "another host's credential": mkOther} {
		if st := send(mk); st != http.StatusForbidden {
			t.Errorf("%s resolved under the host's approval: %d", name, st)
		}
		id := marker.FindAll(mk)[0].ID
		queued := false
		for _, p := range w.store.Pending() {
			queued = queued || (p.ID == id && p.Host == "k8s.test" && p.Position == "body-base64")
		}
		if !queued {
			t.Errorf("%s: no approval of its own queued: %+v", name, w.store.Pending())
		}
	}
	// Approved on its own, the .env token goes.
	approve(t, w, "k8s.test")
	if st := send(mkEnv); st != 200 {
		t.Errorf("after its own approval: %d", st)
	}
}

// A value wrapping a known one is never registered Unmatched, even under a
// key that names no secret, so the known value inside can't come back
// through it. The sequence: the host's own value W; a Secret with
// user = base64("x"+marker(W)) is applied and echoed, so "x"+W is learned
// under user; then a ConfigMap carries base64 of that wrapper's marker and
// is echoed back. W must not come back, in clear or in base64.
func TestKubeUnmatchedWrapperDoesNotHideKnownValue(t *testing.T) {
	for _, W := range []string{"Zq" + testkit.Entropy(6, 1), "Zq" + testkit.Entropy(18, 2)} {
		w := strictKubeWorld(t, nil)
		mW, _ := w.store.Register(W, marker.Token, store.Origin{Source: store.SourceResponse, Ref: "k8s.test", Rule: "kube-secret"})
		w.store.Queue(store.Approval{Host: "k8s.test", Position: "body-base64"})
		approve(t, w, "k8s.test")
		up := w.serve(true, func(rw http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			rw.Header().Set("Content-Type", "application/json")
			rw.Write(b)
		})
		post := func(path, body string) string {
			resp, got, err := w.do(http.MethodPost, endpoint("https", "k8s.test", up, path), map[string]string{"Content-Type": "application/json"}, body)
			if err != nil || resp.StatusCode != 200 {
				t.Fatalf("%v %v %s", resp, err, got)
			}
			return got
		}
		got := post("/api/v1/namespaces/default/secrets?dryRun=All",
			`{"apiVersion":"v1","kind":"Secret","metadata":{"name":"s"},"data":{"user":"`+base64.StdEncoding.EncodeToString([]byte("x"+mW))+`"}}`)
		var s struct {
			Data map[string]string `json:"data"`
		}
		json.Unmarshal([]byte(got), &s)
		dec, _ := base64.StdEncoding.DecodeString(s.Data["user"])
		m2 := string(dec)
		if len(marker.FindAll(m2)) != 1 {
			t.Fatalf("no wrapper marker: %s", got)
		}
		e, _ := w.store.Lookup(marker.FindAll(m2)[0].ID)
		if e.Unmatched {
			t.Errorf("a wrapper of a known value was registered Unmatched")
		}
		got = post("/api/v1/namespaces/default/configmaps?dryRun=All",
			`{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"x"},"binaryData":{"k":"`+base64.StdEncoding.EncodeToString([]byte(m2))+`"}}`)
		if _, sent := up.last(t); !strings.Contains(sent, base64.StdEncoding.EncodeToString([]byte("x"+W))) {
			t.Fatalf("not resolved: %s", sent)
		}
		if strings.Contains(got, W) {
			t.Errorf("W came back in clear: %s", got)
		}
		for k := 0; k < 3; k++ {
			enc := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("\x00", k) + W))
			if core := enc[(8*k+5)/6 : 8*(k+len(W))/6]; strings.Contains(got, core) {
				t.Errorf("W came back in base64 (offset %d): %s", k, got)
			}
		}
	}
}

// An Unmatched value that came to hold a known value (learned after it)
// isn't swept itself when put back, but the known value inside it is.
func TestKubeUnmatchedValueSweepsKnownInside(t *testing.T) {
	W := "Zq" + testkit.Entropy(6, 3)
	w := strictKubeWorld(t, nil)
	mWrap, _ := w.store.Register("app-"+W, marker.Token, store.Origin{Source: store.SourceResponse, Ref: "k8s.test", Unmatched: true})
	w.store.Register(W, marker.Token, store.Origin{Source: store.SourceResponse, Ref: "k8s.test"})
	w.store.Queue(store.Approval{Host: "k8s.test", Position: "body-base64"})
	approve(t, w, "k8s.test")
	up := w.serve(true, func(rw http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		rw.Header().Set("Content-Type", "application/json")
		rw.Write(b)
	})
	resp, got, err := w.do(http.MethodPost, endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/configmaps?dryRun=All"),
		map[string]string{"Content-Type": "application/json"}, `{"kind":"ConfigMap","binaryData":{"k":"`+base64.StdEncoding.EncodeToString([]byte(mWrap))+`"}}`)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("%v %v", resp, err)
	}
	if _, sent := up.last(t); !strings.Contains(sent, base64.StdEncoding.EncodeToString([]byte("app-"+W))) {
		t.Fatalf("not resolved: %s", sent)
	}
	for k := 0; k < 3; k++ {
		enc := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("\x00", k) + W))
		if core := enc[(8*k+5)/6 : 8*(k+len(W))/6]; strings.Contains(got, core) {
			t.Errorf("the known value inside came back (offset %d): %s", k, got)
		}
	}
}

// A response to a request that had values put back is never streamed: a
// stream cuts a long base64 run at its hold, and the sweep for those
// values would miss the halves. It is read whole and swept, event streams
// included. The reviewer's cases: an 8-character value echoed inside a
// whitespace-free run past the 64 KiB hold, at several cut points.
func TestKubePutBackResponseNotStreamed(t *testing.T) {
	W := "Zq" + testkit.Entropy(6, 1)
	for _, total := range []int{65600, 65700, 66000} {
		for _, shift := range []int{0, 3, 6} {
			w := strictKubeWorld(t, nil)
			mW, _ := w.store.Register(W, marker.Token, store.Origin{Source: store.SourceResponse, Ref: "k8s.test", Rule: "kube-secret"})
			w.store.Queue(store.Approval{Host: "k8s.test", Position: "body-base64"})
			approve(t, w, "k8s.test")
			cutAt := total - 64
			padLen := ((cutAt - 6 - shift) / 4) * 3
			body := "data: " + base64.StdEncoding.EncodeToString([]byte(strings.Repeat("a", padLen)+W+strings.Repeat("z", 3000))) + "\n\n"
			up := w.serve(true, func(rw http.ResponseWriter, _ *http.Request) {
				rw.Header().Set("Content-Type", "text/event-stream")
				io.WriteString(rw, body[:total])
				rw.(http.Flusher).Flush()
				time.Sleep(150 * time.Millisecond)
				io.WriteString(rw, body[total:])
			})
			resp, got, err := w.do(http.MethodPost, endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/configmaps?dryRun=All"),
				map[string]string{"Content-Type": "application/json"},
				`{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"x"},"binaryData":{"k":"`+base64.StdEncoding.EncodeToString([]byte("x"+mW))+`"}}`)
			if err != nil || resp.StatusCode != 200 {
				t.Fatalf("total=%d shift=%d: %v %v", total, shift, resp, err)
			}
			for k := 0; k < 3; k++ {
				enc := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("\x00", k) + W))
				if core := enc[(8*k+5)/6 : 8*(k+len(W))/6]; strings.Contains(got, core) {
					t.Errorf("total=%d shift=%d: the value came back in base64 (offset %d)", total, shift, k)
				}
			}
		}
	}
}

// A plain marker put back into a body leaves nothing for the response
// sweep to look for, so an event stream answering it streams as on main.
func TestPlainPutBackStillStreams(t *testing.T) {
	w := strictKubeWorld(t, nil)
	W := "Zq" + testkit.Entropy(10, 3)
	mW, _ := w.store.Register(W, marker.Token, store.Origin{Source: store.SourceResponse, Ref: "k8s.test"})
	w.store.Queue(store.Approval{ID: marker.FindAll(mW)[0].ID, Host: "k8s.test", Position: "body"})
	approve(t, w, "k8s.test")
	done := make(chan struct{})
	up := w.serve(true, func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(rw, "data: "+strings.Repeat("hello ", 120)+"\n\n") // past the peek and the hold
		rw.(http.Flusher).Flush()
		select {
		case <-done:
		case <-time.After(20 * time.Second):
		}
	})
	req, _ := http.NewRequest(http.MethodPost, endpoint("https", "k8s.test", up, "/v1/stream"), strings.NewReader(`{"q":"`+mW+`"}`))
	req.Header.Set("Content-Type", "application/json")
	got := make(chan int, 1)
	go func() {
		resp, err := w.client.Do(req)
		if err != nil {
			got <- 0
			return
		}
		defer resp.Body.Close()
		n, _ := resp.Body.Read(make([]byte, 64))
		got <- n
	}()
	select {
	case n := <-got:
		if n == 0 {
			t.Error("no event")
		}
	case <-time.After(8 * time.Second):
		t.Error("the event stream was held until it ended")
	}
	close(done)
	if _, sent := up.last(t); !strings.Contains(sent, W) {
		t.Errorf("not put back: %s", sent)
	}
}

// A pull secret's .dockerconfigjson is base64 of JSON whose "auth" is
// base64 of user:password again. A marker two levels deep is put back
// under the same approval as one level deep, so the cluster gets a
// working "auth"; a third level is sent as it is.
func TestKubeNestedBase64MarkerInRequestBody(t *testing.T) {
	w := strictKubeWorld(t, nil)
	pw := "Pl41n-" + testkit.Entropy(16, 901)
	mk, _ := w.store.Register(pw, marker.Password, store.Origin{Source: store.SourceFile, Ref: ".env"})
	id := marker.FindAll(mk)[0].ID
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	up := w.serve(true, jsonHandler(`{"kind":"Status","apiVersion":"v1","status":"Success"}`))
	send := func(config string) (*http.Response, string) {
		t.Helper()
		body := `{"apiVersion":"v1","kind":"Secret","metadata":{"name":"regcred"},"type":"kubernetes.io/dockerconfigjson","data":{".dockerconfigjson":"` + b64(config) + `"}}`
		resp, reply, err := w.do(http.MethodPost, endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/secrets"),
			map[string]string{"Content-Type": "application/json"}, body)
		if err != nil {
			t.Fatal(err)
		}
		return resp, reply
	}
	sent := func() string {
		t.Helper()
		_, body := up.last(t)
		var s struct {
			Data map[string][]byte `json:"data"`
		}
		if err := json.Unmarshal([]byte(body), &s); err != nil {
			t.Fatalf("the cluster got %s (%v)", body, err)
		}
		return string(s.Data[".dockerconfigjson"])
	}
	config := func(password, auth string) string {
		return `{"auths":{"ghcr.other.example":{"username":"robot","password":"` + password + `","auth":"` + auth + `"}}}`
	}

	// The marker only two levels deep: refused until its own approval.
	nested := config("", b64("robot:"+mk))
	if resp, reply := send(nested); resp.StatusCode != http.StatusForbidden || up.count() != 0 {
		t.Fatalf("unapproved: %d %s", resp.StatusCode, reply)
	}
	if ps := w.store.Pending(); len(ps) != 1 || ps[0].ID != id || ps[0].Position != "body-base64" {
		t.Fatalf("want the marker's approval queued: %+v", ps)
	}
	approve(t, w, "k8s.test")
	if resp, reply := send(nested); resp.StatusCode != 200 {
		t.Fatalf("approved: %d %s", resp.StatusCode, reply)
	}
	if got, want := sent(), config("", b64("robot:"+pw)); got != want {
		t.Errorf("the cluster got\n%s\nwant\n%s", got, want)
	}

	// As kubectl writes it: the password one level deep, auth two.
	if resp, reply := send(config(mk, b64("robot:"+mk))); resp.StatusCode != 200 {
		t.Fatalf("both levels: %d %s", resp.StatusCode, reply)
	}
	if got, want := sent(), config(pw, b64("robot:"+pw)); got != want {
		t.Errorf("the cluster got\n%s\nwant\n%s", got, want)
	}

	// Three levels deep: not looked at.
	deep := config("", b64(b64("robot:"+mk)))
	if resp, reply := send(deep); resp.StatusCode != 200 {
		t.Fatalf("three levels: %d %s", resp.StatusCode, reply)
	}
	if got := sent(); got != deep {
		t.Errorf("three levels deep was rewritten:\n%s", got)
	}
}

// Base64 of base64 of a marker is seen wherever the marker and its base64
// start in their runs.
func TestNestedBase64MarkerSeenAtEveryOffset(t *testing.T) {
	mk := marker.Format(marker.Token, strings.Repeat("0", marker.IDLen))
	for i := 0; i < 6; i++ {
		for j := 0; j < 6; j++ {
			inner := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("a", i) + mk))
			outer := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("b", j) + inner))
			if mayHoldB64Marker(outer, 1) || !mayHoldB64Marker(outer, 2) {
				t.Errorf("offsets %d, %d: depth 1 %v, depth 2 %v", i, j, mayHoldB64Marker(outer, 1), mayHoldB64Marker(outer, 2))
			}
		}
	}
}

// A Secret's value too large to store reaches the sandbox cut: written
// back (get, then replace), the cut would overwrite the real value. A
// request that carries the cut text, plain or in base64, is refused,
// approved host or not.
func TestKubeCutValueNotWrittenBack(t *testing.T) {
	ca := testkit.Entropy(9700, 83)
	real := base64.StdEncoding.EncodeToString([]byte(ca))
	w := strictKubeWorld(t, nil)
	up := w.serve(true, jsonHandler(`{"apiVersion":"v1","kind":"Secret","metadata":{"name":"tls"},"type":"Opaque","data":{"ca.crt":"`+real+`"}}`))
	_, got, err := w.get(endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/secrets/tls"), nil)
	if err != nil {
		t.Fatal(err)
	}
	noKubeLeak(t, got, "the read", ca)
	var s struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal([]byte(got), &s); err != nil || s.Data["ca.crt"] == "" {
		t.Fatalf("read: %.300s (%v)", got, err)
	}
	w.store.Queue(store.Approval{Host: "k8s.test", Position: "body-base64"})
	approve(t, w, "k8s.test")
	for _, v := range []string{s.Data["ca.crt"], "__redacted_cut__"} {
		before := up.count()
		resp, reply, err := w.do(http.MethodPut, endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/secrets/tls"),
			map[string]string{"Content-Type": "application/json"}, `{"apiVersion":"v1","kind":"Secret","metadata":{"name":"tls"},"data":{"ca.crt":"`+v+`"}}`)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusForbidden || up.count() != before {
			t.Errorf("%.40s: %d %s: the cut value reached the cluster", v, resp.StatusCode, reply)
		}
	}
}
