package egress

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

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
// real value, never the marker. The real value goes in a request body
// only, only once the user approved that marker toward that host, and
// base64 of a marker anywhere else in a request is sent as it is.
func TestKubeBase64MarkerInRequestBody(t *testing.T) {
	pw := "Pl41n-" + testkit.Entropy(16, 81)
	real := base64.StdEncoding.EncodeToString([]byte(pw))
	w, _ := strictWorld(t, kubePolicy)
	up := w.serve(true, jsonHandler(`{"apiVersion":"v1","kind":"Secret","metadata":{"name":"db"},"type":"Opaque","data":{"pw":"`+real+`"}}`))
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

	body := `{"apiVersion":"v1","kind":"Secret","metadata":{"name":"db"},"data":{"pw":"` + inSandbox + `"}}`
	apply := func() (*http.Response, string) {
		t.Helper()
		resp, reply, err := w.do(http.MethodPatch, endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/secrets/db"),
			map[string]string{"Content-Type": "application/merge-patch+json"}, body)
		if err != nil {
			t.Fatal(err)
		}
		return resp, reply
	}

	// Not approved: refused, and queued for the user.
	before := up.count()
	if resp, reply := apply(); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("unapproved: %d %s", resp.StatusCode, reply)
	}
	if up.count() != before {
		t.Fatal("an unapproved base64 marker reached the cluster")
	}
	queued := false
	for _, p := range w.store.Pending() {
		queued = queued || (p.ID == id && p.Host == "k8s.test" && p.Position == "body")
	}
	if !queued {
		t.Fatalf("no approval queued: %+v", w.store.Pending())
	}

	// Approved: the cluster gets the real value, in base64.
	approve(t, w, "k8s.test")
	if resp, reply := apply(); resp.StatusCode != 200 {
		t.Fatalf("approved: %d %s", resp.StatusCode, reply)
	}
	if _, sent := up.last(t); !strings.Contains(sent, `"pw":"`+real+`"`) {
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
	w, _ := strictWorld(t, kubePolicy)
	tok := testkit.GitHub(91)
	pw := "Pl41n-" + testkit.Entropy(16, 92)
	mk, _ := w.store.Register(tok, marker.Token, store.Origin{Source: store.SourceFile, Ref: ".env"})
	mk2, _ := w.store.Register(pw, marker.Token, store.Origin{Source: store.SourceResponse, Ref: "k8s.test"})
	for _, m := range []string{mk, mk2} {
		w.store.Queue(store.Approval{ID: marker.FindAll(m)[0].ID, Host: "k8s.test", Position: "body"})
	}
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
	w, _ := strictWorld(t, kubePolicy)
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
	w, _ := strictWorld(t, kubePolicy)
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
