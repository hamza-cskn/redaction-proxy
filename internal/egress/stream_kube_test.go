package egress

import (
	"bufio"
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// A Kubernetes watch (kubectl get -w, rollout status, wait) and a followed
// log (kubectl logs -f) never end: each event or line goes on as it comes,
// redacted, instead of waiting for the body to end.
func TestKubeStreamsGoOnAsTheyCome(t *testing.T) {
	token := testkit.GitHub(77)
	for _, tc := range []struct {
		name, path, contentType, first string
	}{
		{"watch", "/api/v1/namespaces/default/pods?watch=1", "application/json;stream=watch",
			`{"type":"ADDED","object":{"kind":"Pod","metadata":{"name":"web-1","annotations":{"token":"` + token + `"}}}}` + "\n"},
		{"watch by type alone", "/api/v1/pods", "application/json;stream=watch",
			`{"type":"MODIFIED","object":{"kind":"Pod","metadata":{"name":"web-1"}}}` + "\n"},
		{"followed log", "/api/v1/namespaces/default/pods/web-1/log?follow=true", "text/plain",
			"2026-11-15T01:00:00Z starting with token " + token + "\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, allowAll, nil)
			done := make(chan struct{})
			var end sync.Once
			defer end.Do(func() { close(done) })
			up := w.serve(true, func(rw http.ResponseWriter, _ *http.Request) {
				rw.Header().Set("Content-Type", tc.contentType)
				io.WriteString(rw, tc.first)
				rw.(http.Flusher).Flush()
				<-done // the stream stays open
			})
			resp, err := w.client.Get(endpoint("https", "k8s.test", up, tc.path))
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			br := bufio.NewReader(resp.Body)
			got := make(chan string, 1)
			go func() {
				line, _ := br.ReadString('\n')
				got <- line
			}()
			select {
			case line := <-got:
				if !strings.HasSuffix(line, "\n") || strings.Contains(line, token) {
					t.Errorf("first line %q: want it whole and redacted", line)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("the first event didn't arrive while the stream stayed open")
			}
			// End the stream and read to its end: the proxy is done with
			// the store before the test's directory goes.
			end.Do(func() { close(done) })
			io.Copy(io.Discard, br)
		})
	}
}

// A kubeconfig's ServiceAccount token is one JWT marker in the sandbox
// (detect.RedactEncoded); kubectl sends it as a bearer token and the API
// server gets the real one.
func TestKubeBearerToken(t *testing.T) {
	w := newWorld(t, allowAll, nil)
	jwt := testkit.B64URL(`{"alg":"RS256"}`) + "." + testkit.B64URL(`{"sub":"system:serviceaccount:default:deployer"}`) + "." + testkit.B64URL(testkit.Entropy(64, 3))
	mk, err := w.store.Register(jwt, marker.JWT, store.Origin{Source: store.SourceFile, Ref: "kubeconfig"})
	if err != nil {
		t.Fatal(err)
	}
	up := w.serve(true, jsonHandler(`{"kind":"PodList","items":[]}`))
	resp, _, err := w.get(endpoint("https", "k8s.test", up, "/api/v1/pods"), map[string]string{"Authorization": "Bearer " + mk})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("%v %v", resp, err)
	}
	if r, _ := up.last(t); r.Header.Get("Authorization") != "Bearer "+jwt {
		t.Errorf("the API server got %q", r.Header.Get("Authorization"))
	}
}

// A Secret from the API server is redacted under the secret-heavy profile,
// as its kubectl output is on the LLM path: its data, base64 under any key,
// never reaches the sandbox, however plain the value. Other objects keep
// the default profile.
func TestKubeSecretResponse(t *testing.T) {
	weak := base64.StdEncoding.EncodeToString([]byte("letmein-2024"))
	for _, tc := range []struct {
		kind   string
		redact bool
	}{{"Secret", true}, {"SecretList", true}, {"ConfigMap", false}} {
		w := newWorld(t, allowAll, nil)
		body := `{"apiVersion":"v1","kind":"` + tc.kind + `","metadata":{"name":"db"},"data":{"conn":"` + weak + `"}}`
		up := w.serve(true, jsonHandler(body))
		resp, got, err := w.get(endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/secrets/db"), nil)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("%v %v", resp, err)
		}
		if strings.Contains(got, weak) == tc.redact {
			t.Errorf("%s: %s", tc.kind, got)
		}
	}
}

// kubectl apply --server-side sends YAML as application/apply-patch+yaml:
// a body the proxy reads as text, so a marker in stringData is put back
// like in any other text body.
func TestKubeServerSideApplyBody(t *testing.T) {
	w := newWorld(t, allowAll, nil)
	token := testkit.GitHub(91)
	mk, err := w.store.Register(token, marker.Token, store.Origin{Source: store.SourceFile, Ref: ".env"})
	if err != nil {
		t.Fatal(err)
	}
	up := w.serve(true, jsonHandler(`{"kind":"Secret"}`))
	body := "apiVersion: v1\nkind: Secret\nmetadata:\n  name: api\nstringData:\n  token: " + mk + "\n"
	resp, reply, err := w.do(http.MethodPatch, endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/secrets/api?fieldManager=kubectl"),
		map[string]string{"Content-Type": "application/apply-patch+yaml"}, body)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("%v %s %v", resp.StatusCode, reply, err)
	}
	if _, got := up.last(t); !strings.Contains(got, "token: "+token+"\n") {
		t.Errorf("the API server got:\n%s", got)
	}
}
