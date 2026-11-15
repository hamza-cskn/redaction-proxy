package egress

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"redactproxy/internal/gateway"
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

// A Secret from the API server never brings its data into the sandbox:
// each data value becomes base64 of a marker, so a typed client (kubectl
// describe, a controller) still decodes it, and the last applied
// configuration kubectl keeps in an annotation stays JSON with its data
// and stringData redacted. Helm's releases, which helm must read back,
// and other objects are redacted as any response.
func TestKubeSecretResponse(t *testing.T) {
	weak := base64.StdEncoding.EncodeToString([]byte("letmein-2024"))
	applied := `{"apiVersion":"v1","kind":"Secret","metadata":{"name":"db"},"stringData":{"conn":"plain-conn-2024"}}` + "\n"
	secret := `{"apiVersion":"v1","kind":"Secret","metadata":{"name":"db","annotations":{"kubectl.kubernetes.io/last-applied-configuration":` +
		strconv.Quote(applied) + `}},"type":"Opaque","data":{"conn":"` + weak + `"}}`
	listItem := `{"metadata":{"name":"db"},"type":"Opaque","data":{"conn":"` + weak + `"}}`
	release := base64.StdEncoding.EncodeToString([]byte(testkit.Entropy(600, 5)))
	for _, tc := range []struct {
		name, body string
		check      func(t *testing.T, got string)
	}{
		{"secret", secret, func(t *testing.T, got string) {
			var s struct {
				Metadata struct {
					Annotations map[string]string `json:"annotations"`
				} `json:"metadata"`
				Data map[string]string `json:"data"`
			}
			if err := json.Unmarshal([]byte(got), &s); err != nil {
				t.Fatalf("not JSON: %v\n%s", err, got)
			}
			dec, err := base64.StdEncoding.DecodeString(s.Data["conn"])
			if err != nil || len(marker.FindAll(string(dec))) != 1 {
				t.Errorf("data value %q: want base64 of a marker", s.Data["conn"])
			}
			last := s.Metadata.Annotations["kubectl.kubernetes.io/last-applied-configuration"]
			if !json.Valid([]byte(last)) || strings.Contains(last, "plain-conn-2024") || len(marker.FindAll(last)) != 1 {
				t.Errorf("last applied configuration: %q", last)
			}
		}},
		{"secret list", `{"apiVersion":"v1","kind":"SecretList","metadata":{},"items":[` + listItem + `]}`, func(t *testing.T, got string) {
			if strings.Contains(got, weak) || !strings.Contains(got, `"data":{"conn":"X19y`) {
				t.Errorf("list item: %s", got)
			}
		}},
		{"helm release", `{"apiVersion":"v1","kind":"Secret","metadata":{"name":"sh.helm.release.v1.web.v1"},"type":"helm.sh/release.v1","data":{"release":"` + release + `"}}`, func(t *testing.T, got string) {
			if !strings.Contains(got, release) {
				t.Errorf("helm's release data was changed: helm couldn't read it back")
			}
		}},
		{"configmap", `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"db"},"data":{"conn":"` + weak + `"}}`, func(t *testing.T, got string) {
			if !strings.Contains(got, weak) {
				t.Errorf("configmap: %s", got)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, allowAll, nil)
			up := w.serve(true, jsonHandler(tc.body))
			resp, got, err := w.get(endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/secrets/db"), nil)
			if err != nil || resp.StatusCode != 200 {
				t.Fatalf("%v %v", resp, err)
			}
			tc.check(t, got)
		})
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

// A marker inside base64 is put back too: a Secret's data, as the scrub
// writes it in a workspace manifest and as the proxy returns it from the
// API server, is base64 of a marker. Applying it must put the real value
// back, never store the marker in the cluster.
func TestKubeSecretDataRoundTrip(t *testing.T) {
	pem := "-----BEGIN CERTIFICATE-----\nMIIBfake" + testkit.Entropy(40, 8) + "\n-----END CERTIFICATE-----\n"
	real := base64.StdEncoding.EncodeToString([]byte(pem))
	w := newWorld(t, allowAll, nil)
	up := w.serve(true, func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "application/json")
		io.WriteString(rw, `{"apiVersion":"v1","kind":"Secret","metadata":{"name":"tls"},"type":"kubernetes.io/tls","data":{"tls.crt":"`+real+`"}}`)
	})
	// Read the Secret: its data comes back as base64 of a marker.
	_, got, err := w.get(endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/secrets/tls"), nil)
	if err != nil {
		t.Fatal(err)
	}
	var s struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal([]byte(got), &s); err != nil || s.Data["tls.crt"] == "" || s.Data["tls.crt"] == real {
		t.Fatalf("read back: %s (%v)", got, err)
	}
	// Apply it again, as kubectl get -o yaml | kubectl apply -f - does.
	body := `{"apiVersion":"v1","kind":"Secret","metadata":{"name":"tls"},"data":{"tls.crt":"` + s.Data["tls.crt"] + `"}}`
	resp, reply, err := w.do(http.MethodPatch, endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/secrets/tls"),
		map[string]string{"Content-Type": "application/merge-patch+json"}, body)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("%v %s %v", resp, reply, err)
	}
	if _, sent := up.last(t); !strings.Contains(sent, `"tls.crt":"`+real+`"`) {
		t.Errorf("the API server got:\n%s\nwant the real data back", sent)
	}
}

// A workspace manifest the scrub wrote holds base64 of a PEM block's
// marker (the store has the block without its last newline); applied, the
// cluster gets the original base64. The rules hold inside base64 too: a
// public-surface host gets no value in a body.
func TestBase64MarkerInRequest(t *testing.T) {
	pem := "-----BEGIN CERTIFICATE-----\nMIIBfake" + testkit.Entropy(40, 9) + "\n-----END CERTIFICATE-----"
	w := newWorld(t, gateway.PolicyConfig{Allow: []string{"*.test:*", "api.github.com:*"}}, nil)
	mk, err := w.store.Register(pem, marker.Certificate, store.Origin{Source: store.SourceFile, Ref: "k8s/tls.yaml"})
	if err != nil {
		t.Fatal(err)
	}
	inSandbox := base64.StdEncoding.EncodeToString([]byte(mk + "\n"))
	want := base64.StdEncoding.EncodeToString([]byte(pem + "\n"))
	up := w.serve(true, jsonHandler(`{"kind":"Status"}`))
	body := `{"kind":"Secret","data":{"tls.crt":"` + inSandbox + `"}}`
	resp, reply, err := w.do(http.MethodPost, endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/secrets"),
		map[string]string{"Content-Type": "application/json"}, body)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("%v %s %v", resp, reply, err)
	}
	if _, sent := up.last(t); !strings.Contains(sent, `"tls.crt":"`+want+`"`) {
		t.Errorf("the API server got:\n%s", sent)
	}
	resp, _, err = w.do(http.MethodPost, endpoint("https", "api.github.com", up, "/gists"),
		map[string]string{"Content-Type": "application/json"}, body)
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Errorf("a public-surface host got a value in a body: %v %v", resp, err)
	}
}
