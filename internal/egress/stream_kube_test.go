package egress

import (
	"bufio"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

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
