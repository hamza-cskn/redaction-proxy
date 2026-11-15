package egress

import (
	"bufio"
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/marker"
	"redactproxy/internal/testkit"
)

// openStream serves body's lines from a stream that stays open until the
// test ends, and returns the client's reader on it.
func openStream(t *testing.T, w *world, path, contentType string, lines ...string) *bufio.Reader {
	t.Helper()
	done := make(chan struct{})
	up := w.serve(true, func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", contentType)
		rw.(http.Flusher).Flush()
		for _, l := range lines {
			io.WriteString(rw, l)
			rw.(http.Flusher).Flush()
		}
		<-done
	})
	resp, err := w.client.Get(endpoint("https", "k8s.test", up, path))
	if err != nil {
		close(done)
		t.Fatal(err)
	}
	br := bufio.NewReader(resp.Body)
	// Cleanups run last first: before the server closes, which waits for
	// its requests, and before the test's directory goes, the stream ends
	// and is read to its end, which comes after the proxy is done with the
	// store.
	t.Cleanup(func() {
		close(done)
		drain(br)
		resp.Body.Close()
	})
	return br
}

// drain reads r to its end, for a few seconds at most.
func drain(r io.Reader) {
	ended := make(chan struct{})
	go func() {
		io.Copy(io.Discard, r)
		close(ended)
	}()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
	}
}

func readLine(t *testing.T, br *bufio.Reader) string {
	t.Helper()
	got := make(chan string, 1)
	go func() {
		l, _ := br.ReadString('\n')
		got <- l
	}()
	select {
	case l := <-got:
		return l
	case <-time.After(3 * time.Second):
		t.Fatal("no line while the stream stayed open")
		return ""
	}
}

// A watch is redacted event by event the way a whole response is: a
// Secret's data by its structure, an environment value by its name.
func TestKubeWatchEventsByStructure(t *testing.T) {
	weak := base64.StdEncoding.EncodeToString([]byte("letmein-2024"))
	w := newWorld(t, allowAll, nil)
	br := openStream(t, w, "/api/v1/namespaces/default/secrets?watch=1", "application/json;stream=watch",
		`{"type":"ADDED","object":{"kind":"Secret","apiVersion":"v1","metadata":{"name":"db"},"data":{"conn":"`+weak+`"}}}`+"\n",
		`{"type":"MODIFIED","object":{"kind":"Deployment","spec":{"template":{"spec":{"containers":[{"env":[{"name":"DB_PASSWORD","value":"hunter2hunter"}]}]}}}}}`+"\n")
	if l := readLine(t, br); strings.Contains(l, weak) || !strings.Contains(l, `"conn":"X19y`) {
		t.Errorf("secret event: %s", l)
	}
	if l := readLine(t, br); strings.Contains(l, "hunter2hunter") {
		t.Errorf("deployment event: %s", l)
	}
}

// A followed log holds a PEM block's lines back until the block ends, so a
// key printed in a log never goes out a line at a time.
func TestKubeFollowedLogPEM(t *testing.T) {
	key := testkit.PrivateKey("", testkit.Entropy(64, 31)+"\n"+testkit.Entropy(64, 32))
	w := newWorld(t, allowAll, nil)
	lines := []string{"starting\n"}
	for _, l := range strings.Split(key, "\n") {
		lines = append(lines, l+"\n")
	}
	lines = append(lines, "ready\n")
	br := openStream(t, w, "/api/v1/namespaces/default/pods/web/log?follow=true", "text/plain", lines...)
	var got strings.Builder
	for {
		l := readLine(t, br)
		got.WriteString(l)
		if l == "ready\n" {
			break
		}
	}
	testkit.AssertNoLeak(t, got.String(), "followed log", testkit.Entropy(64, 31), testkit.Entropy(64, 32))
}

// The headers of a stream go out at once, before any event: a quiet watch
// or log mustn't trip the client's response-header timeout.
func TestKubeStreamHeadersAtOnce(t *testing.T) {
	w := newWorld(t, allowAll, nil)
	done := make(chan struct{})
	up := w.serve(true, func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "application/json;stream=watch")
		rw.(http.Flusher).Flush()
		<-done
	})
	c := &http.Client{Transport: w.client.Transport, Timeout: 3 * time.Second}
	type result struct {
		resp *http.Response
		err  error
	}
	got := make(chan result, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodGet, endpoint("https", "k8s.test", up, "/api/v1/pods?watch=1"), nil)
		resp, err := c.Transport.RoundTrip(req)
		got <- result{resp, err}
	}()
	select {
	case r := <-got:
		if r.err != nil {
			t.Fatal(r.err)
		}
		close(done)
		drain(r.resp.Body)
		r.resp.Body.Close()
	case <-time.After(2 * time.Second):
		close(done)
		t.Fatal("no headers while the watch had no event yet")
	}
}

// kubectl get with --sort-by asks for a Table whose rows carry the whole
// object: a Secret there is redacted by its structure too.
func TestKubeTableRowsWithObjects(t *testing.T) {
	weak := base64.StdEncoding.EncodeToString([]byte("letmein-2024"))
	w := newWorld(t, allowAll, nil)
	body := `{"kind":"Table","apiVersion":"meta.k8s.io/v1","columnDefinitions":[{"name":"Name","type":"string"}],"rows":[{"cells":["db"],"object":{"kind":"Secret","apiVersion":"v1","metadata":{"name":"db"},"data":{"conn":"` + weak + `"}}}]}`
	up := w.serve(true, jsonHandler(body))
	_, got, err := w.get(endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/secrets?includeObject=Object"), nil)
	if err != nil || strings.Contains(got, weak) || !strings.Contains(got, `"conn":"X19y`) {
		t.Errorf("table: %s (%v)", got, err)
	}
}

// A SecretList over the text buffer is still redacted by its structure,
// never streamed through as text.
func TestKubeLargeSecretList(t *testing.T) {
	weak := base64.StdEncoding.EncodeToString([]byte("letmein-2024"))
	w := newWorld(t, allowAll, func(c *Config) { c.BufferLimit = 2048 })
	var items []string
	for i := 0; i < 40; i++ {
		items = append(items, `{"metadata":{"name":"s`+string(rune('a'+i%26))+`"},"type":"Opaque","data":{"conn":"`+weak+`","pad":"`+strings.Repeat("A", 64)+`"}}`)
	}
	body := `{"kind":"SecretList","apiVersion":"v1","metadata":{},"items":[` + strings.Join(items, ",") + `]}`
	up := w.serve(true, jsonHandler(body))
	_, got, err := w.get(endpoint("https", "k8s.test", up, "/api/v1/secrets"), nil)
	if err != nil || strings.Contains(got, weak) || len(marker.FindAll(got)) != 0 && !strings.Contains(got, `"conn":"X19y`) {
		t.Errorf("large list leaks or lost its structure (%v): %.300s", err, got)
	}
	if !strings.Contains(got, `"conn":"X19y`) {
		t.Errorf("large list not redacted by structure: %.300s", got)
	}
}
