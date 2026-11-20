package egress

import (
	"bufio"
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/testkit"
)

// openStream serves lines from a stream that stays open until the test
// ends, and returns the client's reader on it.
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

// readLine reads a line, or fails after wait.
func readLine(t *testing.T, br *bufio.Reader, wait time.Duration) (string, bool) {
	t.Helper()
	got := make(chan string, 1)
	go func() {
		l, _ := br.ReadString('\n')
		got <- l
	}()
	select {
	case l := <-got:
		return l, true
	case <-time.After(wait):
		return "", false
	}
}

func mustLine(t *testing.T, br *bufio.Reader) string {
	t.Helper()
	l, ok := readLine(t, br, 3*time.Second)
	if !ok {
		t.Fatal("no line while the stream stayed open")
	}
	return l
}

// A Kubernetes watch (kubectl get -w, rollout status, wait) and a followed
// log (kubectl logs -f) never end: each event or line goes on as it comes,
// redacted, instead of waiting for the body to end.
func TestKubeStreamsGoOnAsTheyCome(t *testing.T) {
	token := testkit.GitHub(77)
	for _, tc := range []struct{ name, path, contentType, first string }{
		{"watch", "/api/v1/namespaces/default/pods?watch=1", "application/json;stream=watch",
			`{"type":"ADDED","object":{"kind":"Pod","metadata":{"name":"web-1","annotations":{"token":"` + token + `"}}}}` + "\n"},
		{"watch by type alone", "/apis/apps/v1/deployments", "application/json;stream=watch",
			`{"type":"MODIFIED","object":{"kind":"Deployment","metadata":{"name":"web","annotations":{"token":"` + token + `"}}}}` + "\n"},
		{"followed log", "/api/v1/namespaces/default/pods/web-1/log?follow=true", "text/plain",
			"2026-11-15T01:00:00Z starting with token " + token + "\n"},
		{"followed log, bracketed", "/api/v1/namespaces/default/pods/web-1/log?follow=true", "text/plain",
			"[INFO] {starting} with token " + token + "\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, _ := strictWorld(t, kubePolicy)
			br := openStream(t, w, tc.path, tc.contentType, tc.first)
			l := mustLine(t, br)
			if !strings.HasSuffix(l, "\n") || !strings.Contains(l, "__redacted_") {
				t.Errorf("first line %q: want it whole and redacted", l)
			}
			noKubeLeak(t, l, tc.name, token)
		})
	}
}

// Only the API server's paths stream line by line: elsewhere a follow or
// watch query doesn't turn whole-body redaction off.
func TestKubeStreamOnlyOnAPIPaths(t *testing.T) {
	for _, path := range []string{"/download?follow=true&watch=1", "/api/v1/export?follow=true"} {
		t.Run(path, func(t *testing.T) { wholeUntilEnd(t, path) })
	}
}

func wholeUntilEnd(t *testing.T, path string) {
	w, _ := strictWorld(t, kubePolicy)
	done := make(chan struct{})
	up := w.serve(true, func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "text/plain")
		io.WriteString(rw, "first line\n")
		rw.(http.Flusher).Flush()
		<-done
	})
	got := make(chan *http.Response, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodGet, endpoint("https", "k8s.test", up, path), nil)
		resp, _ := w.client.Transport.RoundTrip(req)
		got <- resp
	}()
	var resp *http.Response
	select {
	case resp = <-got:
		t.Error("the response went on before its body ended")
	case <-time.After(500 * time.Millisecond):
	}
	close(done)
	if resp == nil {
		resp = <-got
	}
	if resp != nil {
		drain(resp.Body)
		resp.Body.Close()
	}
}

// A watch is redacted event by event the way a whole response is: a
// Secret's data by its structure, an environment value by its name. An
// event that names a Secret but isn't JSON cuts the watch off.
func TestKubeWatchEventsByStructure(t *testing.T) {
	weak := base64.StdEncoding.EncodeToString([]byte("letmein-2024"))
	w, _ := strictWorld(t, kubePolicy)
	br := openStream(t, w, "/api/v1/namespaces/default/secrets?watch=1", "application/json;stream=watch",
		`{"type":"ADDED","object":{"kind":"Secret","apiVersion":"v1","metadata":{"name":"db"},"data":{"conn":"`+weak+`"}}}`+"\n",
		`{"type":"MODIFIED","object":{"kind":"Deployment","spec":{"template":{"spec":{"containers":[{"env":[{"name":"DB_PASSWORD","value":"hunter2hunter"}]}]}}}}}`+"\n",
		`{"type":"MODIFIED","object":{"kind":"Secret","data":{"conn":"`+weak+`"}}`+"\n")
	if l := mustLine(t, br); strings.Contains(l, weak) || !strings.Contains(l, `"conn":"X19y`) {
		t.Errorf("secret event: %s", l)
	}
	if l := mustLine(t, br); strings.Contains(l, "hunter2hunter") {
		t.Errorf("deployment event: %s", l)
	}
	if l, _ := readLine(t, br, 3*time.Second); strings.Contains(l, weak) {
		t.Errorf("a broken Secret event passed: %s", l)
	}
}

// A followed log holds a PEM block's lines back until the block ends, so a
// key printed in a log never goes out a line at a time.
func TestKubeFollowedLogPEM(t *testing.T) {
	key := testkit.PrivateKey("", testkit.Entropy(64, 31)+"\n"+testkit.Entropy(64, 32))
	w, _ := strictWorld(t, kubePolicy)
	lines := []string{"starting\n"}
	for _, l := range strings.Split(key, "\n") {
		lines = append(lines, l+"\n")
	}
	lines = append(lines, "ready\n")
	br := openStream(t, w, "/api/v1/namespaces/default/pods/web/log?follow=true", "text/plain", lines...)
	var got strings.Builder
	for {
		l := mustLine(t, br)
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
	w, _ := strictWorld(t, kubePolicy)
	done := make(chan struct{})
	up := w.serve(true, func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "application/json;stream=watch")
		rw.(http.Flusher).Flush()
		<-done
	})
	type result struct {
		resp *http.Response
		err  error
	}
	got := make(chan result, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodGet, endpoint("https", "k8s.test", up, "/api/v1/pods?watch=1"), nil)
		resp, err := w.client.Transport.RoundTrip(req)
		got <- result{resp, err}
	}()
	select {
	case r := <-got:
		close(done)
		if r.err != nil {
			t.Fatal(r.err)
		}
		drain(r.resp.Body)
		r.resp.Body.Close()
	case <-time.After(2 * time.Second):
		close(done)
		t.Fatal("no headers while the watch had no event yet")
	}
}

// A followed log is redacted line by line, with the lines before as
// context: it hides whatever the same log hides when read whole.
func TestKubeFollowedLogHidesWhatWholeHides(t *testing.T) {
	sec := func(i uint64) string { return testkit.Entropy(24, 9500+i) }
	tok := testkit.GitHub(9520)
	wrapped := base64.StdEncoding.EncodeToString([]byte("token=" + tok + " and more text to wrap the line"))
	bodies := []string{
		"export GITHUB_TOKEN=" + tok + "\n",
		"DB_PASSWORD=" + sec(1) + "\nnext\n",
		"password:\n  " + sec(2) + "\n",
		"{\n  \"password\":\n    \"" + sec(3) + "\"\n}\n",
		"{\n  \"name\": \"DB_PASSWORD\",\n  \"value\": \"" + sec(4) + "\"\n}\n",
		`{"level":"info","msg":"conn","dsn":"postgres://app:` + sec(5) + `@db.internal:5432/app"}` + "\n",
		"Authorization: Bearer " + sec(6) + "\n",
		testkit.PrivateKey("RSA", sec(7)+"\n"+sec(8)) + "\n",
		wrapped[:40] + "\n" + wrapped[40:] + "\n",
		"connecting with\napi_key = " + sec(9) + "\n",
	}
	for i, body := range bodies {
		w, _ := strictWorld(t, kubePolicy)
		up := w.serve(true, func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Content-Type", "text/plain")
			io.WriteString(rw, body)
		})
		_, whole, err := w.get(endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/pods/web/log"), nil)
		if err != nil {
			t.Fatal(err)
		}
		w2, _ := strictWorld(t, kubePolicy)
		up2 := w2.serve(true, func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Content-Type", "text/plain")
			io.WriteString(rw, body)
		})
		_, lines, err := w2.get(endpoint("https", "k8s.test", up2, "/api/v1/namespaces/default/pods/web/log?follow=true"), nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range []string{tok, sec(1), sec(2), sec(3), sec(4), sec(5), sec(6), sec(7), sec(8), sec(9)} {
			_, inWhole := testkit.FindLeak(whole, s)
			_, inLines := testkit.FindLeak(lines, s)
			if inLines && !inWhole {
				t.Errorf("body %d: the followed log shows what the whole one hides:\nwhole: %q\nlines: %q", i, whole, lines)
			}
		}
	}
}

// A known gap of streaming: a value shown bare before a later line teaches
// it (DB_PASSWORD=…) has already gone out. Read whole, the taint sweep
// redacts both; followed, the first line went before the value was known.
func TestKubeFollowedLogLearnsTooLate(t *testing.T) {
	pw := testkit.Entropy(20, 9530)
	body := "retrying with " + pw + "\nmore\nDB_PASSWORD=" + pw + "\n"
	get := func(path string) string {
		w, _ := strictWorld(t, kubePolicy)
		up := w.serve(true, func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Content-Type", "text/plain")
			io.WriteString(rw, body)
		})
		_, got, err := w.get(endpoint("https", "k8s.test", up, path), nil)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if _, leaked := testkit.FindLeak(get("/api/v1/namespaces/default/pods/web/log"), pw); leaked {
		t.Fatal("the whole log leaks too: the case tests nothing")
	}
	got := get("/api/v1/namespaces/default/pods/web/log?follow=true")
	_, leaked := testkit.FindLeak(got, pw)
	testkit.Check(t, testkit.Leak, !leaked, "the followed log shows a value learned only later: %q", got)
}
