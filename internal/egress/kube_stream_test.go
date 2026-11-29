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

// A Kubernetes watch (kubectl get -w, rollout status, wait) never ends:
// each event goes on as it comes, redacted, instead of waiting for the
// body to end.
func TestKubeStreamsGoOnAsTheyCome(t *testing.T) {
	token := testkit.GitHub(77)
	for _, tc := range []struct{ name, path, contentType, first string }{
		{"watch", "/api/v1/namespaces/default/pods?watch=1", "application/json;stream=watch",
			`{"type":"ADDED","object":{"kind":"Pod","metadata":{"name":"web-1","annotations":{"token":"` + token + `"}}}}` + "\n"},
		{"watch by type alone", "/apis/apps/v1/deployments", "application/json;stream=watch",
			`{"type":"MODIFIED","object":{"kind":"Deployment","metadata":{"name":"web","annotations":{"token":"` + token + `"}}}}` + "\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := strictKubeWorld(t, nil)
			br := openStream(t, w, tc.path, tc.contentType, tc.first)
			l := mustLine(t, br)
			if !strings.HasSuffix(l, "\n") || !strings.Contains(l, "__redacted_") {
				t.Errorf("first line %q: want it whole and redacted", l)
			}
			noKubeLeak(t, l, tc.name, token)
		})
	}
}

// Only the API server's watches and followed logs stream line by line:
// elsewhere a follow or watch query doesn't turn whole-body redaction off,
// and a pod log that isn't followed is read whole and redacted whole, like
// any response.
func TestKubeStreamOnlyOnAPIPaths(t *testing.T) {
	for _, path := range []string{"/download?follow=true&watch=1", "/api/v1/export?follow=true",
		"/api/v1/namespaces/default/pods/web/log", "/logs/web/log?follow=true"} {
		t.Run(path, func(t *testing.T) { wholeUntilEnd(t, path) })
	}
}

func wholeUntilEnd(t *testing.T, path string) {
	w := strictKubeWorld(t, nil)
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
	w := strictKubeWorld(t, nil)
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

// The headers of a stream go out at once, before any event: a quiet watch
// or log mustn't trip the client's response-header timeout.
func TestKubeStreamHeadersAtOnce(t *testing.T) {
	w := strictKubeWorld(t, nil)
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

// A watch goes line by line only from a host the configuration names as a
// Kubernetes API server: any other host's watch query is a whole body.
func TestKubeStreamOnlyFromKubeAPIHosts(t *testing.T) {
	w := strictKubeWorld(t, nil)
	done := make(chan struct{})
	up := w.serve(true, func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "application/json;stream=watch")
		io.WriteString(rw, `{"type":"ADDED","object":{"kind":"Pod"}}`+"\n")
		rw.(http.Flusher).Flush()
		<-done
	})
	got := make(chan *http.Response, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodGet, endpoint("https", "other.test", up, "/api/v1/pods?watch=1"), nil)
		resp, _ := w.client.Transport.RoundTrip(req)
		got <- resp
	}()
	var resp *http.Response
	select {
	case resp = <-got:
		t.Error("another host's watch went on before its body ended")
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

// A known gap of watching: an event goes out before a later event can teach
// the store a value it shows bare. Read whole, the taint sweep would hide
// both. Watches carry structured objects, Secrets redacted by structure,
// so what remains is a value repeated outside a Secret.
func TestKubeWatchLearnsTooLate(t *testing.T) {
	pw := testkit.Entropy(20, 9531)
	w := strictKubeWorld(t, nil)
	br := openStream(t, w, "/api/v1/namespaces/default/events?watch=1", "application/json;stream=watch",
		`{"type":"ADDED","object":{"kind":"Event","message":"retrying with `+pw+`"}}`+"\n",
		`{"type":"ADDED","object":{"kind":"Event","message":"DB_PASSWORD=`+pw+`"}}`+"\n")
	first := mustLine(t, br)
	mustLine(t, br)
	_, leaked := testkit.FindLeak(first, pw)
	testkit.Check(t, testkit.Leak, !leaked, "an event shows a value a later event taught: %q", first)
}

// Line by line is only for a real watch, each line a whole JSON event. A
// body to a watch query that isn't (pretty JSON from an API server) is
// read and redacted whole, its keys giving context across lines, so it
// hides what the same body without the watch query hides; a watch whose
// later line isn't a whole event is cut off there.
func TestKubeWatchOnlyForWholeEvents(t *testing.T) {
	pw := testkit.Entropy(20, 801)
	big := "{\n  \"kind\": \"ConfigMap\",\n  \"data\": {\n" + strings.Repeat("    \"k\": \"some ordinary text here\",\n", 400) + "    \"password\":\n      \"" + pw + "\"\n  }\n}\n"
	for name, body := range map[string]string{
		"key and value on lines of their own": "{\n  \"kind\": \"Pod\",\n  \"password\":\n    \"" + pw + "\"\n}\n",
		"array under a secret-named key":      "{\n  \"passwords\": [\n    \"" + pw + "\",\n    \"x\"\n  ]\n}\n",
		"env name and value":                  "{\n  \"env\": [\n    {\n      \"name\": \"DB_PASSWORD\",\n      \"value\": \"" + pw + "\"\n    }\n  ]\n}\n",
		"secret, data before kind":            "{\n  \"data\": {\n    \"tls.key\": \"" + base64.StdEncoding.EncodeToString([]byte(pw)) + "\"\n  },\n  \"kind\": \"Secret\"\n}\n",
		"a large pretty document":             big,
		"an event, then pretty JSON":          `{"type":"ADDED","object":{"kind":"Pod"}}` + "\n{\n  \"password\":\n    \"" + pw + "\"\n}\n",
		"a blank line, then pretty JSON":      "\n{\n  \"kind\": \"Pod\",\n  \"password\":\n    \"" + pw + "\"\n}\n",
		"spaces, then pretty JSON":            "   \n{\n  \"kind\": \"Pod\",\n  \"password\":\n    \"" + pw + "\"\n}\n",
	} {
		t.Run(name, func(t *testing.T) {
			get := func(path string) string {
				w := strictKubeWorld(t, nil)
				up := w.serve(true, jsonHandler(body))
				_, got, _ := w.get(endpoint("https", "k8s.test", up, path), nil)
				return got
			}
			whole, watch := get("/api/v1/namespaces/default/pods/web"), get("/api/v1/namespaces/default/pods/web?watch=1")
			if strings.Contains(name, "then pretty JSON") && !strings.HasPrefix(name, "an event") && !strings.HasSuffix(strings.TrimSpace(watch), "}") {
				t.Errorf("a document after blank lines was cut off: %q", watch)
			}
			for _, v := range []string{pw, base64.StdEncoding.EncodeToString([]byte(pw))} {
				_, inWhole := testkit.FindLeak(whole, v)
				_, inWatch := testkit.FindLeak(watch, v)
				if inWatch && !inWhole {
					t.Errorf("the watch query shows what the whole body hides:\nwhole: %q\nwatch: %q", whole, watch)
				}
			}
		})
	}
}

// A followed pod log (kubectl logs -f) never ends: each line goes on as it
// comes, redacted as text, a Secret printed in it by its structure, and a
// private key block only once it is whole.
func TestKubeLogFollowGoesOnLineByLine(t *testing.T) {
	token, data := testkit.GitHub(78), "c2VjcmV0LXZhbHVlLW9mLXRoZS1wb2Q="
	key := testkit.PrivateKey("RSA", testkit.Entropy(64, 79)+"\n"+testkit.Entropy(64, 80))
	w := strictKubeWorld(t, nil)
	lines := []string{"starting with token " + token + "\n",
		`applied {"kind":"Secret","apiVersion":"v1","metadata":{"name":"s"},"data":{"password":"` + data + `"}} ok` + "\n"}
	for _, l := range strings.Split(key, "\n") {
		lines = append(lines, l+"\n") // the key comes line by line
	}
	lines = append(lines, "after the key\n")
	br := openStream(t, w, "/api/v1/namespaces/default/pods/web/log?follow=true", "text/plain", lines...)
	l := mustLine(t, br)
	if !strings.HasPrefix(l, "starting with token __redacted_") {
		t.Errorf("first line %q: want it redacted", l)
	}
	noKubeLeak(t, l, "log line", token)
	l = mustLine(t, br)
	if !strings.HasPrefix(l, "applied {") || !strings.HasSuffix(l, " ok\n") {
		t.Errorf("second line %q: want the text around the Secret kept", l)
	}
	noKubeLeak(t, l, "Secret in a log line", data)
	var rest string
	for !strings.Contains(rest, "after the key\n") {
		rest += mustLine(t, br)
	}
	noKubeLeak(t, rest, "key in a log", strings.Split(key, "\n")[1:3]...)
}
