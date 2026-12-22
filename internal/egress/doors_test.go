package egress

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/detect"
	"redactproxy/internal/gateway"
	"redactproxy/internal/marker"
	"redactproxy/internal/scrub"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// doorsByPlace returns the doors of each place together: one answer has all
// kinds of secrets there.
func doorsByPlace() [][]testkit.Door {
	var out [][]testkit.Door
	for _, d := range testkit.Doors(detect.ExemptPlaces()) {
		if d.Declared || strings.Contains(d.Value, "\n") {
			continue // the launcher's; a key has lines, and most places are one
		}
		if n := len(out); n == 0 || out[n-1][0].Place != d.Place {
			out = append(out, nil)
		}
		out[len(out)-1] = append(out[len(out)-1], d)
	}
	return out
}

// answer is a text that has every value of ds in its place, as what gives it.
// In JSON those are left out that would make it none.
func answer(ds []testkit.Door, value func(testkit.Door) string) (contentType, body string) {
	var texts []string
	if filepath.Ext(ds[0].File) != ".json" {
		for _, d := range ds {
			texts = append(texts, d.At(value(d)))
		}
		return "text/plain", strings.Join(texts, "\n")
	}
	for _, d := range ds {
		if json.Valid([]byte("{" + d.At(d.Value))) {
			texts = append(texts, "{"+d.At(value(d)))
		}
	}
	return "application/json", "[" + strings.Join(texts, ",") + "]"
}

func plainValue(d testkit.Door) string { return d.Value }

// know has the engine read the files with the values of ds at home, as the
// projection does.
func (w *world) know(ds []testkit.Door) {
	w.t.Helper()
	for _, d := range ds {
		p := detect.ProfileDefault
		if scrub.SecretFile(d.File) {
			p = detect.ProfileSecretHeavy
		}
		if _, err := w.engine.RedactFile(d.File, d.Home(), p, store.Origin{Source: store.SourceFile, Ref: d.File}); err != nil {
			w.t.Fatal(err)
		}
		if _, ok := w.store.Find(d.Value); !ok {
			w.t.Fatalf("%s is not found at home: %q", d, d.Home())
		}
	}
}

// inClear fails for each value of ds that text shows. If the sandbox didn't
// send it, that is right for a word that nothing but its key's name makes a
// password, and for a short one inside of another word.
func (w *world) inClear(what, text string, ds []testkit.Door, sent bool) {
	w.t.Helper()
	for _, d := range ds {
		en, _ := w.store.Find(d.Value)
		at := d.At(d.Value)
		i := strings.Index(at, d.Value)
		if d.Shows(text) && (sent || i < 0 || detect.MatchedAt(en, at, i, i+len(d.Value))) {
			w.t.Errorf("%s: %s: %q", what, d, text)
		}
	}
}

// What a server answers has the values in surroundings that the sandbox can
// have asked for: nothing there says that one is none.
func TestDoorsOfAnswers(t *testing.T) {
	w := newWorld(t, allowAll, func(c *Config) { c.KubeAPI = func(host string) bool { return host == "k8s.test" } })
	var body, ct string
	up := w.serve(true, func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/header" {
			for _, l := range strings.Split(body, "\n") {
				rw.Header().Add("X-Note", l)
			}
			return
		}
		rw.Header().Set("Content-Type", ct)
		if r.URL.Path == "/events" {
			rw.Header().Set("Content-Type", "text/event-stream")
		}
		for _, l := range strings.SplitAfter(body, "\n") {
			io.WriteString(rw, l)
			rw.(http.Flusher).Flush()
		}
	})
	for i, ds := range doorsByPlace() {
		w.know(ds)
		ct, body = answer(ds, plainValue)
		for _, host := range []string{"api.test", "k8s.test"} {
			for _, path := range append([]string{"/", "/events", "/header"}, logPaths...) {
				resp, got, err := w.get(endpoint("https", host, up, path), nil)
				if err != nil || resp.StatusCode != 200 {
					t.Fatalf("%s%s: %v %v", host, path, resp, err)
				}
				w.inClear(host+path, got+strings.Join(resp.Header["X-Note"], "\n"), ds, false)
			}
		}
		// A pod's log is what its command prints, and that can be the
		// sandbox's: an address that nobody knows is no version there.
		addr := testkit.Kinds(1000 + i)[0].Value
		for _, path := range logPaths {
			ct, body = "text/plain", ds[0].At(addr)
			if _, got, err := w.get(endpoint("https", "k8s.test", up, path), nil); err != nil || strings.Contains(got, addr) && !strings.Contains(body, addr+"5") {
				t.Errorf("%s shows an address that nobody knows: %q %v", path, got, err)
			}
		}
	}
}

var logPaths = []string{"/api/v1/namespaces/default/pods/web/log", "/api/v1/namespaces/default/pods/web/log?follow=true"}

// What the sandbox has put into a request by its marker comes back hidden,
// from the same request or a later one, in the next run too.
func TestDoorsOfWhatWasSent(t *testing.T) {
	w := newWorld(t, allowAll, nil)
	var kept, ct string
	keep := func(rw http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			b, _ := io.ReadAll(r.Body)
			kept, ct = string(b), r.Header.Get("Content-Type")
		}
		rw.Header().Set("Content-Type", ct)
		io.WriteString(rw, kept)
	}
	up := w.serve(true, keep)
	var all [][]testkit.Door
	var answers []string
	for _, ds := range doorsByPlace() {
		ds = slices.DeleteFunc(ds, func(d testkit.Door) bool {
			w.know([]testkit.Door{d})
			en, _ := w.store.Find(d.Value)
			return en.Type.Personal() || detect.TooShort(d.Value)
		})
		typ, body := answer(ds, func(d testkit.Door) string {
			en, _ := w.store.Find(d.Value)
			return en.Marker()
		})
		resp, got, err := w.do("POST", endpoint("https", "api.test", up, "/note"), map[string]string{"Content-Type": typ}, body)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("%v %v %s", resp, err, got)
		}
		if _, want := answer(ds, plainValue); kept != want {
			t.Fatalf("the service got %q in place of %q", kept, want)
		}
		w.inClear("the answer", got, ds, true)
		_, got, _ = w.get(endpoint("https", "api.test", up, "/note"), nil)
		w.inClear("a later answer", got, ds, true)
		all, answers = append(all, ds), append(answers, kept)
	}
	if err := w.store.Flush(); err != nil {
		t.Fatal(err)
	}
	w = newSeededWorld(t, allowAll, nil, func(path string, key []byte) {
		b, err := os.ReadFile(w.storePath)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
	})
	up = w.serve(true, keep)
	for i := range answers {
		kept, ct = answers[i], "text/plain"
		_, got, _ := w.get(endpoint("https", "api.test", up, "/note"), nil)
		w.inClear("in the next run", got, all[i], true)
	}
}

// A word that nothing but its key's name makes a password is no value in what a
// service answers, until the sandbox had it sent there: by whatever way, and
// whatever the service answers with it then.
func TestWaysOfAWord(t *testing.T) {
	in := []struct {
		name string
		send func(w *world, up *upstream, host, mk string) (*http.Response, string, error)
	}{
		{"the query", func(w *world, up *upstream, host, mk string) (*http.Response, string, error) {
			return w.get(endpoint("https", host, up, "/?q="+mk), nil)
		}},
		{"the path", func(w *world, up *upstream, host, mk string) (*http.Response, string, error) {
			return w.get(endpoint("https", host, up, "/a/"+mk), nil)
		}},
		{"a header", func(w *world, up *upstream, host, mk string) (*http.Response, string, error) {
			return w.get(endpoint("https", host, up, "/"), map[string]string{"X-Note": mk})
		}},
		{"a login", func(w *world, up *upstream, host, mk string) (*http.Response, string, error) {
			return w.get(endpoint("https", host, up, "/"), map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("app:"+mk))})
		}},
		{"a form", func(w *world, up *upstream, host, mk string) (*http.Response, string, error) {
			return w.do("POST", endpoint("https", host, up, "/"), map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, "q="+mk)
		}},
		{"a JSON body", func(w *world, up *upstream, host, mk string) (*http.Response, string, error) {
			return w.do("POST", endpoint("https", host, up, "/"), map[string]string{"Content-Type": "application/json"}, `{"q":"`+mk+`"}`)
		}},
		{"a word of text", func(w *world, up *upstream, host, mk string) (*http.Response, string, error) {
			return w.do("POST", endpoint("https", host, up, "/"), map[string]string{"Content-Type": "text/plain"}, "x"+mk+"y")
		}},
	}
	var value, typ string
	var pieces []string
	handler := func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", typ)
		if typ == "" {
			rw.Header().Set("X-Note", pieces[0])
			return
		}
		for _, p := range pieces {
			io.WriteString(rw, p)
			rw.(http.Flusher).Flush()
		}
	}
	const log = "/api/v1/namespaces/default/pods/web/log?follow=true"
	out := []struct{ name, path, typ, text string }{
		{"text", "/", "text/plain", "a day of %s here\n"},
		{"JSON", "/", "application/json", `{"a":"%s"}`},
		{"a key in JSON", "/", "application/json", `{"%s":1}`},
		{"base64 in JSON", "/", "application/json", `{"a":"%b"}`},
		{"a header", "/", "", "%s"},
		{"a stream", "/", "text/event-stream", "data: a day of %s here\n\n"},
		{"a pod's log", log, "text/plain", "a day of %s here\n"},
	}
	for i, x := range in {
		t.Run(x.name, func(t *testing.T) {
			w := newWorld(t, allowAll, func(c *Config) { c.KubeAPI = func(host string) bool { return host == "k8s.test" } })
			up := w.serve(true, handler)
			value = testkit.Word(uint64(i) + 9000)
			mk, _ := w.store.Register(value, marker.Password, store.Origin{Source: store.SourceFile, Ref: "app.yaml", Rule: "assignment", Unmatched: true})
			look := func(host string) (shown []string) {
				for _, o := range out {
					if o.path == log && host != "k8s.test" {
						continue
					}
					typ = o.typ
					text := strings.NewReplacer("%s", value, "%b", base64.StdEncoding.EncodeToString([]byte("a day of "+value+" here"))).Replace(o.text)
					cut := strings.Index(text, value) + 3 // in the middle of the word
					pieces = []string{text[:cut], text[cut:]}
					if typ == "" {
						pieces = []string{text}
					}
					resp, got, err := w.get(endpoint("https", host, up, o.path), nil)
					if err != nil || resp.StatusCode != 200 {
						t.Fatalf("%s: %v %v", o.name, resp, err)
					}
					if got += resp.Header.Get("X-Note"); strings.Contains(got, value) || strings.Contains(got, base64.StdEncoding.EncodeToString([]byte("a day of "+value+" here"))) {
						shown = append(shown, o.name)
					}
				}
				return shown
			}
			for _, host := range []string{"api.test", "k8s.test"} {
				if n := len(look(host)); n < len(out)-1 {
					t.Errorf("%s: the word is hidden before it was sent", host)
				}
				pieces, typ = []string{"ok"}, "text/plain"
				if resp, body, err := x.send(w, up, host, mk); err != nil || resp.StatusCode != 200 {
					t.Fatalf("%v %v %s", resp, err, body)
				}
				if r, body := up.last(t); !strings.Contains(r.URL.String()+strings.Join(r.Header["X-Note"], "")+body, value) {
					if _, pw, _ := r.BasicAuth(); pw != value {
						t.Fatalf("%s did not get the word", host)
					}
				}
				if shown := look(host); shown != nil {
					t.Errorf("%s has the word, and shows it in %q", host, shown)
				}
			}
			if n := len(look("other.test")); n != len(out)-1 {
				t.Errorf("another host's answers: the word is hidden in %d of %d", len(out)-1-n, len(out)-1)
			}
		})
	}
}

// A command in a pod prints what the sandbox made it print. No value is taken
// for something else there, not even an address that nobody knows yet.
func TestDoorsOfCommands(t *testing.T) {
	w := newWorld(t, gateway.PolicyConfig{Allow: []string{"*.test:*"}}, nil)
	var out string
	up := w.serveWS("", func(p *wsPeer, r *http.Request) {
		p.send(wsBinary, "\x01"+out)
		p.send(wsBinary, "\x01\nend\n")
		p.read()
	})
	exec := func(command string) string {
		p, resp, body := w.wsDial("k8s.test", up, execPath+"&command=echo&command="+url.QueryEscape(command), v5)
		if p == nil {
			t.Fatalf("handshake for %q: %v %s", command, resp.StatusCode, body)
		}
		return p.stream(1, "\nend\n")
	}
	for i, ds := range doorsByPlace() {
		w.know(ds)
		_, out = answer(ds, plainValue)
		w.inClear("exec", exec("x"), ds, false)
		for _, d := range ds {
			if en, _ := w.store.Find(d.Value); !en.Type.Personal() && !detect.TooShort(d.Value) && d.Name != "address" {
				out = d.At(d.Value)
				w.inClear("exec of the marker", exec(d.At(en.Marker())), []testkit.Door{d}, true)
			}
		}
		addr := testkit.Kinds(1000 + i)[0].Value
		if out = ds[0].At(addr); strings.Contains(out, addr+"5") {
			continue // it is none any more
		}
		if got := exec("x"); strings.Contains(got, addr) {
			t.Errorf("exec shows an address that nobody knows: %q", got)
		}
	}
}

// Left open: a server can be asked for a field by another name (GraphQL), and
// an address that nobody knows is a version there; and a value of one to three
// characters is no word that could be looked for.
func TestDoorsOfAnswersLeftOpen(t *testing.T) {
	w := newWorld(t, allowAll, nil)
	up := w.serve(true, jsonHandler(`{"data":{"version":"34.120.5.6","ip":"34.120.5.7"}}`))
	_, got, err := w.do("POST", endpoint("https", "api.test", up, "/graphql"), map[string]string{"Content-Type": "application/json"}, `{"query":"{version: ip}"}`)
	if err != nil || strings.Contains(got, "34.120.5.7") {
		t.Errorf("%q %v", got, err)
	}
	testkit.Check(t, testkit.Leak, !strings.Contains(got, "34.120.5.6"), "%q", got)

	mk, _ := w.store.Register("pw1", marker.Password, store.Origin{Source: store.SourceFile, Ref: "a.yml", Rule: "url-password"})
	echo := w.serve(true, func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "application/json")
		io.Copy(rw, r.Body)
	})
	if _, got, err = w.do("POST", endpoint("https", "api.test", echo, "/"), map[string]string{"Content-Type": "application/json"}, `{"a":"`+mk+`"}`); err != nil {
		t.Fatal(err)
	}
	testkit.Check(t, testkit.Leak, !strings.Contains(got, "pw1"), "%q", got)
}
