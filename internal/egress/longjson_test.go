package egress

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// jsonElements returns n objects of a list, most without a secret, and the
// secrets. What hides one is what the document says, not its text.
func jsonElements(n int) (elements, secrets []string) {
	far := strings.TrimSpace(strings.Repeat("what the shop needs for it ", 20))
	kinds := []string{
		`{"key": "DB_PASSWORD", "description": "FAR", "value": "PW"}`,
		`{"value": "PW", "description": "FAR", "key": "DB_PASSWORD"}`,
		`{"stdout": "{\"sensitive\":true,\"value\":\"PW\"}"}`,
		`{"key": "db", "value": "PW", "type": "secret"}`,
		`{"API key": "PW"}`,
		`{"note": "db_p\u0061ssword=PW"}`,
		`{"nested": ` + strings.Repeat("[", 2*jsonDepth) + `{"key": "DB_PASSWORD", "description": "FAR", "value": "PW"}` + strings.Repeat("]", 2*jsonDepth) + `}`,
	}
	for i := range n {
		if i%4 != 3 {
			elements = append(elements, fmt.Sprintf(`{"id": %d, "text": "a \"word\" {of [the shop\\", "tags": ["a", {"b": null}], "note": "FAR"}`, i))
		} else {
			secrets = append(secrets, testkit.Entropy(20, uint64(8400+i)))
			elements = append(elements, strings.ReplaceAll(kinds[i/4%len(kinds)], "PW", secrets[len(secrets)-1]))
		}
		elements[i] = strings.ReplaceAll(elements[i], "FAR", far)
	}
	return elements, secrets
}

// A JSON answer that is too long to be read whole is read as several short
// ones: what a short one hides stays hidden in it, wherever it is cut, and all
// else stays as it is.
func TestLongJSONIsReadAsShortOnes(t *testing.T) {
	const limit = 16 << 10
	elements, secrets := jsonElements(300) // ten times the limit
	list := strings.Join(elements, ",")
	named := func(from, to int) string {
		var b strings.Builder
		for i, e := range elements[from:to] {
			fmt.Fprintf(&b, `, "v%d": %s`, i, e)
		}
		return strings.TrimPrefix(b.String(), ", ")
	}
	long := strings.Repeat("the-shop-is-open.", 3*limit/17)
	get := func(gap testkit.Gap, name, text string, secrets ...string) {
		t.Helper()
		w := newWorld(t, allowAll, func(c *Config) { c.BufferLimit = limit })
		up := w.serve(true, func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Content-Type", "application/json")
			io.WriteString(rw, text)
		})
		_, got, err := w.get(endpoint("https", "api.test", up, "/items"), nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		shown := 0
		for _, s := range secrets {
			if strings.Contains(got, s) {
				shown++
			}
		}
		testkit.Check(t, gap, shown == 0, "%s of %d bytes: %d of %d secrets are shown", name, len(text), shown, len(secrets))
		restored := marker.Pattern.ReplaceAllStringFunc(standin.Markers(w.store, got), func(mk string) string {
			e, _ := w.store.Lookup(marker.FindAll(mk)[0].ID)
			return e.Value
		})
		if want := strings.ReplaceAll(text, `p\u0061ss`, "pass"); restored != want { // a string with a marker is written anew
			t.Errorf("%s: %d bytes come back of %d", name, len(restored), len(want))
		}
	}
	for i := 3; i < 4*7; i += 4 {
		get("", "a short answer", "["+elements[i]+"]", secrets[i/4])
	}
	get("", "a list", "["+list+"]", secrets...)
	get("", "a list on lines", "[\n  "+strings.Join(elements, ",\n  ")+"\n]\n", secrets...)
	get("", "a list in an object", `{"total": 300, "items": [`+list+`], "next": "/items?page=2"}`, secrets...)
	get("", "a list first in an object", `{"items": [`+list+`], "total": 300}`, secrets...)
	get("", "objects by name", `{"versions": {`+named(0, 300)+`}}`, secrets...)
	get("", "lists of different depth", `{"a": {"b": [`+strings.Join(elements[:100], ",")+`]}, "c": [[`+strings.Join(elements[100:200], "],[")+`]], `+named(200, 300)+`}`, secrets...)
	get("", "a list with a string larger than what is read whole", `[`+strings.Join(elements[:150], ",")+`, {"text": "`+long+`", "of": 1}, `+strings.Join(elements[150:], ",")+`]`, secrets...)
	get("", "a list with a key without an end in such a string", `[`+elements[0]+`, {"text": "`+long+` `+testkit.PEM("BEGIN RSA PRIVATE KEY")+`"}, `+elements[3]+`]`, secrets[0])
	// Only its end says that a document is a notebook.
	cell := `{"cell_type": "code", "source": ["df = load(\"orders.csv\")\n", "df.plot()\n"], "outputs": []}`
	get("", "a notebook", `{"cells": [`+strings.Repeat(cell+", ", 200)+`{"cell_type": "code", "source": ["password = \\\n", "    \"`+secrets[0]+`\"\n"]}`+strings.Repeat(", "+cell, 200)+`], "metadata": {}, "nbformat": 4}`, secrets[0])
	// A name and its value that are parted by more than is read whole.
	get("", "an object, its name first", `{"key": "DB_PASSWORD", "tags": [`+elements[0]+strings.Repeat(","+elements[0], 60)+`], "value": "`+secrets[0]+`"}`, secrets[0])
	get("", "an object under a password's name", `{"db_password": {"tags": [`+elements[0]+strings.Repeat(","+elements[0], 60)+`], "value": "`+secrets[0]+`"}}`, secrets[0])
	// A value whose name comes behind more than is read whole.
	get(testkit.Leak, "an object", `{"value": "`+secrets[0]+`", "tags": [`+elements[0]+strings.Repeat(","+elements[0], 60)+`], "key": "DB_PASSWORD"}`, secrets[0])

	// What is no document is read as text.
	get("", "a log that begins with a bracket", strings.Repeat("[INFO] the shop \"is\" open {\n", 4*limit/27)+"DB_PASSWORD="+secrets[0]+"\n", secrets[0])
	get("", "a document a line", strings.Repeat(elements[0]+"\n"+elements[3]+"\n", 60), secrets[0])
	get("", "a document without its end", "["+strings.Join(elements[:4], ",")+strings.Repeat(","+elements[0], 60)+`, {"key": "DB_PASSWORD", "value": "`+secrets[1]+`"`, secrets[:2]...)
}

// What several elements say together is hidden in a long list too, wherever it is cut: a
// key that a log has line by line, a file as the list of its lines.
func TestLongListIsReadTogether(t *testing.T) {
	quoted := func(before, text, after string) (elements []string) {
		for l := range strings.Lines(text) {
			elements = append(elements, before+testkit.Stringify(l)+after)
		}
		return elements
	}
	key := testkit.Entropy(64, 8900) + "\n" + testkit.Entropy(64, 8901) + "\n" + testkit.Entropy(20, 8902)
	pw := testkit.Entropy(20, 8903)
	for _, c := range []struct {
		name     string
		elements []string
		plain    string
		gone     []string
	}{
		{"records with a key", quoted(`{"level": "info", "message": `, testkit.PrivateKey("RSA", key), `}`), `{"level": "info", "message": "the shop is open"}`, strings.Split(key, "\n")},
		{"long records with a key", quoted(`{"message": `, testkit.PrivateKey("RSA", key), `, "of": "`+strings.Repeat("the shop ", 1<<10)+`"}`), `{"level": "info", "message": "the shop is open"}`, strings.Split(key, "\n")},
		{"the lines of a variable", quoted("", "variable \"db_password\" {\n  description = \""+strings.Repeat("what the shop needs for it ", 20)+"\"\n  default = \""+pw+"\"\n}\n", ""), `"the shop is open\n"`, []string{pw}},
		{"the lines of a setting", quoted("", "db:\n  password: >-\n    "+pw+"\n  port: 5432\n", ""), `"the shop is open\n"`, []string{pw}},
	} {
		check := func(how string, read func(s *jsonStream) (string, error)) {
			t.Helper()
			s := newJSONStream(answering(t, newWorld(t, allowAll, nil), 32<<10), store.Origin{Source: store.SourceResponse})
			got, err := read(s)
			if err != nil {
				t.Fatal(err)
			}
			rest, err := s.Close()
			if got += rest; err != nil || !strings.HasSuffix(got, c.plain+",1]") {
				t.Fatalf("%s, %s: %v, %d bytes", c.name, how, err, len(got))
			}
			for _, v := range c.gone {
				if strings.Contains(got, v) {
					t.Errorf("%s, %s: %q is shown", c.name, how, v)
				}
			}
		}
		all := strings.Join(c.elements, ",") + ","
		for n := range c.elements { // of them stand before the first cut
			n := jsonPiece - len(strings.Join(c.elements[:n], ","))
			text := "[" + strings.Repeat(c.plain+",", n/len(c.plain+",")) + all + strings.Repeat(c.plain+",", 2*jsonBeside/len(c.plain)) + "1]"
			check(fmt.Sprintf("%d bytes before the cut", n), func(s *jsonStream) (out string, err error) {
				for got, err := s.Write(text); got != "" || err != nil; got, err = s.Write("") {
					if out += got; err != nil {
						return out, err
					}
				}
				return out, nil
			})
		}
		check("one by one", func(s *jsonStream) (out string, err error) {
			text := []string{"[" + strings.Repeat(c.plain+",", 40<<10/len(c.plain))}
			for _, e := range append(c.elements, c.plain) {
				text = append(text, e+",")
			}
			for _, e := range append(text, "1]") {
				got, err := s.Lines(e)
				if out += got; err != nil {
					return out, err
				}
			}
			return out, nil
		})
	}
}

// What an object says before its long list holds for all of it: the Secrets in a
// SecretList don't say what they are. (Of a cluster's API server 64 MiB are read whole.)
func TestLongListOfClusterSecrets(t *testing.T) {
	var items, data []string
	for i := range 1500 {
		data = append(data, base64.StdEncoding.EncodeToString([]byte("the shop "+testkit.Entropy(9, uint64(9000+i)))))
		items = append(items, `{"metadata": {"name": "db"}, "type": "Opaque", "data": {"note": "`+data[i]+`"}}`)
	}
	text := `{"kind": "SecretList", "apiVersion": "v1", "metadata": {}, "items": [` + strings.Join(items, ", ") + `]}`
	for _, limit := range []int{len(text), 4 << 10} {
		w := newWorld(t, allowAll, func(c *Config) { c.BufferLimit = limit })
		up := w.serve(true, func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Content-Type", "application/json")
			io.WriteString(rw, text)
		})
		_, got, err := w.get(endpoint("https", "api.test", up, "/items"), nil)
		if err != nil || strings.Count(got, `"Opaque"`) != len(items) {
			t.Fatalf("up to %d bytes read whole: %v, %d bytes", limit, err, len(got))
		}
		if shown := slices.IndexFunc(data, func(d string) bool { return strings.Contains(got, d) }); shown >= 0 {
			t.Errorf("up to %d bytes read whole: the data of Secret %d is shown", limit, shown)
		}
	}
}

// A long answer goes on piece by piece, not only once all that has come of it is read.
func TestLongJSONGoesOnInPieces(t *testing.T) {
	const limit = 1 << 20
	elements, _ := jsonElements(100)
	list := strings.Repeat(strings.Join(elements, ",\n")+",\n", 1+limit/(50<<10))
	for name, text := range map[string]string{
		"a list":            `{"items": [` + list + `1]}`,
		"a document a line": strings.ReplaceAll(list, ",\n", "\n"),
		"a long string":     `{"text": "` + strings.Repeat("the shop is open ", 2*limit/17) + `"}`,
	} {
		s := newJSONStream(answering(t, newWorld(t, allowAll, nil), limit), store.Origin{Source: store.SourceResponse})
		pieces := 0
		for got, err := s.Write(text); got != "" || err != nil; got, err = s.Write("") {
			if err != nil {
				t.Fatal(err)
			}
			if pieces++; len(got) > 2*jsonPiece {
				t.Errorf("%s: %d bytes go on at once", name, len(got))
			}
		}
		if len(s.buf) > 2*jsonPiece || pieces < len(text)/jsonPiece/2 {
			t.Errorf("%s: %d pieces go on of %d bytes, %d bytes wait", name, pieces, len(text), len(s.buf))
		}
	}
}

// What has come of a long answer goes on when no more comes for a while.
func TestLongAnswerGoesOnInAPause(t *testing.T) {
	const limit = 4 << 10
	elements, _ := jsonElements(3)
	for name, text := range map[string]string{
		"a list":            "[" + strings.Repeat(elements[0]+",\n", 20),
		"a document a line": strings.Repeat(elements[0]+"\n", 20),
		"a log":             strings.Repeat("the shop is open\n", 400),
	} {
		w := newWorld(t, allowAll, func(c *Config) { c.BufferLimit = limit })
		done := make(chan struct{})
		up := w.serve(true, func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Content-Type", "application/json")
			io.WriteString(rw, text)
			rw.(http.Flusher).Flush()
			<-done
		})
		req, err := http.NewRequest(http.MethodGet, endpoint("https", "api.test", up, "/items"), nil)
		if err != nil {
			t.Fatal(err)
		}
		lines := make(chan int, 1)
		go func() {
			defer close(lines)
			resp, err := w.client.Transport.RoundTrip(req)
			if err != nil {
				return
			}
			defer resp.Body.Close()
			for in, n := bufio.NewScanner(resp.Body), 0; in.Scan(); {
				if n++; n == strings.Count(text, "\n")-1 { // the last may be of an element that goes on
					lines <- n
				}
			}
		}()
		select {
		case n := <-lines:
			if n == 0 {
				t.Errorf("%s: the answer broke off", name)
			}
		case <-time.After(10 * time.Second):
			t.Errorf("%s: what has come doesn't go on", name)
		}
		close(done)
	}
}

// What holds no secret comes back byte for byte, whatever its shape, whether it is a
// document or was broken, and in whatever pieces it comes.
func TestLongJSONOfAnyShape(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	var value func(deep int) string
	value = func(deep int) string {
		blank := func() string { return []string{"", "", " ", "\n  "}[r.IntN(4)] }
		kind := r.IntN(8)
		if deep == 0 {
			kind = 4 + r.IntN(4)
		}
		var of []string
		switch kind {
		case 0, 1:
			for range r.IntN(5) {
				of = append(of, blank()+value(deep-1)+blank())
			}
			return "[" + strings.Join(of, ",") + "]"
		case 2, 3:
			for i := range r.IntN(5) {
				of = append(of, fmt.Sprintf(`%s"n%d"%s:%s%s`, blank(), i, blank(), blank(), value(deep-1)))
			}
			return "{" + strings.Join(of, ",") + blank() + "}"
		case 4:
			return fmt.Sprint(r.IntN(100))
		case 5:
			return "null"
		case 6:
			return `"` + strings.Repeat("the shop is open ", r.IntN(12)) + `"`
		}
		return []string{`"a, b"`, `"{[\""`, `"\\"`, `"]},"`, `"\u00e9\n"`, `"ş"`}[r.IntN(6)]
	}
	h := answering(t, newWorld(t, allowAll, nil), 0)
	for i := range 3000 {
		text := value(6)
		switch i % 6 {
		case 0: // a part is missing
			at := r.IntN(len(text))
			text = text[:at] + text[min(len(text), at+1+r.IntN(3)):]
		case 1: // several
			text += []string{"\n", ",", ", "}[r.IntN(3)] + value(4)
		}
		h.e.cfg.BufferLimit = 1 + r.IntN(300)
		s := newJSONStream(h, store.Origin{Source: store.SourceResponse})
		var out strings.Builder
		for rest := text; rest != ""; {
			n := min(len(rest), 1+r.IntN(200))
			add := s.Write
			if r.IntN(4) == 0 {
				add = s.Lines
			}
			for got, err := add(rest[:n]); got != "" || err != nil; got, err = add("") {
				if err != nil {
					t.Fatalf("%q: %v", text, err)
				}
				out.WriteString(got)
			}
			rest = rest[n:]
		}
		got, err := s.Close()
		if out.WriteString(got); err != nil || out.String() != text {
			t.Fatalf("limit %d: %q comes back as %q, %v", h.e.cfg.BufferLimit, text, out.String(), err)
		}
	}
}

// The time a long answer takes grows with its length, whatever its shape.
func TestTimeOfLongJSON(t *testing.T) {
	const limit = 32 << 10
	elements, _ := jsonElements(100)
	list := strings.Join(elements, ",") + ","
	for name, text := range map[string]func(size int) string{
		"a list":        func(size int) string { return "[" + strings.Repeat(list, 1+size/len(list)) + "1]" },
		"a long string": func(size int) string { return `["` + strings.Repeat("the shop is open ", size/17) + `"]` },
		"lists in lists": func(size int) string {
			// Never less than is cut (limit). The names above a piece are read
			// with every piece, and what is cut at all costs more at once.
			return strings.Repeat(`{"`+strings.Repeat("n", 200)+`": [1, `, 100) + `"` + strings.Repeat("the shop is open ", size/4) + `"` + strings.Repeat("]}", 100)
		},
	} {
		by := testkit.Growth(256<<10, testkit.MostGrowth, func(size int) func() {
			h, text := answering(t, newWorld(t, allowAll, nil), limit), text(size)
			return func() {
				s := newJSONStream(h, store.Origin{Source: store.SourceResponse})
				n := 0
				for rest := text; rest != ""; {
					var piece string
					piece, rest = rest[:min(len(rest), 32<<10)], rest[min(len(rest), 32<<10):]
					for got, err := s.Write(piece); got != "" || err != nil; got, err = s.Write("") {
						if err != nil {
							t.Fatal(err)
						}
						n += len(got)
					}
				}
				if got, err := s.Close(); err != nil || n+len(got) < len(text)*9/10 {
					t.Fatal(n+len(got), err)
				}
			}
		})
		if by >= testkit.MostGrowth {
			t.Errorf("%s: four times the text takes %.0f times as long", name, by)
		}
	}
}
