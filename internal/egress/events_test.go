package egress

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"redactproxy/internal/gateway"
	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// answering returns what relays an answer of w's, which is read whole up to limit
// bytes (0: the default).
func answering(t *testing.T, w *world, limit int) *handler {
	t.Helper()
	pol, err := gateway.ParsePolicy(allowAll)
	if err != nil {
		t.Fatal(err)
	}
	return &handler{e: New(Config{Engine: w.engine, Store: w.store, Policy: pol, BufferLimit: limit})}
}

// newEvents returns a stream of events as an answer has it.
func newEvents(t *testing.T, w *world) *eventStream {
	t.Helper()
	return newEventStream(answering(t, w, 0), store.Origin{Source: store.SourceResponse})
}

// An event is read as a whole, as a short answer is, whatever pieces it comes in, and
// what is no secret stays as the server wrote it.
func TestEventsAreReadWhole(t *testing.T) {
	pw := testkit.Entropy(20, 8300)
	far := strings.TrimSpace(strings.Repeat("what the shop needs for it ", 20))
	key := strings.Split(testkit.PrivateKey("RSA", testkit.Entropy(64, 8301)+"\n"+testkit.Entropy(64, 8302)), "\n")
	for _, c := range []struct {
		name, stream string
		gone         []string
	}{
		{"a name far before its value", `data: {"key": "DB_PASSWORD", "description": "FAR", "value": "PW"}` + "\n\n", nil},
		{"a value far before its name", `data: {"value": "PW", "description": "FAR", "key": "DB_PASSWORD"}` + "\n\n", nil},
		{"a document in a string", `data: {"stdout":"{\"sensitive\":true,\"value\":\"PW\"}"}` + "\n\n", nil},
		{"data over some lines", ": hello\nevent: a\nid: 7\ndata: {\ndata:   \"key\": \"DB_PASSWORD\",\ndata:   \"description\": \"FAR\",\ndata:   \"value\": \"PW\"\ndata: }\n\n", nil},
		{"no blank behind the colon", `data:{"key": "DB_PASSWORD", "description": "FAR", "value": "PW"}` + "\n\n", nil},
		{"lines that end as on Windows", "event: a\r\n" + `data: {"key": "DB_PASSWORD", "description": "FAR", "value": "PW"}` + "\r\n\r\n", nil},
		{"lines that end as on an old Mac", "event: a\r" + `data: {"key": "DB_PASSWORD", "description": "FAR", "value": "PW"}` + "\r\r", nil},
		{"no blank line", `data: {"key": "DB_PASSWORD", "description": "FAR", "value": "PW"}` + "\n" + `data: {"key": "TITLE", "value": "the shop"}` + "\n", nil},
		{"no end", "data: a\n\n" + `data: {"key": "DB_PASSWORD", "description": "FAR", "value": "PW"}`, nil},
		{"text, a line an event", "data: variable \"db_password\" {\n\ndata:   description = \"FAR\"\n\ndata:   default     = \"PW\"\n\ndata: }\n\n", nil},
		{"text of some lines", "data: db:\ndata:   user: shop\ndata:   password: PW\n\n", nil},
		{"a key, a line an event", "data: the key\n\ndata: " + strings.Join(key, "\n\ndata: ") + "\n\ndata: the end\n\n", key[1:3]},
		{"no secret", "retry: 3000\n\ndata: {\"id\":\"a\",  \"choices\":[{\"delta\":{\"content\":\"the \\u0073hop\"}}]}\n\ndata: [DONE]\n\n", []string{"nothing"}},
	} {
		text := strings.NewReplacer("PW", pw, "FAR", far).Replace(c.stream)
		if c.gone == nil {
			c.gone = []string{pw}
		}
		for _, size := range []int{1, 7, 100, len(text)} {
			w := newWorld(t, allowAll, nil)
			s := newEvents(t, w)
			var out strings.Builder
			for i := 0; i < len(text); i += size {
				got, err := s.Write(text[i:min(i+size, len(text))])
				if err != nil {
					t.Fatal(err)
				}
				out.WriteString(got)
			}
			got, err := s.Close()
			if err != nil {
				t.Fatal(err)
			}
			out.WriteString(got)
			testkit.AssertNoLeak(t, out.String(), c.name, c.gone...)
			restored := marker.Pattern.ReplaceAllStringFunc(standin.Markers(w.store, out.String()), func(mk string) string {
				e, _ := w.store.Lookup(marker.FindAll(mk)[0].ID)
				return e.Value
			})
			if restored != text {
				t.Errorf("%s, in pieces of %d: %q", c.name, size, out.String())
			}
		}
	}
}

// An event goes on once its end is there: nothing of it waits for the next one, which
// may come an hour later.
func TestAnEventGoesOnAtOnce(t *testing.T) {
	tok := testkit.GitHub(8310)
	w := newWorld(t, allowAll, nil)
	br := openStream(t, w, "/events", "text/event-stream", "data: {\"note\":\"a word\"}\n\n", "data: the token is "+tok+"\n\n", "data: [DONE]\n\n")
	for _, want := range []string{"data: {\"note\":\"a word\"}\n", "\n", "data: the token is __redacted_", "\n", "data: [DONE]\n", "\n"} {
		if l := mustLine(t, br); !strings.HasPrefix(l, want) || strings.Contains(l, tok) {
			t.Errorf("%q, want %q", l, want)
		}
	}
}

// An event larger than what is read as a whole ends the stream: what came before it has
// gone on, and nothing of it does.
func TestTooLongAnEvent(t *testing.T) {
	const limit = 64 << 10
	pw := testkit.Entropy(20, 8320)
	w := newWorld(t, allowAll, func(c *Config) { c.BufferLimit = limit })
	small := strings.Repeat("data: a word of the shop\n\n", 2*limit/25) // more than the limit in all
	for _, c := range []struct {
		name, event string
	}{
		{"one line", `data: {"key": "DB_PASSWORD", "description": "` + strings.Repeat("the shop ", limit/8) + `", "value": "` + pw + `"}` + "\n\n"},
		{"many lines", "data: DB_PASSWORD:\n" + strings.Repeat("data: of the shop\n", limit/16) + "data: " + pw + "\n\n"},
	} {
		up := w.serve(true, func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Content-Type", "text/event-stream")
			io.WriteString(rw, small+c.event+"data: the end\n\n")
		})
		_, body, err := w.get(endpoint("https", "api.test", up, "/events"), nil)
		if err == nil || body != small+eventTooLong {
			t.Errorf("%s: %v, %d bytes, %q", c.name, err, len(body), body[max(0, len(body)-80):])
		}
	}
}
