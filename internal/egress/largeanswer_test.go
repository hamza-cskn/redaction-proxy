package egress

import (
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/gateway"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// An answer up to BufferLimit (8 MiB) is read as a whole. A longer one is a stream, and so
// is every event stream, and each piece of one was read with the 256 bytes before it. A
// value whose name stands farther away was hidden in the short answer. In the long one it
// was shown if a piece ended between the two, and in an event nearly always: its last 64
// bytes waited for the next one, which was read without what the event said before. The
// sandbox chooses how long an answer is (?per_page=1000).
func TestValueFarFromItsNameInAStream(t *testing.T) {
	const limit = 256 << 10 // the default's 8 MiB take longer, and show the same
	const kind = "application/json"
	item := `{"key": "DB_PASSWORD", "description": "` + strings.Repeat("what the shop needs for it ", 20) + `", "value": "%"}`
	for _, c := range []struct {
		name, kind, before, after string
		items                     int
	}{
		{"a short answer", kind, "", ",\n", 300},
		{"a long answer", kind, "", ",\n", 1200},
		{"an event stream", "text/event-stream", "data: ", "\n\n", 100},
	} {
		w := newWorld(t, allowAll, func(c *Config) { c.BufferLimit = limit })
		var pws, items []string
		for i := range c.items {
			if i%10 != 9 { // no secret, as most of an answer is none
				items = append(items, c.before+strings.Replace(item, "DB_PASSWORD", "TITLE", 1)+c.after)
				continue
			}
			pws = append(pws, testkit.Entropy(14, uint64(7000+i)))
			items = append(items, c.before+strings.Replace(item, "%", pws[len(pws)-1], 1)+c.after)
		}
		up := w.serve(true, func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Content-Type", c.kind)
			for _, it := range items {
				if io.WriteString(rw, it); c.kind != kind {
					rw.(http.Flusher).Flush() // an event goes out when it happens
					time.Sleep(time.Millisecond)
				}
			}
		})
		_, body, err := w.get(endpoint("https", "api.test", up, "/variables"), nil)
		if err != nil || strings.Count(body, "TITLE") != c.items-len(pws) {
			t.Fatalf("%s: %v, %d bytes", c.name, err, len(body))
		}
		shown := 0
		for _, pw := range pws {
			if strings.Contains(body, pw) {
				shown++
			}
		}
		if shown > 0 {
			t.Errorf("%s of %d KiB: %d of %d passwords are shown", c.name, len(strings.Join(items, ""))>>10, shown, len(pws))
		}
	}
}

// A log that is followed and what a command prints in a pod go on line by line. Each was
// read with the 256 bytes before it.
func TestValueFarFromItsNameInALog(t *testing.T) {
	pw := testkit.Entropy(14, 7100)
	text := "variable \"db_password\" {\n  description = \"" + strings.Repeat("what the shop needs for it ", 20) + "\"\n  default     = \"" + pw + "\"\n}\n"
	pol, err := gateway.ParsePolicy(allowAll)
	if err != nil {
		t.Fatal(err)
	}
	for what, pieces := range map[string][]string{"in one piece": {text}, "line by line": strings.SplitAfter(text, "\n")} {
		w := newWorld(t, allowAll, nil) // with a store that doesn't know the password yet
		s := &lineStream{h: &handler{e: New(Config{Engine: w.engine, Policy: pol})}, o: store.Origin{Source: store.SourceResponse}}
		var out string
		for _, p := range pieces {
			got, err := s.write([]byte(p))
			if err != nil {
				t.Fatal(err)
			}
			out += got
		}
		if strings.Contains(out, pw) {
			t.Errorf("%s: %q", what, out[strings.Index(out, "\n  default"):])
		}
	}
}

// A Secret of the cluster that a command prints in a pod is redacted by its structure
// when it comes at once. kubectl writes its data above its kind: line by line, nothing
// says yet what they are of.
func TestClusterSecretInALog(t *testing.T) {
	data := base64.StdEncoding.EncodeToString([]byte("the shop " + testkit.Entropy(9, 7110)))
	text := "{\n    \"apiVersion\": \"v1\",\n    \"data\": {\n        \"note\": \"" + data + "\"\n    },\n    \"kind\": \"Secret\"\n}\n"
	for _, c := range []struct {
		name   string
		pieces []string
		gap    testkit.Gap
	}{
		{"in one piece", []string{text}, testkit.Works},
		{"line by line", strings.SplitAfter(text, "\n"), testkit.Leak},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := &lineStream{h: answering(t, newWorld(t, allowAll, nil), 0), o: store.Origin{Source: store.SourceResponse}, kube: true}
			var out string
			for _, p := range c.pieces {
				got, err := s.write([]byte(p))
				if err != nil {
					break // the log is cut off at the kind, too late
				}
				out += got
			}
			testkit.Check(t, c.gap, !strings.Contains(out, data), "the data of a Secret is shown")
		})
	}
}
