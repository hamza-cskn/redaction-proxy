package vendor

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/alarm"
	"redactproxy/internal/detect"
	"redactproxy/internal/jsontree"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

const proxiedToken = "0123456789abcdef0123456789abcdef"

// proxiedRig is the face in proxied mode, before a vendor that answers what answer
// says to the request's body.
type proxiedRig struct {
	st     *store.Store
	bus    *alarm.Bus
	url    string // with the token
	face   string
	h      *Handler
	req    *http.Request // the last that the vendor got
	got    string        // its body
	answer func(w http.ResponseWriter, body string)
}

func newProxied(t *testing.T) *proxiedRig {
	t.Helper()
	r := &proxiedRig{answer: func(w http.ResponseWriter, _ string) { writeJSON(w, `{}`) }}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		r.req, r.got = req, string(b)
		r.answer(w, r.got)
	}))
	t.Cleanup(up.Close)
	st, err := store.Open(filepath.Join(t.TempDir(), "s"), []byte(testkit.Entropy(32, 1)), "rp-test")
	if err != nil {
		t.Fatal(err)
	}
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	ups := map[string]string{}
	for _, v := range Vendors {
		ups[v.ID] = up.URL
	}
	r.st, r.bus = st, alarm.New(alarm.Config{FreezeAfter: 100, Log: quiet})
	r.h, err = New(Config{Upstreams: ups, Engine: detect.New(st, detect.Config{}), Store: st, Alarms: r.bus, Log: quiet,
		Proxied: &Proxied{Token: proxiedToken, Workspace: "/work/shop"}})
	if err != nil {
		t.Fatal(err)
	}
	face := httptest.NewServer(r.h)
	t.Cleanup(face.Close)
	r.face, r.url = face.URL, face.URL+"/"+proxiedToken
	return r
}

func writeJSON(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "application/json")
	io.WriteString(w, body)
}

func writeEvents(w http.ResponseWriter, events ...string) {
	w.Header().Set("Content-Type", "text/event-stream")
	for _, e := range events {
		var typed struct{ Type string }
		if json.Unmarshal([]byte(e), &typed) == nil && typed.Type != "" {
			io.WriteString(w, "event: "+typed.Type+"\n")
		}
		io.WriteString(w, "data: "+e+"\n\n")
	}
}

// ask sends body as the agent does, and returns what it gets.
func (r *proxiedRig) ask(t *testing.T, path, body string, hdr ...string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, r.url+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(b)
}

// know registers value and returns what the model sees for it.
func (r *proxiedRig) know(t *testing.T, value string, typ marker.Type) string {
	t.Helper()
	mk, err := r.st.Register(value, typ, store.Origin{Source: store.SourceFile, Ref: ".env"})
	if err != nil {
		t.Fatal(err)
	}
	return mk
}

func (r *proxiedRig) told(part string) int {
	n := 0
	for _, e := range r.bus.Recent(0) {
		if strings.Contains(e.Kind, part) {
			n++
		}
	}
	return n
}

func str(s string) string {
	b, err := jsontree.Encode(s)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func parse(t *testing.T, s string) jsontree.Object {
	t.Helper()
	v, err := jsontree.Parse([]byte(s))
	o, ok := v.(jsontree.Object)
	if err != nil || !ok {
		t.Fatalf("no JSON object: %q", s)
	}
	return o
}

func eventsOf(t *testing.T, stream string) (out []jsontree.Object) {
	t.Helper()
	for line := range strings.Lines(stream) {
		if data, ok := strings.CutPrefix(line, "data: "); ok && strings.TrimSpace(data) != "[DONE]" {
			out = append(out, parse(t, data))
		}
	}
	return out
}

// odd is a password that JSON has to escape.
const odd = `q7"Vz\k9#Lm2xTr`

// What the agent read goes as markers, the agent's own key as it is, and what the
// API needs isn't touched.
func TestProxiedHidesWhatTheAgentSends(t *testing.T) {
	r := newProxied(t)
	pass, token, key := "Tr0ub4dor-"+testkit.Entropy(12, 3), testkit.GitHub(4), "sk-ant-api03-"+testkit.Entropy(80, 11)
	pem := testkit.PrivateKey("RSA", testkit.Entropy(64, 5)+"\n"+testkit.Entropy(64, 6))
	numbered := ""
	for i, l := range strings.Split(strings.TrimSpace(pem), "\n") {
		numbered += fmt.Sprintf("%6d→%s\n", i+1, l)
	}
	body := `{"model":"claude-x","max_tokens":100,"system":"Be brief.","messages":[` +
		`{"role":"user","content":"see .env"},` +
		`{"role":"assistant","content":[{"type":"tool_use","id":"toolu_01A","name":"Read","input":{"file_path":"/work/shop/.env"}},` +
		`{"type":"tool_use","id":"toolu_01B","name":"Read","input":{"file_path":"/work/shop/id_rsa"}},` +
		`{"type":"tool_use","id":"toolu_01C","name":"Bash","input":{"command":` + str("GH_TOKEN="+token+" gh pr list") + `}}]},` +
		`{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_01A","content":` + str("     1→PORT=8080\n     2→DB_PASSWORD="+pass+"\n") + `},` +
		`{"type":"tool_result","tool_use_id":"toolu_01B","content":[{"type":"text","text":` + str(numbered) + `}]},` +
		`{"type":"tool_result","tool_use_id":"toolu_01C","content":"nothing"}]}]}`
	code, _ := r.ask(t, "/v/anthropic/v1/messages?beta=true", body, "X-Api-Key", key, "Anthropic-Version", "2023-06-01", "Cookie", "a=b")
	if code != 200 {
		t.Fatal(code)
	}
	for _, secret := range []string{pass, token, testkit.Entropy(64, 5), testkit.Entropy(64, 6), key} {
		if strings.Contains(r.got, secret) {
			t.Errorf("%q went to the model:\n%s", secret, r.got)
		}
	}
	for _, same := range []string{`"id":"toolu_01A"`, `"tool_use_id":"toolu_01C"`, `"model":"claude-x"`, `"file_path":"/work/shop/.env"`, `     1→PORT=8080\n     2→DB_PASSWORD=__redacted_`, `"content":"nothing"`} {
		if !strings.Contains(r.got, same) {
			t.Errorf("no %s in\n%s", same, r.got)
		}
	}
	if h := r.req.Header; h.Get("X-Api-Key") != key || h.Get("Anthropic-Version") != "2023-06-01" || h.Get("Cookie") != "" || r.req.URL.Path != "/v1/messages" || r.req.URL.RawQuery != "beta=true" {
		t.Errorf("the vendor got %s, %v", r.req.URL, h)
	}
	if n := r.told("hidden from the model"); n != 3 {
		t.Errorf("the console was told of %d values, not 3", n)
	}
	first := r.got
	if r.ask(t, "/v/anthropic/v1/messages", body); r.got != first {
		t.Error("the same request goes in another form: no prompt cache holds")
	}
	// The key comes back as the file has it, without the numbers of its lines.
	mk := ""
	for _, m := range marker.FindAll(r.got) {
		if e, ok := r.st.InScope(m.ID); ok && strings.Contains(e.Value, "PRIVATE KEY") {
			mk = marker.Format(m.Type, m.ID)
			if strings.TrimSpace(e.Value) != strings.TrimSpace(pem) {
				t.Errorf("the key is kept as %q", e.Value)
			}
		}
	}
	if mk == "" {
		t.Error("the private key has no marker")
	}
}

// The user's key in the body of a request, or in one to another vendor.
func TestProxiedLearnsTheKey(t *testing.T) {
	r := newProxied(t)
	for _, c := range []struct{ path, header, scheme string }{
		{"/v/anthropic/v1/messages", "X-Api-Key", ""}, {"/v/anthropic/v1/messages", "Authorization", "Bearer "}, {"/v/openai/v1/responses", "Authorization", "Bearer "}, {"/v/google/v1beta/models/x:generateContent", "X-Goog-Api-Key", ""},
	} {
		key := "live-" + testkit.Entropy(30, uint64(len(c.path)+len(c.header)))
		r.ask(t, c.path, `{"x":"it is `+key+` you know"}`, c.header, c.scheme+key)
		if strings.Contains(r.got, key) || r.req.Header.Get(c.header) != c.scheme+key {
			t.Errorf("%s: sent %s with %q", c.path, r.got, r.req.Header.Get(c.header))
		}
	}
	key := "AIza" + testkit.Entropy(35, 9)
	if r.ask(t, "/v/google/v1beta/models/x:generateContent?alt=sse&key="+key, `{"x":"`+key+`"}`); r.req.URL.RawQuery != "alt=sse&key="+key || strings.Contains(r.got, key) {
		t.Errorf("sent %s to %s", r.got, r.req.URL)
	}
	// It is Google's alone that has its key in the address.
	if r.ask(t, "/v/openai/v1/models?key="+key, `{}`); strings.Contains(r.req.URL.RawQuery, key) {
		t.Errorf("sent to %s", r.req.URL)
	}
}

// shape is how one API streams a text and the input of a tool, both in pieces.
type shape struct {
	name, path string
	stream     func(text, input []string) []string
	// read returns the text and the input that a client puts together.
	read func(t *testing.T, evs []jsontree.Object) (text, input string)
	// next is the request that has both, as they came.
	next func(text, input string) string
}

func obj(o jsontree.Object, keys ...string) jsontree.Object {
	for _, k := range keys {
		o = o.Object(k)
	}
	return o
}

var shapes = []shape{
	{"anthropic", "/v/anthropic/v1/messages", func(text, input []string) []string {
		evs := []string{`{"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","content":[]}}`,
			`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`, `{"type":"ping"}`}
		for _, s := range text {
			evs = append(evs, `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":`+str(s)+`}}`)
		}
		evs = append(evs, `{"type":"content_block_stop","index":0}`, `{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"toolu_1","name":"Write","input":{}}}`)
		for _, s := range input {
			evs = append(evs, `{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":`+str(s)+`}}`)
		}
		return append(evs, `{"type":"content_block_stop","index":1}`, `{"type":"message_delta","delta":{"stop_reason":"tool_use"}}`, `{"type":"message_stop"}`)
	}, func(t *testing.T, evs []jsontree.Object) (text, input string) {
		stopped := map[string]bool{}
		for _, ev := range evs {
			i := number(ev, "index")
			if d := ev.Object("delta"); ev.String("type") == "content_block_delta" {
				if text, input = text+d.String("text"), input+d.String("partial_json"); stopped[i] {
					t.Error("a delta after its block's end")
				}
			}
			stopped[i] = stopped[i] || ev.String("type") == "content_block_stop"
		}
		if len(stopped) != 2 || evs[len(evs)-1].String("type") != "message_stop" {
			t.Errorf("ends with %v", evs[len(evs)-1])
		}
		return text, input
	}, func(text, input string) string {
		return `{"messages":[{"role":"assistant","content":[{"type":"text","text":` + str(text) + `},{"type":"tool_use","id":"toolu_1","name":"Write","input":` + input + `}]}]}`
	}},
	{"chat", "/v/openrouter/v1/chat/completions", func(text, input []string) []string {
		chunk := func(delta, why string) string {
			return `{"id":"c1","object":"chat.completion.chunk","model":"m","choices":[{"index":0,"delta":` + delta + `,"finish_reason":` + why + `}]}`
		}
		evs := []string{chunk(`{"role":"assistant","content":""}`, "null")}
		for _, s := range text {
			evs = append(evs, chunk(`{"content":`+str(s)+`}`, "null"))
		}
		evs = append(evs, chunk(`{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"write","arguments":""}}]}`, "null"))
		for i, s := range input {
			why := "null"
			if i == len(input)-1 { // some vendors end with the last piece
				why = `"tool_calls"`
			}
			evs = append(evs, chunk(`{"tool_calls":[{"index":0,"function":{"arguments":`+str(s)+`}}]}`, why))
		}
		return append(evs, `{"id":"c1","choices":[],"usage":{"total_tokens":7}}`, "[DONE]")
	}, func(t *testing.T, evs []jsontree.Object) (text, input string) {
		ended := 0
		for _, ev := range evs {
			c := first(ev, "choices")
			d := c.Object("delta")
			s := d.String("content") + obj(first(d, "tool_calls"), "function").String("arguments")
			if text, input = text+d.String("content"), input+obj(first(d, "tool_calls"), "function").String("arguments"); ended > 0 && s != "" {
				t.Error("a delta after the choice's end")
			}
			if c.String("finish_reason") != "" {
				ended++
			}
		}
		if ended != 1 {
			t.Errorf("the choice ended %d times", ended)
		}
		return text, input
	}, func(text, input string) string {
		return `{"messages":[{"role":"assistant","content":` + str(text) + `,"tool_calls":[{"id":"call_1","type":"function","function":{"name":"write","arguments":` + str(input) + `}}]}]}`
	}},
	{"responses", "/v/openai/v1/responses", func(text, input []string) []string {
		var evs []string
		for _, s := range text {
			evs = append(evs, `{"type":"response.output_text.delta","item_id":"m1","output_index":0,"content_index":0,"delta":`+str(s)+`}`)
		}
		whole, args := str(strings.Join(text, "")), str(strings.Join(input, ""))
		evs = append(evs, `{"type":"response.output_text.done","item_id":"m1","output_index":0,"content_index":0,"text":`+whole+`}`,
			`{"type":"response.output_item.added","output_index":1,"item":{"type":"function_call","id":"f1","call_id":"call_1","name":"write","arguments":""}}`)
		for _, s := range input {
			evs = append(evs, `{"type":"response.function_call_arguments.delta","item_id":"f1","output_index":1,"delta":`+str(s)+`}`)
		}
		call := `{"type":"function_call","id":"f1","call_id":"call_1","name":"write","arguments":` + args + `}`
		return append(evs, `{"type":"response.function_call_arguments.done","item_id":"f1","output_index":1,"arguments":`+args+`}`,
			`{"type":"response.output_item.done","output_index":1,"item":`+call+`}`,
			`{"type":"response.completed","response":{"id":"r1","error":null,"output":[{"type":"message","id":"m1","role":"assistant","content":[{"type":"output_text","text":`+whole+`}]},`+call+`]}}`)
	}, func(t *testing.T, evs []jsontree.Object) (text, input string) {
		for _, ev := range evs {
			switch ev.String("type") {
			case "response.output_text.delta":
				text += ev.String("delta")
			case "response.function_call_arguments.delta":
				input += ev.String("delta")
			case "response.output_text.done":
				if ev.String("text") != text {
					t.Errorf("done with %q after %q", ev.String("text"), text)
				}
			case "response.function_call_arguments.done":
				if ev.String("arguments") != input {
					t.Errorf("done with %q after %q", ev.String("arguments"), input)
				}
			case "response.output_item.done":
				if ev.Object("item").String("arguments") != input {
					t.Errorf("the item has %q after %q", ev.Object("item").String("arguments"), input)
				}
			case "response.completed":
				out := objects(ev.Object("response"), "output")
				if first(out[0], "content").String("text") != text || out[1].String("arguments") != input {
					t.Errorf("the response has %v", out)
				}
			}
		}
		return text, input
	}, func(text, input string) string {
		return `{"input":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":` + str(text) + `}]},{"type":"function_call","call_id":"call_1","name":"write","arguments":` + str(input) + `}]}`
	}},
	{"google", "/v/google/v1beta/models/g:streamGenerateContent?alt=sse", func(text, input []string) []string {
		var evs []string
		for _, s := range text {
			evs = append(evs, `{"candidates":[{"index":0,"content":{"role":"model","parts":[{"text":`+str(s)+`}]}}]}`)
		}
		return append(evs, `{"candidates":[{"index":0,"content":{"role":"model","parts":[{"functionCall":{"name":"write","args":`+strings.Join(input, "")+`},"thoughtSignature":"c2ln"}]},"finishReason":"STOP"}],"usageMetadata":{"totalTokenCount":7}}`)
	}, func(t *testing.T, evs []jsontree.Object) (text, input string) {
		for _, ev := range evs {
			for _, p := range objects(first(ev, "candidates").Object("content"), "parts") {
				if s, ok := member[string](p, "text"); ok {
					if text += s; input != "" || s == "" {
						t.Error("an empty text, or one after the call")
					}
				} else {
					b, _ := jsontree.Encode(obj(p, "functionCall", "args"))
					input = string(b)
				}
			}
		}
		return text, input
	}, func(text, input string) string {
		return `{"contents":[{"role":"model","parts":[{"text":` + str(text) + `},{"functionCall":{"name":"write","args":` + input + `},"thoughtSignature":"c2ln"}]}]}`
	}},
}

// Wherever a stream is cut, the agent gets the values, with the escapes that their
// place needs; and the next request has the same markers in the same places.
func TestProxiedRestoresStreams(t *testing.T) {
	for _, sh := range shapes {
		t.Run(sh.name, func(t *testing.T) {
			r := newProxied(t)
			pass, addr, host := r.know(t, odd, marker.Password), r.know(t, "10.20.30.40", marker.IP), r.know(t, "db.corp-internal.net", marker.Hostname)
			text := "Use " + pass + " at " + addr + ", host " + host + "."
			input := `{"path":"/work/shop/a.env","content":` + str("PASS="+pass+"\nHOST="+host+"\nADDR="+addr) + `}`
			wantText := "Use " + odd + " at 10.20.30.40, host db.corp-internal.net."
			wantInput := parse(t, `{"path":"/work/shop/a.env","content":`+str("PASS="+odd+"\nHOST=db.corp-internal.net\nADDR=10.20.30.40")+`}`)
			check := func(cut string, texts, inputs []string) {
				r.answer = func(w http.ResponseWriter, _ string) { writeEvents(w, sh.stream(texts, inputs)...) }
				_, stream := r.ask(t, sh.path, `{}`)
				gotText, gotInput := sh.read(t, eventsOf(t, stream))
				if gotText != wantText {
					t.Fatalf("%s: text %q", cut, gotText)
				}
				if v := parse(t, gotInput); v.String("content") != wantInput.String("content") || v.String("path") != wantInput.String("path") {
					t.Fatalf("%s: input %s", cut, gotInput)
				}
				r.answer = func(w http.ResponseWriter, _ string) { writeJSON(w, `{}`) }
				r.ask(t, sh.path, sh.next(gotText, gotInput))
				if want := sh.next(text, input); r.got != want {
					t.Fatalf("%s: the next request is\n%s, not\n%s", cut, r.got, want)
				}
			}
			for i := range len(text) + 1 {
				j := min(i, len(input))
				check(fmt.Sprint("cut at ", i), []string{text[:i], text[i:]}, []string{input[:j], input[j:]})
			}
			for i := len(text) + 1; i < len(input); i++ {
				check(fmt.Sprint("cut at ", i), []string{text}, []string{input[:i], input[i:]})
			}
			check("in single bytes", strings.Split(text, ""), strings.Split(input, ""))
			check("in one piece", []string{text}, []string{input})
		})
	}
}

// The same as whole documents, gzipped.
func TestProxiedRestoresWholeAnswers(t *testing.T) {
	r := newProxied(t)
	mk := r.know(t, odd, marker.Password)
	in, out := `{"content":`+str("P="+mk)+`}`, `{"content":`+str("P="+odd)+`}`
	for _, c := range []struct{ path, answer string }{
		{"/v/anthropic/v1/messages", `{"type":"message","content":[{"type":"text","text":%[1]s},{"type":"tool_use","id":"toolu_1","name":"Write","input":%[2]s}]}`},
		{"/v/deepseek/v1/chat/completions", `{"choices":[{"index":0,"message":{"role":"assistant","content":%[1]s,"tool_calls":[{"id":"c1","type":"function","function":{"name":"w","arguments":%[3]s}}]},"finish_reason":"tool_calls"}]}`},
		{"/v/xai/v1/responses", `{"output":[{"type":"message","content":[{"type":"output_text","text":%[1]s}]},{"type":"function_call","call_id":"c1","name":"w","arguments":%[3]s}]}`},
		{"/v/google/v1beta/models/g:generateContent", `{"candidates":[{"content":{"role":"model","parts":[{"text":%[1]s},{"functionCall":{"name":"w","args":%[2]s}}]},"finishReason":"STOP"}]}`},
		{"/v/google/v1beta/models/g:streamGenerateContent", `[{"candidates":[{"content":{"role":"model","parts":[{"text":%[1]s},{"functionCall":{"name":"w","args":%[2]s}}]},"finishReason":"STOP"}]}]`},
	} {
		fill := func(text, input string) string {
			s := fmt.Sprintf(c.answer+"%.0[1]s%.0[2]s%.0[3]s", str(text), input, str(input))
			return s
		}
		r.answer = func(w http.ResponseWriter, _ string) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "gzip")
			io.WriteString(w, gzipped(fill("it is "+mk, in)))
		}
		if _, got := r.ask(t, c.path, `{}`); got != fill("it is "+odd, out) {
			t.Errorf("%s: the agent got\n%s", c.path, got)
		}
	}
}

// A Google stream that comes as one array has a marker over two of its elements.
func TestProxiedRestoresAnArray(t *testing.T) {
	r := newProxied(t)
	mk := r.know(t, odd, marker.Password)
	r.answer = func(w http.ResponseWriter, _ string) {
		writeJSON(w, `[{"candidates":[{"content":{"parts":[{"text":"a `+mk[:20]+`"}]}}]},{"candidates":[{"content":{"parts":[{"text":"`+mk[20:]+`"}]}}]}]`)
	}
	_, got := r.ask(t, "/v/google/v1beta/models/g:streamGenerateContent", `{}`)
	var all []struct {
		Candidates []struct {
			Content struct{ Parts []struct{ Text string } }
		}
	}
	text := ""
	if err := json.Unmarshal([]byte(got), &all); err != nil {
		t.Fatal(err)
	}
	for _, e := range all {
		text += e.Candidates[0].Content.Parts[0].Text
	}
	if text != "a "+odd {
		t.Errorf("got %q", text)
	}
}

// In a JSON file the value has the escapes of the string that it is in, also where
// the tool writes only a line of it, and the input needs its own on top.
func TestProxiedEscapesInAJSONFile(t *testing.T) {
	r := newProxied(t)
	mk := r.know(t, odd, marker.Password)
	line := func(s string) string {
		return `{"file_path":"/work/shop/conf.json","old_string":"x","new_string":` + str(`  "password": `+s+`,`) + `}`
	}
	r.answer = func(w http.ResponseWriter, _ string) {
		writeEvents(w, shapes[0].stream(nil, []string{line(`"` + mk + `"`)})...)
	}
	_, stream := r.ask(t, shapes[0].path, `{}`)
	if _, input := shapes[0].read(t, eventsOf(t, stream)); input != line(str(odd)) {
		t.Errorf("the tool gets %s", input)
	}
	// The next request brings it back as it was.
	if r.ask(t, shapes[0].path, shapes[0].next("", line(str(odd)))); r.got != shapes[0].next("", line(`"`+mk+`"`)) {
		t.Errorf("sent %s", r.got)
	}
}

// An input that the model didn't finish has the values too, and a stream that ends
// early what was held back.
func TestProxiedRestoresWhatIsCutOff(t *testing.T) {
	r := newProxied(t)
	mk := r.know(t, odd, marker.Password)
	evs := shapes[0].stream([]string{"it is " + mk}, []string{`{"content":"P=` + mk + ` and`})
	r.answer = func(w http.ResponseWriter, _ string) { writeEvents(w, evs...) }
	_, stream := r.ask(t, shapes[0].path, `{}`)
	if _, input := shapes[0].read(t, eventsOf(t, stream)); input != `{"content":"P=q7\"Vz\\k9#Lm2xTr and` {
		t.Errorf("the tool gets %s", input)
	}
	r.answer = func(w http.ResponseWriter, _ string) { writeEvents(w, evs[:4]...) }
	_, stream = r.ask(t, shapes[0].path, `{}`)
	got := ""
	for _, ev := range eventsOf(t, stream) {
		got += ev.Object("delta").String("text")
	}
	if got != "it is "+odd {
		t.Errorf("a stream that ends early: %q", got)
	}
}

// What the vendor signed reaches the agent as it is, and goes back so, with
// a value in it too that the model wrote by itself.
func TestProxiedThinkingUnchanged(t *testing.T) {
	r := newProxied(t)
	mk := r.know(t, odd, marker.Password)
	r.know(t, "correct-horse-battery-9", marker.Password)
	think := "The marker " + mk + " or correct-horse-battery-9?"
	block := `{"type":"thinking","thinking":` + str(think) + `,"signature":"RXhhbXBsZVNpZ25hdHVyZQ=="}`
	redacted := `{"type":"redacted_thinking","data":"RXhhbXBsZURhdGE="}`
	next := `{"messages":[{"role":"assistant","content":[` + block + `,` + redacted + `]}]}`
	r.answer = func(w http.ResponseWriter, _ string) {
		writeEvents(w, `{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"","signature":""}}`,
			`{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":`+str(think)+`}}`,
			`{"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"RXhhbXBsZVNpZ25hdHVyZQ=="}}`,
			`{"type":"content_block_stop","index":0}`, `{"type":"content_block_start","index":1,"content_block":`+redacted+`}`)
	}
	if _, got := r.ask(t, "/v/anthropic/v1/messages", `{}`); !strings.Contains(got, str(think)) || !strings.Contains(got, redacted) {
		t.Fatalf("the agent got\n%s", got)
	}
	if r.ask(t, "/v/anthropic/v1/messages", next); r.got != next {
		t.Errorf("went back as\n%s", r.got)
	}
	// As a whole document too.
	r2 := newProxied(t)
	r2.know(t, "correct-horse-battery-9", marker.Password)
	r2.answer = func(w http.ResponseWriter, _ string) { writeJSON(w, `{"content":[`+block+`,`+redacted+`]}`) }
	if _, got := r2.ask(t, "/v/anthropic/v1/messages", `{}`); got != `{"content":[`+block+`,`+redacted+`]}` {
		t.Fatalf("the agent got\n%s", got)
	}
	if r2.ask(t, "/v/anthropic/v1/messages", next); r2.got != next {
		t.Errorf("went back as\n%s", r2.got)
	}
	// One that came from no answer is searched for what is known, and the user told.
	r3 := newProxied(t)
	r3.know(t, "correct-horse-battery-9", marker.Password)
	if r3.ask(t, "/v/anthropic/v1/messages", next); strings.Contains(r3.got, "correct-horse") || r3.told("signed") != 1 {
		t.Errorf("went as\n%s", r3.got)
	}
}

// A value that is found only in a later message is hidden in those before it too.
func TestProxiedHidesInEarlierMessages(t *testing.T) {
	r := newProxied(t)
	pass := "Tr0ub4dor-" + testkit.Entropy(12, 3)
	r.ask(t, "/v/openai/v1/chat/completions", `{"messages":[{"role":"user","content":"why `+pass+`?"},{"role":"user","content":"DB_PASSWORD=`+pass+`"}]}`)
	if strings.Contains(r.got, pass) || testkit.Markers(r.got) != 2 {
		t.Errorf("sent %s", r.got)
	}
}

// A value too large for a marker comes back all the same.
func TestProxiedRestoresACut(t *testing.T) {
	r := newProxied(t)
	pem := testkit.PrivateKey("RSA", strings.Repeat(testkit.Entropy(64, 5)+"\n", 200))
	r.ask(t, "/v/openai/v1/chat/completions", `{"messages":[{"role":"tool","tool_call_id":"c1","content":`+str(pem)+`}]}`)
	cut := detect.CutPattern.FindString(r.got)
	if cut == "" || strings.Contains(r.got, testkit.Entropy(64, 5)) {
		t.Fatalf("sent %.300s", r.got)
	}
	for _, at := range []int{3, 14, 20, len(cut) - 1} {
		r.answer = func(w http.ResponseWriter, _ string) {
			writeEvents(w, shapes[0].stream([]string{cut[:at], cut[at:]}, []string{`{"content":"` + cut + `"}`})...)
		}
		_, stream := r.ask(t, shapes[0].path, `{}`)
		text, input := shapes[0].read(t, eventsOf(t, stream))
		if in := parse(t, input).String("content"); strings.TrimSpace(text) != strings.TrimSpace(pem) || strings.TrimSpace(in) != strings.TrimSpace(pem) {
			t.Fatalf("cut at %d: the agent got %.100q and %.100q", at, text, in)
		}
	}
}

// The user says that a value is none: it goes in clear, and its marker, which
// nothing gives back any more, isn't sent again.
func TestProxiedForgetsAnExemptValue(t *testing.T) {
	r := newProxied(t)
	mk := r.know(t, "10.20.30.40", marker.IP)
	r.answer = func(w http.ResponseWriter, _ string) {
		writeJSON(w, `{"content":[{"type":"text","text":"at `+mk+`"}]}`)
	}
	_, got := r.ask(t, "/v/anthropic/v1/messages", `{}`)
	if got != `{"content":[{"type":"text","text":"at 10.20.30.40"}]}` {
		t.Fatal(got)
	}
	r.ask(t, "/v/anthropic/v1/messages", got)
	for _, e := range r.st.Entries() {
		if e.Value == "10.20.30.40" {
			if err := r.st.Exempt(e.ID); err != nil {
				t.Fatal(err)
			}
		}
	}
	if r.ask(t, "/v/anthropic/v1/messages", got); r.got != got {
		t.Errorf("sent %s", r.got)
	}
}

// A picture goes as it is, and the console says so; a text in base64 is searched.
func TestProxiedFilesInARequest(t *testing.T) {
	r := newProxied(t)
	pass := "Tr0ub4dor-" + testkit.Entropy(12, 3)
	png := base64.StdEncoding.EncodeToString([]byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"))
	text := base64.StdEncoding.EncodeToString([]byte("DB_PASSWORD=" + pass + "\n"))
	for i, body := range []string{
		`{"messages":[{"content":[{"type":"image","source":{"type":"base64","media_type":"image/png","data":"%s"}}]}]}`,
		`{"messages":[{"content":[{"type":"image_url","image_url":{"url":"data:image/png;base64,%s"}}]}]}`,
		`{"contents":[{"parts":[{"inlineData":{"mimeType":"image/png","data":"%s"}}]}]}`,
		`{"input":[{"content":[{"type":"input_file","filename":"a.txt","file_data":"%s"}]}]}`,
	} {
		sent := fmt.Sprintf(body, png)
		if r.ask(t, "/v/openai/v1/x", sent); r.got != sent || r.told("no text") != 1 {
			t.Errorf("%d: sent %s, told %d times", i, r.got, r.told("no text"))
		}
		if r.ask(t, "/v/openai/v1/x", fmt.Sprintf(body, text)); strings.Contains(r.got, text) || strings.Contains(r.got, pass) {
			t.Errorf("%d: sent %s", i, r.got)
		}
	}
}

// Whatever can't be searched isn't sent, and the agent and the console are told.
func TestProxiedRefusesWhatItCannotRead(t *testing.T) {
	r := newProxied(t)
	for name, c := range map[string]struct {
		body string
		hdr  []string
		says string
	}{
		"a form":           {"--x\r\nContent-Disposition: form-data; name=\"file\"\r\n\r\nDB_PASSWORD=abc\r\n--x--", []string{"Content-Type", "multipart/form-data; boundary=x"}, "only a request in JSON"},
		"half a document":  {`{"messages":[`, nil, "only a request in JSON"},
		"another encoding": {"xx", []string{"Content-Encoding", "zstd"}, "encoding"},
		"a WebSocket":      {"", []string{"Connection", "Upgrade", "Upgrade", "websocket"}, "upgrades"},
	} {
		if code, got := r.ask(t, "/v/openai/v1/files", c.body, c.hdr...); code < 400 || !strings.Contains(got, c.says) {
			t.Errorf("%s: %d %s", name, code, got)
		}
	}
	if r.req != nil {
		t.Errorf("the vendor got %s", r.got)
	}
	if code, _ := r.ask(t, "/v/bedrock/model/x/invoke", `{}`); code != http.StatusNotFound {
		t.Errorf("a vendor that isn't known: %d", code)
	}
	if r.told("a request of the agent's was refused") != 1 {
		t.Error("the console wasn't told")
	}
	// What the agent asks without a body goes.
	if code, _ := r.ask(t, "/v/openai/v1/models", ""); code != 200 || r.req == nil {
		t.Errorf("no body: %d", code)
	}
}

// Without the token nobody can have a marker resolved.
func TestProxiedNeedsTheToken(t *testing.T) {
	r := newProxied(t)
	r.url = r.face
	for _, path := range []string{"/v/anthropic/v1/messages", "/" + proxiedToken[1:] + "/v/anthropic/v1/messages", "//v/anthropic/v1/messages", "/"} {
		if code, got := r.ask(t, path, `{}`); code != http.StatusForbidden && code != http.StatusNotFound || r.req != nil {
			t.Errorf("%s: %d %s", path, code, got)
		}
	}
}

// An answer of an unknown kind is said to be one.
func TestProxiedUnknownAnswers(t *testing.T) {
	r := newProxied(t)
	mk := r.know(t, odd, marker.Password)
	r.answer = func(w http.ResponseWriter, _ string) { io.WriteString(w, "plain "+mk) }
	if _, got := r.ask(t, "/v/openai/v1/x", `{}`); got != "plain "+mk || r.told("something other than JSON") != 1 {
		t.Errorf("got %q", got)
	}
	r.answer = func(w http.ResponseWriter, _ string) { writeEvents(w, `plain `+mk) }
	if _, got := r.ask(t, "/v/openai/v1/x", `{}`); got != "data: plain "+mk+"\n\n" || r.told("something other than JSON") != 2 {
		t.Errorf("got %q", got)
	}
	// JSON that no API here has is resolved.
	r.answer = func(w http.ResponseWriter, _ string) { writeEvents(w, `{"news":["`+mk+`"]}`) }
	if _, got := r.ask(t, "/v/openai/v1/x", `{}`); got != `data: {"news":[`+str(odd)+"]}\n\n" {
		t.Errorf("got %q", got)
	}
	// An error may quote the request: what is known stays hidden.
	r.answer = func(w http.ResponseWriter, _ string) {
		w.WriteHeader(400)
		io.WriteString(w, `{"error":"bad `+odd[:0]+mk+`"}`)
	}
	if code, got := r.ask(t, "/v/openai/v1/x", `{}`); code != 400 || !strings.Contains(got, mk) {
		t.Errorf("got %d %q", code, got)
	}
}

// The rarer places in which an API brings what the model says in pieces.
func TestProxiedRestoresOtherPieces(t *testing.T) {
	r := newProxied(t)
	mk := r.know(t, odd, marker.Password)
	a, b := mk[:15], mk[15:]
	for _, c := range []struct{ name, path, first, second, end string }{
		{"older completions", "/v/deepseek/v1/completions", `{"choices":[{"index":0,"text":"P=` + a + `","finish_reason":null}]}`, `{"choices":[{"index":0,"text":"` + b + `","finish_reason":"stop"}]}`, "[DONE]"},
		{"reasoning", "/v/deepseek/v1/chat/completions", `{"choices":[{"index":0,"delta":{"reasoning_content":"P=` + a + `"}}]}`, `{"choices":[{"index":0,"delta":{"reasoning_content":"` + b + `"}}]}`, `{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`},
		{"a function's call", "/v/openai/v1/chat/completions", `{"choices":[{"index":0,"delta":{"function_call":{"name":"f","arguments":"P=` + a + `"}}}]}`, `{"choices":[{"index":0,"delta":{"function_call":{"arguments":"` + b + `"}}}]}`, "[DONE]"},
		{"the second choice", "/v/openai/v1/chat/completions", `{"choices":[{"index":0,"delta":{"content":"x "}},{"index":1,"delta":{"content":"P=` + a + `"}}]}`,
			`{"choices":[{"index":0,"delta":{"content":"y "},"finish_reason":"stop"},{"index":1,"delta":{"content":"` + b + `"}}]}`, `{"choices":[{"index":1,"delta":{},"finish_reason":"stop"}]}`},
		{"a tool with a text", "/v/openai/v1/responses", `{"type":"response.custom_tool_call_input.delta","item_id":"i","delta":"P=` + a + `"}`, `{"type":"response.custom_tool_call_input.delta","item_id":"i","delta":"` + b + `"}`, `{"type":"response.custom_tool_call_input.done","item_id":"i"}`},
		{"a thought", "/v/google/v1beta/models/g:streamGenerateContent", `{"candidates":[{"content":{"parts":[{"thought":true,"text":"P=` + a + `"}]}}]}`, `{"candidates":[{"content":{"parts":[{"thought":true,"text":"` + b + `"},{"text":"so "}]}}]}`, `{"candidates":[{"finishReason":"STOP"}]}`},
		{"a block that begins with text", "/v/anthropic/v1/messages", `{"type":"content_block_start","index":0,"content_block":{"type":"text","text":"P=` + a + `"}}`, `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"` + b + `"}}`, `{"type":"content_block_stop","index":0}`},
	} {
		r.answer = func(w http.ResponseWriter, _ string) { writeEvents(w, c.first, c.second, c.end) }
		_, got := r.ask(t, c.path, `{}`)
		text := ""
		var walk func(key string, v any)
		walk = func(key string, v any) {
			switch x := v.(type) {
			case jsontree.Object:
				for _, m := range x {
					walk(m.Key, m.Value)
				}
			case jsontree.Array:
				for _, e := range x {
					walk(key, e)
				}
			case string:
				if key == "text" || key == "arguments" || key == "delta" || key == "content" || key == "reasoning_content" {
					text += x
				}
			}
		}
		for _, ev := range eventsOf(t, got) {
			walk("", ev)
		}
		if strings.Contains(got, "__redacted") || strings.Count(text, "P="+odd) != 1 && c.name != "the second choice" || !strings.Contains(strings.NewReplacer("x ", "", "y ", "").Replace(text), "P="+odd) {
			t.Errorf("%s: %q of\n%s", c.name, text, got)
		}
	}
}

func TestNumberedLines(t *testing.T) {
	for _, c := range []struct {
		in   string
		want []string
	}{
		{"     1→a\n     2→b\n", []string{"a\nb\n"}},
		{"1\ta\n2\tb", []string{"a\nb"}},
		{"<file>\n00001| a\n00002| \n00003| c\n</file>", []string{"a\n\nc\n"}},
		{"9: a\n10: b\n20: c\n21: d\n", []string{"a\nb\n", "c\nd\n"}},
		{"1: a\nx\n3: c\n5: e\n", nil},
		{"", nil},
	} {
		runs := numberedRuns(c.in)
		if len(runs) != len(c.want) {
			t.Errorf("%q: %d runs", c.in, len(runs))
			continue
		}
		for i, n := range runs {
			if n.text != c.want[i] {
				t.Errorf("%q: %q", c.in, n.text)
			}
			for j := range n.text {
				if c.in[n.at(j)] != n.text[j] {
					t.Errorf("%q: byte %d is at %d", c.in, j, n.at(j))
				}
			}
		}
	}
}
