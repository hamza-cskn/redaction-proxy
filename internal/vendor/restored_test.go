package vendor

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/testkit"
)

// reads has the agent send content as what its tool read from file, and returns
// what the model sees of it.
func (r *proxiedRig) reads(t *testing.T, file, content string) string {
	t.Helper()
	r.ask(t, "/v/anthropic/v1/messages", `{"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"Read","input":{"file_path":`+str(file)+`}}]},`+
		`{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":`+str(content)+`}]}]}`)
	msgs := objects(parse(t, r.got), "messages")
	return objects(msgs[len(msgs)-1], "content")[0].String("content")
}

// writes has the model call a tool with input, and returns what the agent gets
// under key.
func (r *proxiedRig) writes(t *testing.T, input, key string) string {
	t.Helper()
	r.answer = func(w http.ResponseWriter, _ string) {
		writeJSON(w, `{"content":[{"type":"tool_use","id":"t2","name":"Edit","input":`+input+`}]}`)
	}
	_, out := r.ask(t, "/v/anthropic/v1/messages", `{}`)
	return objects(parse(t, out), "content")[0].Object("input").String(key)
}

// says has the model say s, and returns what the agent gets.
func (r *proxiedRig) says(t *testing.T, s string) string {
	t.Helper()
	r.answer = func(w http.ResponseWriter, _ string) {
		writeJSON(w, `{"content":[{"type":"text","text":`+str(s)+`}]}`)
	}
	_, out := r.ask(t, "/v/anthropic/v1/messages", `{}`)
	return objects(parse(t, out), "content")[0].String("text")
}

// sends has the agent send s, and returns what the vendor gets.
func (r *proxiedRig) sends(t *testing.T, s string) string {
	t.Helper()
	r.ask(t, "/v/anthropic/v1/messages", `{"messages":[{"role":"assistant","content":`+str(s)+`}]}`)
	return objects(parse(t, r.got), "messages")[0].String("content")
}

// restart puts a new face on the same store.
func (r *proxiedRig) restart(t *testing.T) {
	t.Helper()
	cfg := r.h.cfg
	cfg.Engine = detect.New(r.st, detect.Config{})
	h, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	face := httptest.NewServer(h)
	t.Cleanup(face.Close)
	r.h, r.face, r.url = h, face.URL, face.URL+"/"+proxiedToken
}

// What was read is written back as it was, whatever the file and however little of it.
func TestProxiedWritesBackWhatItRead(t *testing.T) {
	inCode := `password = "q7\"Vz\\k9#Lm2xTr"` + "\n"
	for _, c := range []struct{ name, file, path, key, text, from, to string }{
		{"a cell", "/work/shop/a.ipynb", "notebook_path", "new_source", inCode, "", ""},
		{"a cell with a quote", "/work/shop/a.ipynb", "notebook_path", "new_source", "print(\"x\", login(password='q7\"Vz9#Lm2xTr'))\n", "", ""},
		{"code", "/work/shop/a.py", "file_path", "new_string", inCode, "", ""},
		{"a quoted string of code", "/work/shop/a.py", "file_path", "new_string", inCode, "password = ", "\n"},
		{"a value alone", "/work/shop/.env", "file_path", "new_string", "DB_PASSWORD=" + odd + "\n", "DB_PASSWORD=", "\n"},
		{"JSON", "/work/shop/c.json", "file_path", "new_string", `{"password":"q7\"Vz\\k9#Lm2xTr"}`, "", ""},
		{"JSON with other escapes", "/work/shop/c.json", "file_path", "new_string", `{"name":"caf\u00e9 \/","password":"caf\u00e9Q9z\/kLm2x"}`, "", ""},
		{"a line of it", "/work/shop/c.json", "file_path", "old_string", "{\n  \"password\": \"caf\\u00e9Q9z\\/kLm2x\"\n}\n", "{\n", "}\n"},
	} {
		r := newProxied(t)
		seen := r.reads(t, c.file, c.text)
		if !strings.Contains(seen, "__redacted_") {
			t.Fatalf("%s: the model sees %s", c.name, seen)
		}
		cut := func(s string) string { return strings.TrimSuffix(strings.TrimPrefix(s, c.from), c.to) }
		got := r.writes(t, `{`+str(c.path)+`:`+str(c.file)+`,`+str(c.key)+`:`+str(cut(seen))+`}`, c.key)
		if got != cut(c.text) {
			t.Errorf("%s: read %s\nthe model has %s\nwritten %s", c.name, cut(c.text), cut(seen), got)
		}
		if n := r.told("other quotes or escapes"); n != 0 {
			t.Errorf("%s: %d doubts, though it is known", c.name, n)
		}
	}
}

// Which quotes a value needs in a command, or in a file of another language, is in no data.
func TestProxiedTellsOfDoubtfulEscapes(t *testing.T) {
	for _, c := range []struct {
		name, input, key, want string
		value                  string
		told                   int
	}{
		{"a command", `{"command":"login MARKER"}`, "command", "login " + odd, odd, 1},
		{"another file", `{"file_path":"/work/shop/b.py","content":"p = 'MARKER'"}`, "content", "p = '" + odd + "'", odd, 1},
		{"an input that is a string", `{"value":"\"MARKER\""}`, "value", `"` + odd + `"`, odd, 1},
		{"its own file", `{"file_path":"/work/shop/.env","content":"A=MARKER"}`, "content", "A=" + odd, odd, 0},
		{"nothing to escape", `{"command":"login MARKER"}`, "command", "login Tr0ub4dorwNB1f2j0ZhGT", "Tr0ub4dorwNB1f2j0ZhGT", 0},
	} {
		r := newProxied(t)
		mk := r.know(t, c.value, marker.Password)
		input := strings.ReplaceAll(c.input, "MARKER", mk)
		if got := r.writes(t, input, c.key); got != c.want {
			t.Errorf("%s: %s, not %s", c.name, got, c.want)
		}
		r.writes(t, input, c.key)
		if n := r.told("other quotes or escapes"); n != c.told {
			t.Errorf("%s: told %d times, not %d", c.name, n, c.told)
		}
	}
}

// A marker with a letter wrong is nobody's: it stays, and the console says so.
func TestProxiedTellsOfAMarkerForNothing(t *testing.T) {
	r := newProxied(t)
	mk := r.know(t, "Tr0ub4dorwNB1f2j0ZhGT", marker.Password)
	wrong := strings.Replace(mk, mk[25:26], "x", 1)
	for name, s := range map[string]string{"letter": wrong, "cut": mk[:len(mk)-6], "dashes": "redacted_password_" + mk[20:44]} {
		before := r.told("stands for no value")
		if got := r.writes(t, `{"file_path":"/work/shop/.env","content":`+str("A="+s+"\n")+`}`, "content"); got != "A="+s+"\n" {
			t.Errorf("%s: %q became %q", name, s, got)
		}
		if r.told("stands for no value") != before+1 {
			t.Errorf("%s: nothing told of %s", name, s)
		}
	}
	before := r.told("stands for no value")
	r.says(t, "The commit is d41d8cd98f00b204e9800998ecf8427e and the password "+mk+".")
	if r.told("stands for no value") != before {
		t.Error("a hash, or a right marker, was told of")
	}
}

// What is too large for a marker is known until the proxy ends.
func TestProxiedTellsOfACutAfterARestart(t *testing.T) {
	r := newProxied(t)
	seen := r.reads(t, "/work/shop/k.pem", testkit.PrivateKey("RSA", strings.Repeat(testkit.Entropy(64, 5)+"\n", 200)))
	if !detect.CutPattern.MatchString(seen) {
		t.Fatalf("no cut in %q", seen)
	}
	r.restart(t)
	if got := r.writes(t, `{"file_path":"/work/shop/k2.pem","content":`+str(seen)+`}`, "content"); got != seen {
		t.Errorf("%q became %q", seen, got)
	}
	if r.told("stands for no value") != 1 {
		t.Error("nothing told")
	}
}

// Some vendors have an "error" that is null in each chunk.
func TestProxiedNullError(t *testing.T) {
	r := newProxied(t)
	pass := "Tr0ub4dorwNB1f2j0ZhGT"
	mk := r.know(t, pass, marker.Password)
	r.answer = func(w http.ResponseWriter, _ string) {
		writeEvents(w, `{"id":"1","error":null,"choices":[{"index":0,"delta":{"content":"it is `+mk[:20]+`"}}]}`,
			`{"id":"1","error":null,"choices":[{"index":0,"delta":{"content":"`+mk[20:]+`"},"finish_reason":"stop"}]}`)
	}
	_, out := r.ask(t, "/v/openai/v1/chat/completions", `{}`)
	said := ""
	for _, ev := range eventsOf(t, out) {
		for _, c := range objects(ev, "choices") {
			said += c.Object("delta").String("content")
		}
	}
	if said != "it is "+pass {
		t.Errorf("%q in\n%s", said, out)
	}
}

// A password that is a word is hidden where a rule finds it, and where the agent has it
// from a marker of the model's. In the code it stays a word.
func TestProxiedWordAsPassword(t *testing.T) {
	const word = "sunshine"
	for _, c := range []struct{ name, said, sent string }{
		{"as it was", "I log in with MARKER now.\n", "I log in with MARKER now.\n"},
		{"trimmed", "\nI log in with MARKER now.\n", "I log in with MARKER now."},
		{"wrapped", "I log in with MARKER now, as you said.", "I log in\nwith MARKER\nnow, as you said."},
		{"more behind it", "Use MARKER", "Use MARKER"},
		{"twice", "MARKER is the password, MARKER it is.", "MARKER is the password, MARKER it is. "},
	} {
		for _, restart := range []bool{false, true} {
			r := newProxied(t)
			seen := r.reads(t, "/work/shop/config.yaml", "db:\n  password: "+word+"\n")
			mk := strings.TrimSpace(strings.TrimPrefix(seen, "db:\n  password: "))
			if !marker.Pattern.MatchString(mk) {
				t.Fatalf("the model sees %q", seen)
			}
			with := func(s, by string) string { return strings.ReplaceAll(s, "MARKER", by) }
			if got := r.says(t, with(c.said, mk)); got != with(c.said, word) {
				t.Fatalf("%s: the agent got %q", c.name, got)
			}
			if restart {
				r.restart(t)
			}
			if got := r.sends(t, with(c.sent, word)); got != with(c.sent, mk) {
				t.Errorf("%s, restart %v: the vendor got %q", c.name, restart, got)
			}
			code := "class sunshine:\n    def sunshine(self): return sunshine_hours\n"
			if got := r.reads(t, "/work/shop/weather.py", code); got != code {
				t.Errorf("%s: the code became %q", c.name, got)
			}
		}
	}
}

// In a stream the word can be told only from the whole.
func TestProxiedWordAsPasswordInAStream(t *testing.T) {
	r := newProxied(t)
	seen := r.reads(t, "/work/shop/config.yaml", "db:\n  password: sunshine\n")
	mk := strings.TrimSpace(strings.TrimPrefix(seen, "db:\n  password: "))
	r.answer = func(w http.ResponseWriter, _ string) {
		delta := func(s string) string {
			return `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":` + str(s) + `}}`
		}
		writeEvents(w, `{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
			delta("I log in with "+mk[:15]), delta(mk[15:]+" now.\n"), `{"type":"content_block_stop","index":0}`)
	}
	r.ask(t, "/v/anthropic/v1/messages", `{}`)
	r.answer = func(w http.ResponseWriter, _ string) { io.WriteString(w, `{}`) }
	r.restart(t)
	if got := r.sends(t, "I log in with sunshine now."); got != "I log in with "+mk+" now." {
		t.Errorf("the vendor got %q", got)
	}
}

// A signed object that the face didn't relay is searched for what is known, at any depth.
func TestProxiedNestedInSealed(t *testing.T) {
	r := newProxied(t)
	pass := "Tr0ub4dorwNB1f2j0ZhGT"
	mk := r.know(t, pass, marker.Password)
	for _, obj := range []string{
		`{"type":"thinking","x":{"text":"GH=SECRET"}}`,
		`{"type":"thinking","x":["a",["SECRET"]]}`,
		`{"type":"thinking","SECRET":1}`,
		`{"type":"reasoning.text","text":"hm","x":{"SECRET":{"y":"SECRET"}}}`,
		`{"type":"text","text":"a","source":"data:SECRET;base64,AAAA"}`,
	} {
		r.ask(t, "/v/anthropic/v1/messages", `{"messages":[{"role":"user","content":[`+strings.ReplaceAll(obj, "SECRET", pass)+`]}]}`)
		if want := strings.ReplaceAll(obj, "SECRET", mk); !strings.Contains(r.got, want) {
			t.Errorf("the vendor got %s, not %s", r.got, want)
		}
	}
}

// A password that is a word of the API's is one in a text, and none where the API reads
// its word.
func TestProxiedPasswordIsAWordOfTheAPI(t *testing.T) {
	r := newProxied(t)
	body := `{"model":"claude-x","tool_choice":{"type":"tool","name":"Read"},"messages":[{"role":"user","content":[{"type":"text","text":"a"}]},` +
		`{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"Read","input":{"file_path":"/work/shop/a"}}]},` +
		`{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"b"}]}]}`
	marks := map[string]string{}
	for _, word := range []string{"user", "assistant", "tool_use", "tool_result", "text", "content", "messages", "Read", "claude", "json", "tool"} {
		marks[word] = r.know(t, word, marker.Password)
	}
	r.ask(t, "/v/anthropic/v1/messages", body, "Anthropic-Version", "2023-06-01")
	if r.got != body || r.req.URL.Path != "/v1/messages" || r.req.Header.Get("Content-Type") != "application/json" {
		t.Errorf("%s, %v, the vendor got\n%s", r.req.URL.Path, r.req.Header, r.got)
	}
	if got := r.sends(t, "the password is tool_use."); got != "the password is "+marks["tool_use"]+"." {
		t.Errorf("in a text: %s", got)
	}
	// What looks random is no word of an API's, digits or not.
	letters := "qWzKxJvHpLmNrTbGdFsYc"
	mk := r.know(t, letters, marker.Token)
	r.ask(t, "/v/openai/v1/chat/completions", `{"messages":[{"role":"user","name":"`+letters+`","content":"a"}]}`)
	if !strings.Contains(r.got, `"name":"`+mk+`"`) {
		t.Errorf("a token as a name: %s", r.got)
	}
}
