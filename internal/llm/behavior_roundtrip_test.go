package llm

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"redactproxy/internal/jsontree"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// Identity of a marker through the round trip: the model saw a marker and
// writes it back copied, edited, split or half-remembered. When is what
// comes back still that marker?
//
// What the code does (toolcall.go): a marker is restored when it matches
// marker.Pattern exactly, its ID is in the store and in this container's
// scope, the sandbox holds the value, the type word equals the stored
// type, and the type isn't personal data. Only a client tool call's input
// is restored; text keeps its markers. Anything else that looks like a
// marker is ordinary text: it passes unchanged and never becomes a value.
//
// That is also what is wanted, in the safer reading: a marker the model
// changed in any way is no longer the marker. The tool call then runs on
// marker-shaped text and fails where the model can see it, instead of
// running on a guessed value.

// roundtripWorld is one proxy with a fake upstream whose next reply the
// test sets: a JSON message, or an SSE stream when it starts with "event:".
type roundtripWorld struct {
	st    *store.Store
	fa    *fakeAnthropic
	proxy *httptest.Server
	mu    sync.Mutex
	reply string
}

func newRoundtripWorld(t *testing.T) *roundtripWorld {
	t.Helper()
	w := &roundtripWorld{reply: okMessage}
	w.fa, w.st, w.proxy = setup(t, func(rw http.ResponseWriter, _ []byte) {
		w.mu.Lock()
		body := w.reply
		w.mu.Unlock()
		if strings.HasPrefix(body, "event:") {
			rw.Header().Set("Content-Type", "text/event-stream")
		} else {
			rw.Header().Set("Content-Type", "application/json")
		}
		io.WriteString(rw, body)
	})
	return w
}

// trip sends one request and returns what Anthropic received and what the
// agent got back.
func (w *roundtripWorld) trip(t *testing.T, reqBody, reply string) (sent, got string) {
	t.Helper()
	w.mu.Lock()
	w.reply = reply
	w.mu.Unlock()
	resp, err := http.Post(w.proxy.URL+"/v1/messages", "application/json", strings.NewReader(reqBody))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(w.fa.last(t).body), string(b)
}

func roundtripUser(text string) jsontree.Object { return jsontree.Obj("role", "user", "content", text) }

func roundtripToolUse(name string, input jsontree.Object) jsontree.Object {
	return jsontree.Obj("type", "tool_use", "id", "toolu_1", "name", name, "input", input)
}

// roundtripStream builds an SSE reply: a text block in the given deltas and
// a Bash tool call whose input JSON comes in the given pieces.
func roundtripStream(textDeltas, inputDeltas []string) string {
	var ev []sse
	ev = append(ev, sse{"message_start", `{"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","model":"m","content":[],"stop_reason":null}}`})
	if textDeltas != nil {
		ev = append(ev, sse{"content_block_start", `{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`})
		for _, d := range textDeltas {
			ev = append(ev, sse{"content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":` + jsonStr(d) + `}}`})
		}
		ev = append(ev, sse{"content_block_stop", `{"type":"content_block_stop","index":0}`})
	}
	if inputDeltas != nil {
		ev = append(ev, sse{"content_block_start", `{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"toolu_1","name":"Bash","input":{}}}`})
		for _, d := range inputDeltas {
			ev = append(ev, sse{"content_block_delta", `{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":` + jsonStr(d) + `}}`})
		}
		ev = append(ev, sse{"content_block_stop", `{"type":"content_block_stop","index":1}`})
	}
	ev = append(ev, sse{"message_stop", `{"type":"message_stop"}`})
	return sseBody(ev)
}

// roundtripParts joins the text deltas and the tool input deltas of an SSE
// reply as the agent received it.
func roundtripParts(t *testing.T, got string) (text, input string) {
	t.Helper()
	var tb, ib strings.Builder
	for _, e := range readEvents(t, strings.NewReader(got)) {
		var evt map[string]any
		json.Unmarshal([]byte(e.data), &evt)
		d, ok := evt["delta"].(map[string]any)
		if !ok {
			continue
		}
		switch d["type"] {
		case "text_delta":
			tb.WriteString(d["text"].(string))
		case "input_json_delta":
			ib.WriteString(d["partial_json"].(string))
		}
	}
	return tb.String(), ib.String()
}

var roundtripSandbox = store.Origin{Source: store.SourceSandbox, InSandbox: true}

// roundtripValues are a password and a password that needs escaping in
// JSON and would be live code in a shell.
func roundtripValues() (pw, odd string) {
	return "Pw-" + testkit.Entropy(13, 1), `a'b"c\d` + "\n" + testkit.Entropy(8, 3) + "$(x)`y`"
}

func (w *roundtripWorld) register(t *testing.T, v string, typ marker.Type) string {
	t.Helper()
	mk, err := w.st.Register(v, typ, roundtripSandbox)
	if err != nil {
		t.Fatal(err)
	}
	return mk
}

// answer sends a one-line request and returns the text and the Bash command
// the agent gets when the model answers with both.
func (w *roundtripWorld) answer(t *testing.T, text, command string) (gotText, gotCommand string) {
	t.Helper()
	_, got := w.trip(t, request(roundtripUser("go")), message(
		jsontree.Obj("type", "text", "text", text),
		roundtripToolUse("Bash", jsontree.Obj("command", command))))
	m := decode(t, []byte(got))
	return at(m, "content", 0, "text").(string), at(m, "content", 1, "input", "command").(string)
}

func roundtripSentMessages(t *testing.T, sent string) string {
	t.Helper()
	b, _ := json.Marshal(at(decode(t, []byte(sent)), "messages"))
	return string(b)
}

// The model writes the marker back in some form, once in its text and once
// in a Bash command. Wanted: the text reaches the agent byte for byte; in
// the command an exact marker becomes its value, whatever it is glued to,
// and every changed marker stays as it is and never becomes a value.
func TestRoundtripChangedMarkers(t *testing.T) {
	pw, _ := roundtripValues()
	w := newRoundtripWorld(t)
	mk := w.register(t, pw, marker.Password)
	mail := w.register(t, "dev.person@corp-mail.example.net", marker.Email)
	id := marker.FindAll(mk)[0].ID
	flip := "0"
	if id[5] == '0' {
		flip = "1"
	}
	head := "__redacted_password_"
	cases := []struct {
		name     string
		form     string
		restored string // what the form becomes in the command; "" when it must stay
	}{
		{"exact", mk, pw},
		{"in double quotes", `"` + mk + `"`, `"` + pw + `"`},
		{"in single quotes", `'` + mk + `'`, `'` + pw + `'`},
		{"in backticks", "`" + mk + "`", "`" + pw + "`"},
		{"in markdown bold", "**" + mk + "**", "**" + pw + "**"},
		{"doubled", mk + mk, pw + pw},
		{"glued to text", "x" + mk + "y", "x" + pw + "y"},
		{"glued to underscores", "_" + mk + "_", "_" + pw + "_"},
		// A marker is only [a-z0-9_]: URL-encoding leaves it as it is, so
		// it is restored - to the raw value, not a URL-encoded one.
		{"URL-encoded", url.QueryEscape(mk), pw},

		{"upper-cased", strings.ToUpper(mk), ""},
		{"ID upper-cased", head + strings.ToUpper(id) + "__", ""},
		{"type word capitalized", "__redacted_Password_" + id + "__", ""},
		{"one hex digit changed", head + id[:5] + flip + id[6:] + "__", ""},
		{"ID one digit short", head + id[:31] + "__", ""},
		{"ID one digit long", head + id + "0__", ""},
		{"closing underscores missing", head + id, ""},
		{"one closing underscore", head + id + "_", ""},
		{"opening underscores missing", "redacted_password_" + id + "__", ""},
		{"one opening underscore", "_redacted_password_" + id + "__", ""},
		{"type word changed to another secret type", "__redacted_token_" + id + "__", ""},
		{"type word changed to a personal type", "__redacted_email_" + id + "__", ""},
		{"a space inside", mk[:30] + " " + mk[30:], ""},
		{"a line break inside", mk[:30] + "\n" + mk[30:], ""},
		{"a zero-width space inside", mk[:30] + "​" + mk[30:], ""},
		{"markdown-escaped underscores", strings.ReplaceAll(mk, "_", `\_`), ""},
		{"underscores eaten as markdown bold", "<b>redacted_password_" + id + "</b>", ""},
		{"underscores percent-encoded", strings.ReplaceAll(mk, "_", "%5F"), ""},
		{"full-width underscores", strings.ReplaceAll(mk, "_", "＿"), ""},
		{"base64 of the marker", base64.StdEncoding.EncodeToString([]byte(mk)), ""},
		{"an ID that was never registered", marker.Format(marker.Password, strings.Repeat("ab", 16)), ""},
		{"a personal-data marker", mail, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			text, command := "I will use "+c.form+" now", "echo "+c.form+" | wc"
			gotText, gotCommand := w.answer(t, text, command)
			testkit.Check(t, testkit.Works, gotText == text, "the text became %q", gotText)
			want := command
			if c.restored != "" {
				want = "echo " + c.restored + " | wc"
			}
			testkit.Check(t, testkit.Works, gotCommand == want, "the command became %q, want %q", gotCommand, want)
			if c.restored == "" {
				testkit.AssertNoLeak(t, gotCommand, "command", pw, "dev.person@corp-mail.example.net")
			}
		})
	}
	// None of the changed forms taught the store anything.
	if n := len(w.st.Entries()); n != 2 {
		t.Errorf("the store holds %d values, want the 2 registered", n)
	}
}

// A restored value goes into a JSON string, so it must be escaped for the
// place it lands in.
func TestRoundtripRestoreEscaping(t *testing.T) {
	_, odd := roundtripValues()
	w := newRoundtripWorld(t)
	mk := w.register(t, odd, marker.Password)
	t.Run("a value that needs JSON escapes, in a string of the input", func(t *testing.T) {
		_, got := w.answer(t, "ok", "printf %s "+mk)
		testkit.Check(t, testkit.Works, got == "printf %s "+odd, "the command became %q", got)
	})
	// Tool inputs carry JSON inside strings (a sub-agent's arguments, a
	// notebook cell). The marker there is replaced by the raw value, so a
	// quote or backslash in the value breaks the inner document. Wanted:
	// the inner JSON stays valid and decodes to the value.
	t.Run("a value that needs JSON escapes, in JSON nested in a string", func(t *testing.T) {
		inner := testkit.Stringify(jsontree.Obj("content", "pw: "+mk))
		_, got := w.trip(t, request(roundtripUser("go")), message(roundtripToolUse("Task", jsontree.Obj("arguments", inner))))
		args := at(decode(t, []byte(got)), "content", 0, "input", "arguments").(string)
		var doc map[string]any
		err := json.Unmarshal([]byte(args), &doc)
		testkit.Check(t, testkit.Wrong, err == nil && doc["content"] == "pw: "+odd, "the nested JSON became %q (%v)", args, err)
	})
	// A value restored once is not looked at again: a value that holds
	// marker text stays that text.
	t.Run("a value that holds a marker is restored one level only", func(t *testing.T) {
		pw, _ := roundtripValues()
		inner := w.register(t, pw, marker.Password)
		outer := w.register(t, "see "+inner+" there", marker.Token)
		_, got := w.answer(t, "ok", "echo "+outer)
		testkit.Check(t, testkit.Works, got == "echo see "+inner+" there", "the command became %q", got)
	})
}

// The marker arrives split over two SSE deltas, at every position.
func TestRoundtripStreamSplits(t *testing.T) {
	pw, odd := roundtripValues()
	w := newRoundtripWorld(t)
	mk := w.register(t, pw, marker.Password)
	mkOdd := w.register(t, odd, marker.Password)
	mail := w.register(t, "dev.person@corp-mail.example.net", marker.Email)

	t.Run("in text: the marker stays, byte for byte", func(t *testing.T) {
		text := "I will use " + mk + " and write to " + mail + " now"
		bad := 0
		for c := 0; c <= len(text); c++ {
			_, got := w.trip(t, request(roundtripUser("go")), roundtripStream([]string{text[:c], text[c:]}, nil))
			if tt, _ := roundtripParts(t, got); tt != text {
				bad++
			}
		}
		testkit.Check(t, testkit.Works, bad == 0, "%d of %d cuts change the text", bad, len(text)+1)
	})
	t.Run("in a tool input: restored, with JSON escapes on both sides", func(t *testing.T) {
		command := "echo \"" + mk + "\"\n# " + mkOdd + " " + mail
		want := "echo \"" + pw + "\"\n# " + odd + " " + mail
		in := testkit.Stringify(jsontree.Obj("command", command))
		bad := 0
		for c := 0; c <= len(in); c++ {
			_, got := w.trip(t, request(roundtripUser("go")), roundtripStream(nil, []string{in[:c], in[c:]}))
			_, input := roundtripParts(t, got)
			var m map[string]any
			if json.Unmarshal([]byte(input), &m) != nil || m["command"] != want {
				bad++
			}
		}
		testkit.Check(t, testkit.Works, bad == 0, "%d of %d cuts give another command", bad, len(in)+1)
	})
	// The model writes the value itself (it guessed it, or was told it in
	// another form): in text it becomes the value's marker again.
	t.Run("the raw value in text becomes its marker", func(t *testing.T) {
		text := "the value is " + pw + " as you said"
		bad := 0
		for c := 0; c <= len(text); c++ {
			_, got := w.trip(t, request(roundtripUser("go")), roundtripStream([]string{text[:c], text[c:]}, nil))
			if tt, _ := roundtripParts(t, got); tt != "the value is "+mk+" as you said" {
				bad++
			}
		}
		testkit.Check(t, testkit.Works, bad == 0, "%d of %d cuts don't give the marker", bad, len(text)+1)
	})
	// Text is never restored and a client tool call is, in one stream.
	t.Run("text keeps the marker, the tool call gets the value", func(t *testing.T) {
		in := testkit.Stringify(jsontree.Obj("command", "psql -W "+mk))
		_, got := w.trip(t, request(roundtripUser("go")), roundtripStream([]string{"connecting with " + mk}, []string{in}))
		text, input := roundtripParts(t, got)
		var m map[string]any
		json.Unmarshal([]byte(input), &m)
		testkit.Check(t, testkit.Works, text == "connecting with "+mk && m["command"] == "psql -W "+pw, "text %q, input %q", text, input)
	})
}

// A marker the user types in their own prompt.
func TestRoundtripUserTypedMarkers(t *testing.T) {
	pw, _ := roundtripValues()
	w := newRoundtripWorld(t)
	mk := w.register(t, pw, marker.Password)
	forged := marker.Format(marker.Password, strings.Repeat("ab", 16))
	// The user copies a marker from the model's earlier text: it is the
	// marker, so the model gets it unchanged and a tool call with it runs
	// on the value.
	t.Run("a registered marker goes out unchanged and comes back as the value", func(t *testing.T) {
		prompt := "connect using " + mk + " please"
		sent, got := w.trip(t, request(roundtripUser(prompt)), message(roundtripToolUse("Bash", jsontree.Obj("command", "psql -W "+mk))))
		out := at(decode(t, []byte(sent)), "messages", 0, "content")
		cmd := at(decode(t, []byte(got)), "content", 0, "input", "command")
		testkit.Check(t, testkit.Works, out == prompt && cmd == "psql -W "+pw, "sent %q, command %q", out, cmd)
	})
	// A forged marker is text (D-80). There is nothing behind it to hide
	// or to restore: it goes out as typed, even under a key that names a
	// secret, and comes back as typed. Debatable: it could also be
	// redacted like any 32-digit hex string; passing it keeps what the
	// user typed and what the model answers the same string.
	t.Run("a forged marker goes out and comes back as typed", func(t *testing.T) {
		prompt := "what is " + forged + "? and password=" + forged
		before := len(w.st.Entries())
		sent, got := w.trip(t, request(roundtripUser(prompt)), message(roundtripToolUse("Bash", jsontree.Obj("command", "echo "+forged))))
		out := at(decode(t, []byte(sent)), "messages", 0, "content")
		cmd := at(decode(t, []byte(got)), "content", 0, "input", "command")
		testkit.Check(t, testkit.Works, out == prompt && cmd == "echo "+forged && len(w.st.Entries()) == before,
			"sent %q, command %q, store grew by %d", out, cmd, len(w.st.Entries())-before)
	})
	// A forged marker whose 32 digits are a known secret is that secret.
	t.Run("a known value dressed as a marker is still redacted", func(t *testing.T) {
		secret := hex.EncodeToString([]byte(testkit.Entropy(16, 9)))
		w.register(t, secret, marker.APIKey)
		sent, _ := w.trip(t, request(roundtripUser("send "+marker.Format(marker.APIKey, secret))), okMessage)
		testkit.Check(t, testkit.Works, !strings.Contains(sent, secret), "the request carries the value: %q", roundtripSentMessages(t, sent))
	})
}

// Conversation history: the agent sends earlier turns back with the real
// values in them. Wanted: the same value gives the same marker every turn,
// in whatever block it stands, so Anthropic sees what the model wrote.
func TestRoundtripHistory(t *testing.T) {
	pw, _ := roundtripValues()
	tok := testkit.GitHub(2)
	first := roundtripUser("the db password is DB_PASSWORD=" + pw)

	// turn 1 teaches the value; the model calls a tool with the marker;
	// the agent gets the value and sends the call back with a result.
	setup := func(t *testing.T) (w *roundtripWorld, mk string, call jsontree.Object) {
		t.Helper()
		w = newRoundtripWorld(t)
		sent, _ := w.trip(t, request(first), okMessage)
		ms := marker.FindAll(sent)
		if len(ms) != 1 {
			t.Fatalf("want one marker in the first request: %s", roundtripSentMessages(t, sent))
		}
		mk = sent[ms[0].Start:ms[0].End]
		_, got := w.trip(t, request(first), message(roundtripToolUse("Bash", jsontree.Obj("command", "psql -W "+mk))))
		if cmd := at(decode(t, []byte(got)), "content", 0, "input", "command"); cmd != "psql -W "+pw {
			t.Fatalf("the tool call wasn't restored: %q", cmd)
		}
		return w, mk, roundtripToolUse("Bash", jsontree.Obj("command", "psql -W "+pw))
	}
	results := []struct {
		name   string
		result string
		hidden string // must not be readable in the next request
		same   bool   // wanted: the value shows as the first turn's marker
		gap    testkit.Gap
	}{
		{"the value as it was", "connected with " + pw, pw, true, testkit.Works},
		{"in a JSON string", `{"pw":"` + pw + `"}`, pw, true, testkit.Works},
		{"in a connection URL", "postgres://app:" + pw + "@db.internal/x", pw, true, testkit.Works},
		// Another byte string, another marker: hidden, but the model can't
		// tell it is the same value.
		{"base64 with a user name", "auth " + base64.StdEncoding.EncodeToString([]byte("app:"+pw)), base64.StdEncoding.EncodeToString([]byte("app:" + pw)), false, testkit.Works},
		{"masked by the tool", "password: " + pw[:4] + "************", pw[:8], false, testkit.Works},
		{"upper-cased by the tool", "PASS " + strings.ToUpper(pw), strings.ToUpper(pw), false, testkit.Leak},
		{"its first half", "starts with " + pw[:8], pw[:8], false, testkit.Leak},
	}
	for _, c := range results {
		t.Run("tool result: "+c.name, func(t *testing.T) {
			w, mk, call := setup(t)
			sent, _ := w.trip(t, request(first,
				jsontree.Obj("role", "assistant", "content", jsontree.Array{call}),
				jsontree.Obj("role", "user", "content", jsontree.Array{jsontree.Obj("type", "tool_result", "tool_use_id", "toolu_1", "content", c.result)})), okMessage)
			m := decode(t, []byte(sent))
			// The earlier turns are what Anthropic saw and what the model wrote.
			testkit.Check(t, testkit.Works,
				at(m, "messages", 0, "content") == "the db password is DB_PASSWORD="+mk &&
					at(m, "messages", 1, "content", 0, "input", "command") == "psql -W "+mk,
				"earlier turns: %s", roundtripSentMessages(t, sent))
			result := at(m, "messages", 2, "content", 0, "content").(string)
			_, left := testkit.FindLeak(result, c.hidden)
			testkit.Check(t, c.gap, !left && (!c.same || strings.Contains(result, mk)), "the result went out as %q", result)
		})
	}

	// The value split over two messages: each is judged alone.
	for _, c := range []struct {
		name string
		v    string
		gap  testkit.Gap
	}{{"a short value", pw, testkit.Leak}, {"a long value", tok, testkit.Works}} {
		t.Run(c.name+" split over two user messages", func(t *testing.T) {
			w := newRoundtripWorld(t)
			w.trip(t, request(roundtripUser("API_TOKEN="+c.v)), okMessage)
			h := len(c.v) / 2
			sent, _ := w.trip(t, request(roundtripUser("first "+c.v[:h]), jsontree.Obj("role", "assistant", "content", "ok"), roundtripUser(c.v[h:]+" second")), okMessage)
			_, left := testkit.FindLeak(roundtripSentMessages(t, sent), c.v)
			testkit.Check(t, c.gap, !left, "the halves go out: %s", roundtripSentMessages(t, sent))
		})
	}

	// Turn 1 shows "a b" under a key; only a is taken as the password and
	// b goes out (an unquoted value ends at the space, so that is fair).
	// Turn 2 teaches that the value is "a b". The first
	// message is then redacted to another marker than the one Anthropic
	// got for it in turn 1. Two wants collide here: every occurrence of a
	// new value is caught (holds), and an earlier turn comes out the same
	// every time (doesn't). The safer one wins in the code; the cost is a
	// changed history, a prompt-cache miss, and a b that turn 1 already sent.
	t.Run("a value that turns out to be longer", func(t *testing.T) {
		w := newRoundtripWorld(t)
		a, b := "Aa1-"+testkit.Entropy(12, 5), testkit.Entropy(12, 6)
		u1 := roundtripUser("run with DB_PASSWORD=" + a + " " + b + " please")
		sent1, _ := w.trip(t, request(u1), okMessage)
		turn1 := at(decode(t, []byte(sent1)), "messages", 0, "content").(string)
		if !strings.Contains(turn1, b) || strings.Contains(turn1, a) {
			t.Fatalf("turn 1 should take only the first word as the password: %q", turn1)
		}
		result := jsontree.Obj("role", "user", "content", jsontree.Array{jsontree.Obj("type", "tool_result", "tool_use_id", "toolu_1", "content", `{"password": "`+a+" "+b+`"}`)})
		sent2, _ := w.trip(t, request(u1, jsontree.Obj("role", "assistant", "content", "ok"), result), okMessage)
		again := at(decode(t, []byte(sent2)), "messages", 0, "content").(string)
		testkit.Check(t, testkit.Works, !strings.Contains(sent2, a) && !strings.Contains(sent2, b), "turn 2 leaks: %s", roundtripSentMessages(t, sent2))
		testkit.Check(t, testkit.Wrong, again == turn1, "the first message went out as %q in turn 1 and %q in turn 2", turn1, again)
	})
}
