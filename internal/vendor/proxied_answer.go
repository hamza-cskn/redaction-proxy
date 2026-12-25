package vendor

import (
	"encoding/json"
	"path"
	"slices"
	"strings"

	"redactproxy/internal/detect"
	"redactproxy/internal/jsontree"
	"redactproxy/internal/leaf"
)

// toAgent is the side toward the agent: markers and stand-ins become the values.
// What the vendor signed stays as it is, or it would refuse it the next time.
type toAgent struct{ d *direct }

func (a toAgent) text(_, s string) string      { return a.d.show(s, false) }
func (a toAgent) name(s string) string         { return a.d.resolv.ResolveIn(s, false) }
func (a toAgent) sealed(s string) string       { return s }
func (a toAgent) blob(_, s string) string      { return s }
func (a toAgent) arg(file, _, s string) string { return a.d.show(s, isJSON(file, s)) }

// isJSON reports whether s, for the file, is lines of a JSON document: a value has
// the escapes there that a string of it needs.
func isJSON(file, s string) bool {
	return slices.Contains([]string{".json", ".jsonc", ".jsonl", ".ipynb"}, strings.ToLower(path.Ext(file))) || detect.JSONDocument(s)
}

// packed is the input of a tool as a string. One that was cut off is no JSON any
// more, and an agent that repairs it has the values all the same.
func (a toAgent) packed(s string, unpack func(any) any) string {
	v, err := jsontree.Parse([]byte(s))
	if _, isText := v.(string); err != nil || isText {
		return a.d.show(s, strings.HasPrefix(strings.TrimSpace(s), "{"))
	}
	b, err := jsontree.Encode(unpack(v))
	if err != nil {
		return s
	}
	same, err := jsontree.Encode(v)
	if err != nil || string(same) == string(b) {
		return s
	}
	a.d.resolv.Remember(string(b), s)
	return string(b)
}

// show returns s with the values. json: it is lines of a JSON document.
func (d *direct) show(s string, json bool) string {
	out := d.uncut(d.resolv.ResolveIn(s, json), json)
	d.resolv.Remember(out, s)
	return out
}

// uncut puts back what was too large for a marker.
func (d *direct) uncut(s string, json bool) string {
	var b strings.Builder
	last := 0
	for _, m := range detect.CutPattern.FindAllStringIndex(s, -1) {
		d.mu.Lock()
		real, ok := d.cuts[s[m[0]:m[1]]]
		d.mu.Unlock()
		if !ok {
			continue
		}
		if json {
			real = detect.InJSON(s, m[0], real)
		}
		b.WriteString(s[last:m[0]] + real)
		last = m[1]
	}
	return b.String() + s[last:]
}

// answer returns an answer's body, a JSON document, as the agent gets it.
func (d *direct) answer(body []byte) ([]byte, error) {
	v, err := jsontree.Parse(body)
	if err != nil {
		return nil, err
	}
	t := newTurn(d)
	events, isArray := v.(jsontree.Array)
	if !isArray {
		return jsontree.Encode(t.w.message("", v))
	}
	// A stream of Google's that isn't asked for as SSE comes as one array.
	out := jsontree.Array{}
	for _, e := range events {
		if ev, ok := e.(jsontree.Object); ok {
			for _, ev := range t.event(ev) {
				out = append(out, ev)
			}
		} else {
			out = append(out, t.w.message("", e))
		}
	}
	for _, ev := range t.done("") {
		out = append(out, ev)
	}
	return jsontree.Encode(out)
}

// turn is one answer that comes as a stream of events. A marker can be cut
// anywhere between two of them. What the model says goes on as it comes, but for
// the word that isn't finished yet. The input of a tool goes on whole, once it is:
// only then can be told where a value has to have which escapes, and no agent runs
// a tool before. Until then its events go on without their text, so that nobody
// takes the stream for a dead one.
type turn struct {
	d     *direct
	w     *walker
	parts map[string]*part
	order []string // the keys of parts, as they began
}

// part is a text or an input that comes in pieces.
type part struct {
	stream      leaf.Stream
	word        string          // held back
	said, shown strings.Builder // so far; of an input said alone
	input       bool
	// again makes an event that brings s alone, for what was held back.
	again func(s string) jsontree.Object
}

// maxWord bounds the word that is held back. Of a longer one leaf.Stream still
// holds back what can become a marker.
const maxWord = 1024

func newTurn(d *direct) *turn {
	return &turn{d: d, w: newWalker(toAgent{d}), parts: map[string]*part{}}
}

// piece takes the next piece of the part key, and returns what goes on of it now.
func (t *turn) piece(key, s string, input bool, again func(string) jsontree.Object) string {
	p := t.parts[key]
	if p == nil {
		p = &part{input: input}
		t.parts[key] = p
		t.order = append(t.order, key)
	}
	p.again = again
	p.said.WriteString(s)
	if input {
		return ""
	}
	s = p.word + s
	cut := len(s)
	for cut > 0 && s[cut-1] > ' ' && s[cut-1] < 0x7f {
		cut--
	}
	if len(s)-cut > maxWord {
		cut = len(s)
	}
	p.word = s[cut:]
	return t.show(p, t.d.resolv.Chunk(&p.stream, s[:cut]))
}

// show returns s, the next of p that the agent gets, with what had been cut.
func (t *turn) show(p *part, s string) string {
	s = t.d.uncut(s, false)
	p.shown.WriteString(s)
	return s
}

// done ends the parts whose key begins so, and returns events with what was held
// back of them.
func (t *turn) done(prefix string) (out []jsontree.Object) {
	t.order = slices.DeleteFunc(t.order, func(key string) bool {
		if !strings.HasPrefix(key, prefix) {
			return false
		}
		p := t.parts[key]
		delete(t.parts, key)
		var rest string
		if p.input {
			rest = t.w.inputText("", p.said.String())
		} else {
			rest = t.show(p, t.d.resolv.Chunk(&p.stream, p.word)+t.d.resolv.Rest(&p.stream))
			t.d.resolv.Remember(p.shown.String(), p.said.String())
		}
		if rest != "" {
			out = append(out, p.again(rest))
		}
		return true
	})
	return out
}

// raw returns what the agent gets for the event ev as it came, and
// says data.
func (t *turn) raw(ev []byte, data string) []byte {
	if data == "" { // a comment
		return ev
	}
	if data == "[DONE]" {
		return append(t.end(), ev...)
	}
	v, err := jsontree.Parse([]byte(data))
	o, ok := v.(jsontree.Object)
	if err != nil || !ok {
		t.d.tell("event", "the model's maker sent something other than JSON objects: markers in it stay markers", "")
		return ev
	}
	return encodeEvents(t.event(o))
}

// end returns what is still held back when the stream is over.
func (t *turn) end() []byte { return encodeEvents(t.done("")) }

// encodeEvents writes events of a stream. One of Anthropic's or of OpenAI's responses
// has a name, which is its type.
func encodeEvents(evs []jsontree.Object) []byte {
	var b []byte
	for _, ev := range evs {
		data, err := jsontree.Encode(ev)
		if err != nil {
			continue // of no value that Parse returns
		}
		if typ := ev.String("type"); typ != "" {
			b = append(b, "event: "+typ+"\n"...)
		}
		b = append(append(append(b, "data: "...), data...), "\n\n"...)
	}
	return b
}

// event returns the events that the agent gets for one of the vendor's.
func (t *turn) event(ev jsontree.Object) []jsontree.Object {
	if choices, ok := member[jsontree.Array](ev, "choices"); ok {
		return t.choices(ev, choices)
	}
	if candidates, ok := member[jsontree.Array](ev, "candidates"); ok {
		return t.candidates(ev, candidates)
	}
	typ := ev.String("type")
	switch {
	case typ == "content_block_start":
		if b := ev.Object("content_block"); b.String("type") == "text" {
			text := t.piece(blockKey(ev), b.String("text"), false, func(s string) jsontree.Object {
				return ev.With("type", "content_block_delta").With("delta", jsontree.Obj("type", "text_delta", "text", s)).Without("content_block")
			})
			return []jsontree.Object{ev.With("content_block", b.With("text", text))}
		}
	case typ == "content_block_delta":
		return []jsontree.Object{t.blockDelta(ev)}
	case typ == "content_block_stop":
		return append(t.done(blockKey(ev)), ev)
	case strings.HasPrefix(typ, "response."):
		return t.response(typ, ev)
	}
	return []jsontree.Object{t.walked(ev)}
}

func (t *turn) walked(ev jsontree.Object) jsontree.Object {
	return t.w.message("", ev).(jsontree.Object)
}

// blockKey names the content block that an event of Anthropic's is about.
func blockKey(ev jsontree.Object) string { return "block|" + number(ev, "index") + "|" }

func (t *turn) blockDelta(ev jsontree.Object) jsontree.Object {
	delta := ev.Object("delta")
	key, input := "", false
	switch delta.String("type") {
	case "text_delta":
		key = "text"
	case "input_json_delta":
		key, input = "partial_json", true
	case "thinking_delta", "signature_delta": // signed
		return ev
	default:
		return t.walked(ev)
	}
	again := func(s string) jsontree.Object { return ev.With("delta", delta.With(key, s)) }
	return again(t.piece(blockKey(ev), delta.String(key), input, again))
}

// response is an event of OpenAI's responses: x.delta events bring a text in
// pieces, and x.done has it whole.
func (t *turn) response(typ string, ev jsontree.Object) []jsontree.Object {
	key := func(of string) string {
		return "response|" + of + "|" + ev.String("item_id") + "|" + number(ev, "output_index") + "|" + number(ev, "content_index") + "|" + number(ev, "summary_index") + "|"
	}
	if of, ok := strings.CutSuffix(typ, ".delta"); ok {
		s, ok := member[string](ev, "delta")
		if !ok || of == "response.audio" || of == "response.output_audio" {
			return []jsontree.Object{t.walked(ev)}
		}
		input := strings.HasSuffix(of, "_arguments") || strings.HasSuffix(of, "_input")
		again := func(s string) jsontree.Object { return ev.With("delta", s) }
		return []jsontree.Object{again(t.piece(key(of), s, input, again))}
	}
	var out []jsontree.Object
	if of, ok := strings.CutSuffix(typ, ".done"); ok {
		out = t.done(key(of))
	}
	return append(out, t.walked(ev))
}

// choices is a chunk of OpenAI's chat completions, which most vendors speak. What
// was held back goes before the chunk that ends its choice.
func (t *turn) choices(ev jsontree.Object, all jsontree.Array) []jsontree.Object {
	alone := ev.Without("usage")
	var now, ends jsontree.Array
	var rest []jsontree.Object
	for _, v := range all {
		c, ok := v.(jsontree.Object)
		if !ok {
			now = append(now, v)
			continue
		}
		key := "choice|" + number(c, "index") + "|"
		again := func(with string, v any) jsontree.Object {
			return alone.With("choices", jsontree.Array{jsontree.Obj("index", index(c), with, v, "finish_reason", nil)})
		}
		fresh := make(jsontree.Object, 0, len(c))
		for _, m := range c {
			s, isString := m.Value.(string)
			switch delta, isObject := m.Value.(jsontree.Object); {
			case m.Key == "delta" && isObject:
				m.Value = t.delta(key, delta, func(d jsontree.Object) jsontree.Object { return again("delta", d) })
			case m.Key == "text" && isString: // of the older completions
				m.Value = t.piece(key+"text", s, false, func(s string) jsontree.Object { return again("text", s) })
			case m.Key != "finish_reason":
				m.Value = t.w.under("", m.Key, m.Value)
			}
			fresh = append(fresh, m)
		}
		why, _ := c.Get("finish_reason")
		if why == nil {
			now = append(now, fresh)
			continue
		}
		held := t.done(key)
		if len(held) == 0 {
			ends = append(ends, fresh)
			continue
		}
		rest = append(rest, held...)
		now = append(now, fresh.With("finish_reason", nil))
		end := jsontree.Obj("index", index(c), "delta", jsontree.Object{}, "finish_reason", why)
		if _, ok := c.Get("text"); ok {
			end = jsontree.Obj("index", index(c), "text", "", "finish_reason", why)
		}
		ends = append(ends, end)
	}
	if len(rest) == 0 {
		return []jsontree.Object{t.walkedBut(ev, "choices", append(now, ends...))}
	}
	return append(append([]jsontree.Object{t.walkedBut(alone, "choices", now)}, rest...), t.walkedBut(ev, "choices", ends))
}

// walkedBut is walked(ev), with v for key.
func (t *turn) walkedBut(ev jsontree.Object, key string, v any) jsontree.Object {
	return t.walked(ev.With(key, nil)).With(key, v)
}

// delta is what a chunk adds to the choice key.
func (t *turn) delta(key string, d jsontree.Object, again func(jsontree.Object) jsontree.Object) jsontree.Object {
	out := make(jsontree.Object, len(d))
	for i, m := range d {
		out[i] = m
		s, isString := m.Value.(string)
		calls, isArray := m.Value.(jsontree.Array)
		switch {
		case m.Key == "role":
		case isString:
			out[i].Value = t.piece(key+m.Key+"|", s, false, func(s string) jsontree.Object { return again(jsontree.Obj(m.Key, s)) })
		case m.Key == "tool_calls" && isArray:
			fresh := make(jsontree.Array, len(calls))
			for j, v := range calls {
				fresh[j] = v
				if call, ok := v.(jsontree.Object); ok {
					fresh[j] = t.call(key+"call|"+number(call, "index")+"|", call, "function", func(f jsontree.Object) jsontree.Object {
						return again(jsontree.Obj("tool_calls", jsontree.Array{jsontree.Obj("index", index(call), "function", f)}))
					})
				}
			}
			out[i].Value = fresh
		case m.Key == "function_call":
			out[i] = t.call(key+"function_call|", jsontree.Object{m}, m.Key, func(f jsontree.Object) jsontree.Object {
				return again(jsontree.Obj("function_call", f))
			})[0]
		default:
			out[i].Value = t.w.under("", m.Key, m.Value)
		}
	}
	return out
}

// call is a piece of a tool call, whose function stands under in.
func (t *turn) call(key string, call jsontree.Object, in string, again func(jsontree.Object) jsontree.Object) jsontree.Object {
	f := call.Object(in)
	s, ok := member[string](f, "arguments")
	if !ok {
		return t.walked(call)
	}
	t.piece(key, s, true, func(s string) jsontree.Object { return again(jsontree.Obj("arguments", s)) })
	return call.With(in, f.With("arguments", ""))
}

// candidates is an event of Google's: a call of a tool comes whole in it, a text in
// pieces.
func (t *turn) candidates(ev jsontree.Object, all jsontree.Array) []jsontree.Object {
	alone := ev.Without("usageMetadata")
	fresh := make(jsontree.Array, 0, len(all))
	empty := true
	for _, v := range all {
		c, ok := v.(jsontree.Object)
		content := c.Object("content")
		parts, _ := member[jsontree.Array](content, "parts")
		_, ends := c.Get("finishReason")
		if !ok || parts == nil && !ends {
			fresh, empty = append(fresh, t.w.message("", v)), false
			continue
		}
		key := "candidate|" + number(c, "index") + "|"
		out := jsontree.Array{}
		flush := func(prefix string) {
			for _, held := range t.done(prefix) {
				p := objects(first(held, "candidates").Object("content"), "parts")[0]
				if len(out) > 0 {
					before, _ := out[len(out)-1].(jsontree.Object)
					if s, ok := member[string](before, "text"); ok { // its own beginning, or it was flushed before
						out[len(out)-1] = before.With("text", s+p.String("text"))
						continue
					}
				}
				out = append(out, p)
			}
		}
		for _, v := range parts {
			p, _ := v.(jsontree.Object)
			s, isText := member[string](p, "text")
			if !isText {
				flush(key)
				out = append(out, t.w.message("", v))
				continue
			}
			thought, _ := member[bool](p, "thought")
			mine, other := key+"text", key+"thought"
			if thought {
				mine, other = other, mine
			}
			flush(other)
			only := p.Without("thoughtSignature")
			s = t.piece(mine, s, false, func(s string) jsontree.Object {
				part := jsontree.Obj("role", "model", "parts", jsontree.Array{only.With("text", s)})
				return alone.With("candidates", jsontree.Array{jsontree.Obj("index", index(c), "content", part)})
			})
			if s != "" || len(p) > len(only) {
				out = append(out, p.With("text", s))
			}
		}
		if ends {
			flush(key)
		}
		empty = empty && len(out) == 0 && !ends
		rest := t.w.message("", c.Without("content")).(jsontree.Object)
		if len(out) > 0 || content != nil {
			if content == nil {
				content = jsontree.Obj("role", "model")
			}
			rest = append(jsontree.Object{{Key: "content", Value: content.With("parts", out)}}, rest...)
		}
		fresh = append(fresh, rest)
	}
	if empty && len(all) > 0 && len(alone) == len(ev) { // nothing to say yet, and some clients take that for a failure
		return nil
	}
	return []jsontree.Object{t.walkedBut(ev, "candidates", fresh)}
}

// member returns the value of key, if it is a T.
func member[T any](o jsontree.Object, key string) (T, bool) {
	v, _ := o.Get(key)
	t, ok := v.(T)
	return t, ok
}

// first returns the first object in o's array key.
func first(o jsontree.Object, key string) jsontree.Object {
	if all := objects(o, key); len(all) > 0 {
		return all[0]
	}
	return nil
}

func index(o jsontree.Object) any {
	if v, ok := o.Get("index"); ok {
		return v
	}
	return json.Number("0")
}

// number is the number under key, "0" if there is none.
func number(o jsontree.Object, key string) string {
	if n, ok := member[json.Number](o, key); ok {
		return string(n)
	}
	return "0"
}
