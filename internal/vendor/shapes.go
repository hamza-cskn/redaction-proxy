package vendor

import (
	"cmp"
	"encoding/json"
	"path"
	"regexp"
	"slices"
	"strings"

	"redactproxy/internal/detect"
	"redactproxy/internal/jsontree"
	"redactproxy/internal/leaf"
)

// What the messages of the vendors' APIs are made of, as far as proxied mode
// has to tell it: Anthropic's messages, OpenAI's chat completions and responses,
// Google's generateContent. A string that nothing here knows is text, and so
// searched like any other: a new kind of message shows nothing in clear.

// side is what becomes of the strings of a message, by what they are: on the
// way to the model (toModel) or to the agent (toAgent).
type side interface {
	// text is what somebody says. file: the result of a tool that read it.
	text(file, s string) string
	// arg is a value in a tool's input, under key. file is the one that the
	// same input names.
	arg(file, key, s string) string
	// name is what the API or a program calls something: an ID, a key, a number.
	name(s string) string
	// sealed is a string that the vendor signed or encrypted, or that it has
	// a signature for.
	sealed(s string) string
	// blob is base64 of a file of the media type mime.
	blob(mime, s string) string
	// packed is JSON in a string. unpack rewrites what it holds.
	packed(s string, unpack func(any) any) string
}

// names are the keys under which an API has a name, an ID or a switch, and no
// text. A tool's input isn't asked for them.
var names = setOf("type", "role", "id", "model", "name", "object", "status", "index", "tool_use_id", "tool_call_id", "call_id", "item_id",
	"response_id", "previous_response_id", "user_id", "media_type", "mimeType", "mime_type", "finish_reason", "stop_reason", "service_tier",
	"system_fingerprint", "responseId", "modelVersion", "finishReason", "obfuscation", "sequence_number")

// words are the keys under which an API has a word of its own, and an unknown kind of
// message may have a text.
var words = setOf("effort", "reasoning_effort", "detail", "verbosity", "mode", "ttl", "format", "syntax", "truncation", "tool_choice", "display", "speed",
	"phase", "encoding", "modalities", "include", "responseMimeType", "responseModalities", "allowedFunctionNames")

// wordRE is a word as the APIs have them, "tool_use" or "image/png". A password can be the
// same word, and in its place there it is none: hidden, the vendor would refuse all.
var wordRE = regexp.MustCompile(`^[A-Za-z][A-Za-z_./-]{0,63}$`)

func isTerm(s string) bool { return wordRE.MatchString(s) && !detect.Random(s) }

// term is name for what the API reads itself.
func (w *walker) term(key, s string) string {
	if key == "model" || isTerm(s) && key != "id" && key != "user_id" {
		return s
	}
	return w.name(s)
}

// seals are the keys of what the vendor encrypted or signed.
var seals = setOf("signature", "encrypted_content", "encrypted_index", "encrypted_stdout", "thoughtSignature", "thought_signature")

// paths are the keys by which tools name the file that they read or write.
var paths = []string{"file_path", "filePath", "notebook_path", "absolute_path", "target_file", "path", "filename", "file"}

func setOf(all ...string) map[string]bool {
	m := map[string]bool{}
	for _, s := range all {
		m[s] = true
	}
	return m
}

// walker rewrites one message. files are the files that its tool calls name, by
// the call's ID: a result says the ID only.
type walker struct {
	side
	files map[string]string
	pass  map[*jsontree.Member]bool // what goes on byte for byte (relayedMembers)
}

func newWalker(s side) *walker { return &walker{side: s, files: map[string]string{}} }

// message rewrites v, a part of a message. file is what the tool read whose
// result v is, if it is one.
func (w *walker) message(file string, v any) any { return w.under(file, "", v) }

func (w *walker) under(file, key string, v any) any {
	switch x := v.(type) {
	case string:
		switch {
		case names[key]:
			return w.term(key, x)
		case words[key] && isTerm(x):
			return x
		case seals[key]:
			return w.sealed(x)
		case leaf.Binary(x):
			return w.uri(x)
		}
		return w.text(file, x)
	case jsontree.Array:
		out := make(jsontree.Array, len(x))
		for i, e := range x {
			out[i] = w.under(file, key, e)
		}
		return out
	case jsontree.Object:
		return w.object(file, x)
	case json.Number:
		return w.number(x)
	}
	return v
}

// number is a number, or a string where it is hidden.
func (w *walker) number(n json.Number) any {
	if s := w.name(string(n)); s != string(n) {
		return s
	}
	return n
}

func (w *walker) object(file string, x jsontree.Object) jsontree.Object {
	typ := x.String("type")
	out := make(jsontree.Object, len(x))
	switch {
	case isSealed(x):
		for i, m := range x {
			if out[i] = m; !w.pass[&x[i]] {
				out[i] = w.sealedMember(m)
			}
		}
		return out
	case typ == "tool_result":
		file = w.files[x.String("tool_use_id")]
	case x.String("role") == "tool":
		file = w.files[x.String("tool_call_id")]
	case strings.HasSuffix(typ, "_call_output"):
		file = w.files[x.String("call_id")]
	}
	mime := cmp.Or(x.String("media_type"), x.String("mimeType"), x.String("mime_type"))
	for i, m := range x {
		s, isString := m.Value.(string)
		var v any
		switch {
		case w.pass[&x[i]]:
			out[i] = m
			continue
		case m.Key == "input" && strings.HasSuffix(typ, "tool_use"), m.Key == "args", m.Key == "arguments" && !isString, m.Key == "response" && typ == "" && x.String("name") != "": // Google's calls and their results
			v = w.input(cmp.Or(x.String("id"), x.String("call_id")), m.Value)
		case isString && (m.Key == "arguments" || m.Key == "input" && strings.HasPrefix(typ, "custom") || m.Key == "input" && strings.HasPrefix(typ, "response.custom")):
			v = w.inputText(cmp.Or(x.String("call_id"), x.String("id")), s)
		case isString && m.Key == "data" && typ != "text" && (mime != "" || x.String("format") != ""), isString && m.Key == "result" && typ == "image_generation_call",
			isString && m.Key == "file_data" && !leaf.Binary(s):
			v = w.blob(cmp.Or(mime, x.String("format"), path.Ext(x.String("filename")), "a file"), s)
		case m.Key == "function" && x.String("id") != "": // the call's ID stands beside it
			if f, ok := m.Value.(jsontree.Object); ok && f.String("arguments") != "" {
				w.note(x.String("id"), f.String("arguments"))
			}
			v = w.under(file, m.Key, m.Value)
		default:
			v = w.under(file, m.Key, m.Value)
		}
		out[i] = jsontree.Member{Key: w.term("", m.Key), Value: v}
	}
	return out
}

// isSealed reports whether the vendor has a signature for the object's text:
// Anthropic's thinking, and the same as OpenRouter has it.
func isSealed(x jsontree.Object) bool {
	typ := x.String("type")
	return typ == "thinking" || typ == "redacted_thinking" || strings.HasPrefix(typ, "reasoning.")
}

// seal is what stands in such an object, at any depth.
func (w *walker) seal(v any) any {
	switch x := v.(type) {
	case string:
		return w.sealed(x)
	case jsontree.Array:
		out := make(jsontree.Array, len(x))
		for i, e := range x {
			out[i] = w.seal(e)
		}
		return out
	case jsontree.Object:
		out := make(jsontree.Object, len(x))
		for i, m := range x {
			out[i] = w.sealedMember(m)
		}
		return out
	}
	return v
}

func (w *walker) sealedMember(m jsontree.Member) jsontree.Member {
	if !isTerm(m.Key) {
		m.Key = w.sealed(m.Key)
	}
	if s, ok := m.Value.(string); !ok || !names[m.Key] || !isTerm(s) {
		m.Value = w.seal(m.Value)
	}
	return m
}

// uri is a data URI in base64.
func (w *walker) uri(s string) string {
	head, data, ok := strings.Cut(s, ";base64,")
	if !ok {
		return w.text("", s)
	}
	return w.text("", head) + ";base64," + w.blob(strings.TrimPrefix(head, "data:"), data)
}

// input rewrites the input of the tool call id.
func (w *walker) input(id string, v any) any {
	file := fileOf(v)
	if id != "" && file != "" {
		w.files[id] = file
	}
	return w.args(file, "", v)
}

// inputText is input for one that is a string: JSON, or a text of the tool's own.
func (w *walker) inputText(id, s string) string {
	return w.packed(s, func(v any) any { return w.input(id, v) })
}

// note keeps which file the call id names, whose input is s.
func (w *walker) note(id, s string) {
	if v, err := jsontree.Parse([]byte(s)); err == nil {
		if file := fileOf(v); file != "" {
			w.files[id] = file
		}
	}
}

// fileOf returns the file that a tool's input names; "" if none.
func fileOf(v any) string {
	x, _ := v.(jsontree.Object)
	for _, k := range paths {
		if s := x.String(k); s != "" {
			return s
		}
	}
	return ""
}

func (w *walker) args(file, key string, v any) any {
	switch x := v.(type) {
	case string:
		if slices.Contains(paths, key) {
			file = ""
		}
		return w.arg(file, key, x)
	case json.Number:
		return w.number(x)
	case jsontree.Array:
		out := make(jsontree.Array, len(x))
		for i, e := range x {
			out[i] = w.args(file, key, e)
		}
		return out
	case jsontree.Object:
		out := make(jsontree.Object, len(x))
		for i, m := range x {
			out[i] = jsontree.Member{Key: w.name(m.Key), Value: w.args(file, m.Key, m.Value)}
		}
		return out
	}
	return v
}
