package detect

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// Ported from the legacy proxy's test/private-key-markers.test.mjs. Outputs
// are compared through testkit.LegacyView, where a privatekey marker reads
// [REDACTED_PRIVATE_KEY]. The legacy default and paranoic modes behave the
// same here, so each case runs once.
//
// One rule differs. For the legacy proxy a BEGIN line without its END made
// everything after it a key, and an END without its BEGIN everything before
// it. It read a conversation; here whole repositories are read, where code,
// tests and error messages name one armor line alone. So such a line takes
// only the key material next to it (keyBlocks), and the bodies in these
// cases look like base64 of a key, where the legacy suite had words.

const keyM = "[REDACTED_PRIVATE_KEY]"

var keyTypes = []string{"PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "OPENSSH PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "PGP PRIVATE KEY BLOCK"}

// mismatched is no keyTypes entry, so this footer never has the label of an opening line.
const mismatched = "DSA PRIVATE KEY"

// keyLine returns one line of a key for seed.
func keyLine(seed uint64) string { return testkit.Entropy(48, seed) }

func begin(typ string) string       { return testkit.PEM("BEGIN " + typ) }
func end(typ string) string         { return testkit.PEM("END " + typ) }
func block(body, typ string) string { return begin(typ) + "\n" + body + "\n" + end(typ) }
func putty(version int) string      { return fmt.Sprintf("PuTTY-User-Key-File-%d:", version) }

// keyMarkerRE finds the private-key headers and footers left in an output,
// independently of the detector.
var keyMarkerRE = regexp.MustCompile(`-----(?:BEGIN|END) (?:(?:[A-Z0-9]+ )?PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----|\bPuTTY-User-Key-File-\d+:`)

func TestLegacyPrivateKeyShapes(t *testing.T) {
	ne := engines(t)
	body := keyLine(1)
	shapes := []struct {
		name  string
		build func(typ string) string
		want  string
	}{
		{"unterminated BEGIN takes the key after it", func(k string) string { return begin(k) + "\n" + body }, keyM},
		{"text around an unterminated block is kept", func(k string) string { return "keep it\n" + begin(k) + "\n" + body + "\nkeep it" }, "keep it\n" + keyM + "\nkeep it"},
		{"mismatched END closes the block", func(k string) string { return begin(k) + "\n" + body + "\n" + end(mismatched) + "\nkeep" }, keyM + "\nkeep"},
		{"orphan END takes the key before it", func(k string) string { return "keep it\n" + body + "\n" + end(k) + "\nkeep" }, "keep it\n" + keyM + "\nkeep"},
		{"complete block keeps the text after it", func(k string) string { return block(body, k) + "\nkeep" }, keyM + "\nkeep"},
		{"CRLF block keeps the text after it", func(k string) string { return begin(k) + "\r\n" + body + "\r\n" + end(k) + "\r\nkeep" }, keyM + "\r\nkeep"},
		{"extra dashes stay outside the redaction", func(k string) string { return "-" + begin(k) + "-" + body + "-" + end(k) + "-keep" }, "-" + keyM + "-keep"},
	}
	for _, typ := range keyTypes {
		for _, s := range shapes {
			got, n := legacyRedact(t, ne(), s.build(typ))
			if got != s.want || n != 1 {
				t.Errorf("%s, %s:\n got %q (%d markers)\nwant %q (1)", typ, s.name, got, n, s.want)
			}
		}
	}
	for _, v := range []int{1, 2, 3, 10} {
		got, n := legacyRedact(t, ne(), "keep "+putty(v)+" ssh-ed25519\nPrivate-Lines: 1\n"+body)
		if got != "keep "+keyM || n != 1 {
			t.Errorf("PuTTY v%d header: got %q (%d markers)", v, got, n)
		}
	}
}

func TestLegacyPrivateKeySequences(t *testing.T) {
	ne := engines(t)
	pk := "PRIVATE KEY"
	s0, s1, s2 := keyLine(10), keyLine(11), keyLine(12)
	for _, c := range []struct {
		name, input, want string
		count             int
	}{
		{"two complete blocks keep the text between them",
			"a " + block(s1, pk) + " b " + block(s2, "EC PRIVATE KEY") + " c", "a " + keyM + " b " + keyM + " c", 2},
		{"orphan END before a block redacts only up to itself",
			s0 + " " + end(pk) + " b " + begin(pk) + " " + s1 + " " + end(pk) + " c", keyM + " b " + keyM + " c", 2},
		{"second END after a block redacts the key between them",
			"a " + begin(pk) + " " + s1 + " " + end(pk) + " " + s2 + " " + end(pk) + " c", "a " + keyM + " " + keyM + " c", 2},
		{"inner BEGIN of another type stays inside the outer block",
			"a " + begin(pk) + " " + s1 + " " + begin("RSA PRIVATE KEY") + " " + s2 + " " + end(pk) + " c", "a " + keyM + " c", 1},
		{"unterminated outer BEGIN ends with the block inside it",
			"a " + begin(pk) + " " + s1 + " " + begin("RSA PRIVATE KEY") + " " + s2 + " " + end("RSA PRIVATE KEY") + " c", "a " + keyM + " c", 1},
		{"PuTTY header with a later END", "a " + putty(3) + " " + s1 + " " + end(pk) + " c", "a " + keyM + " c", 1},
		{"PuTTY header after a block keeps the text between them",
			"a " + begin(pk) + " " + s1 + " " + end(pk) + " b " + putty(3) + " " + s2, "a " + keyM + " b " + keyM, 2},
	} {
		got, n := legacyRedact(t, ne(), c.input)
		if got != c.want || n != c.count {
			t.Errorf("%s:\n got %q (%d markers)\nwant %q (%d)", c.name, got, n, c.want, c.count)
		}
	}
}

func TestLegacyPrivateKeyJSONScopes(t *testing.T) {
	ne := engines(t)
	pk := "PRIVATE KEY"
	s1, s2 := keyLine(1), keyLine(2)
	args := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	for _, c := range []struct {
		name        string
		value, want any
	}{
		{"unterminated BEGIN stops at the end of its JSON string",
			map[string]any{"a": "keep1 " + begin(pk) + "\n" + s1, "b": "keep2"}, map[string]any{"a": "keep1 " + keyM, "b": "keep2"}},
		{"orphan END stops at the start of its JSON string",
			map[string]any{"a": "keep1", "b": s1 + "\n" + end(pk) + " keep2"}, map[string]any{"a": "keep1", "b": keyM + " keep2"}},
		{"key split across two JSON strings is redacted in both",
			map[string]any{"a": "keep1 " + begin(pk) + "\n" + s1, "b": s2 + "\n" + end(pk) + " keep2", "c": "keep3"},
			map[string]any{"a": "keep1 " + keyM, "b": keyM + " keep2", "c": "keep3"}},
		{"marker in a property name is redacted", map[string]any{begin(pk) + " " + s1: "keep"}, map[string]any{keyM: "keep"}},
		{"Messages text block is redacted and its sibling kept",
			map[string]any{"messages": []any{map[string]any{"role": "user", "content": []any{
				map[string]any{"type": "text", "text": begin(pk) + "\n" + s1}, map[string]any{"type": "text", "text": "keep"}}}}},
			map[string]any{"messages": []any{map[string]any{"role": "user", "content": []any{
				map[string]any{"type": "text", "text": keyM}, map[string]any{"type": "text", "text": "keep"}}}}}},
		{"JSON nested in tool arguments is redacted",
			map[string]any{"arguments": args(map[string]any{"k": begin(pk) + " " + s1, "o": "keep"})},
			map[string]any{"arguments": args(map[string]any{"k": keyM, "o": "keep"})}},
	} {
		in, _ := json.Marshal(c.value)
		got, _ := legacyRedact(t, ne(), string(in))
		var gv, wv any
		if err := json.Unmarshal([]byte(got), &gv); err != nil {
			t.Fatalf("%s: output is not JSON: %q", c.name, got)
		}
		wb, _ := json.Marshal(c.want)
		json.Unmarshal(wb, &wv)
		if !reflect.DeepEqual(normalizeNested(gv), normalizeNested(wv)) {
			t.Errorf("%s:\n got %s\nwant %s", c.name, got, wb)
		}
	}
}

// normalizeNested parses JSON held in string values, so nested documents
// compare by content rather than by key order and spacing.
func normalizeNested(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, x := range t {
			out[k] = normalizeNested(x)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = normalizeNested(x)
		}
		return out
	case string:
		var inner any
		if strings.HasPrefix(t, "{") && json.Unmarshal([]byte(t), &inner) == nil {
			return normalizeNested(inner)
		}
	}
	return v
}

// Look-alikes are not private keys. The legacy proxy left them all
// untouched; certificates and public keys are secrets in the new design
// (D-02), so those are redacted with their own type instead.
func TestLegacyPrivateKeyLookAlikes(t *testing.T) {
	ne := engines(t)
	cases := []struct {
		name, text string
		want       marker.Type // "" = untouched
	}{
		{"certificate block", block("QUJDREVGRw==", "CERTIFICATE"), marker.Certificate},
		{"public key block", block("QUJDREVGRw==", "PUBLIC KEY"), marker.PublicKey},
		{"RSA public key block", block("QUJDREVGRw==", "RSA PUBLIC KEY"), marker.PublicKey},
		{"unterminated certificate request", begin("CERTIFICATE REQUEST") + "\nQUJDREVGRw==", marker.Certificate},
		{"orphan CRL footer", end("X509 CRL") + " trailing", ""},
		{"marker words without dashes", "BEGIN PRIVATE KEY and END PRIVATE KEY without dashes", ""},
		{"lowercase marker", begin("private key") + " lowercase", ""},
		{"four-dash marker", "----BEGIN PRIVATE KEY---- four dashes", ""},
		{"double-space marker", begin(" PRIVATE KEY") + " double space", ""},
		{"marker without closing dashes", strings.TrimSuffix(begin("PRIVATE KEY"), "-----") + " no closing dashes", ""},
		{"plural marker", begin("PRIVATE KEYS") + " plural", ""},
		{"lowercase key type", begin("rsa PRIVATE KEY") + " lowercase type", ""},
		{"markdown horizontal rules", "-----\nmarkdown rule\n-----", ""},
		{"prose about key files", "the private key lives in ~/.ssh/id_ed25519, the public key in id_ed25519.pub", ""},
		{"PuTTY header without a colon", "PuTTY-User-Key-File-3 has no colon", ""},
		{"PuTTY header inside a word", "MyPuTTY-User-Key-File-3: is not at a word boundary", ""},
		{"PuTTY header without a version", "PuTTY-User-Key-File-: has no version", ""},
		{"PuTTY header with a non-numeric version", "PuTTY-User-Key-File-x: has no numeric version", ""},
		{"SSH public key line", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl user@host", marker.PublicKey},
	}
	wraps := []struct {
		name string
		wrap func(string) string
	}{
		{"plain text", func(s string) string { return s }},
		{"JSON string", func(s string) string { b, _ := json.Marshal(map[string]string{"text": s}); return string(b) }},
	}
	for _, w := range wraps {
		for _, c := range cases {
			input := w.wrap(c.text)
			res, err := ne().Redact(input, ProfileDefault, store.Origin{Source: store.SourceSandbox})
			if err != nil {
				t.Fatal(err)
			}
			ms := marker.FindAll(res.Text)
			switch {
			case c.want == "" && res.Text != input:
				t.Errorf("%s, %s: changed to %q", w.name, c.name, res.Text)
			case c.want != "" && (len(ms) != 1 || ms[0].Type != c.want):
				t.Errorf("%s, %s: want one %s marker, got %q", w.name, c.name, c.want, res.Text)
			}
		}
	}
}

// pkFuzzCase mirrors the legacy fuzzCase: key material always directly
// follows an opening line or precedes a closing one, so it is hidden with
// that line. Opening and closing lines stand alone too, and words between
// all of them. lines is the number of armor lines in the text.
func pkFuzzCase(seed uint64) (text string, secrets, words []string, lines int) {
	r := rand.New(rand.NewPCG(seed, 0x5eed))
	pick := func(items []string) string { return items[r.IntN(len(items))] }
	seps := []string{" ", "\n", "\r\n", "", "\t"}
	// Words that differ in a number only would read as a line prefix.
	word := func() string {
		words = append(words, fmt.Sprintf("(word %d%c)", seed, 'a'+len(words)))
		return words[len(words)-1]
	}
	for range r.IntN(3) {
		text += word()
	}
	for i, n := 0, 1+r.IntN(6); i < n; i++ {
		roll, sep := r.Float64(), pick(seps)
		opening := func() string {
			if r.Float64() < 0.5 {
				return begin(pick(keyTypes))
			}
			return " " + putty(1+r.IntN(3))
		}
		switch {
		case roll < 0.45:
			secret := testkit.Entropy(16, seed*64+uint64(i))
			secrets = append(secrets, secret)
			if r.Float64() < 0.5 {
				text += sep + opening() + sep + secret
			} else {
				text += sep + secret + sep + end(pick(keyTypes))
			}
			lines++
		case roll < 0.6:
			text += sep + end(pick(keyTypes))
			lines++
		case roll < 0.7:
			text += sep + opening()
			lines++
		default:
			text += sep + word()
		}
	}
	return text, secrets, words, lines
}

func TestLegacyPrivateKeyFuzz(t *testing.T) {
	const seeds = 3000
	wraps := []struct {
		name         string
		wrap, unwrap func(string) string
	}{
		{"plain text", func(s string) string { return s }, func(s string) string { return s }},
		{"JSON string",
			func(s string) string { b, _ := json.Marshal(map[string]string{"text": s}); return string(b) },
			func(s string) string { var v map[string]string; json.Unmarshal([]byte(s), &v); return v["text"] }},
		{"JSON in tool arguments",
			func(s string) string {
				inner, _ := json.Marshal(map[string]string{"text": s})
				b, _ := json.Marshal(map[string]string{"arguments": string(inner)})
				return string(b)
			},
			func(s string) string {
				var outer, inner map[string]string
				json.Unmarshal([]byte(s), &outer)
				json.Unmarshal([]byte(outer["arguments"]), &inner)
				return inner["text"]
			}},
	}
	ne := engines(t)
	for _, w := range wraps {
		for seed := uint64(1); seed <= seeds; seed++ {
			text, secrets, words, lines := pkFuzzCase(seed)
			where := fmt.Sprintf("%s, seed %d: %q", w.name, seed, text)
			e := ne()
			res, err := e.Redact(w.wrap(text), ProfileDefault, store.Origin{Source: store.SourceSandbox})
			if err != nil {
				t.Fatal(err)
			}
			out := w.unwrap(res.Text)
			view := testkit.LegacyView(out)
			// Each secret takes the line next to it; a line alone may stay.
			if n := len(keyMarkerRE.FindAllString(out, -1)); n > lines-len(secrets) {
				t.Fatalf("%d of %d key headers and footers survived, %s\n→ %q", n, lines, where, out)
			}
			for _, s := range secrets {
				if frag, ok := testkit.FindLeak(out, s); ok {
					t.Fatalf("key material %q survived, %s\n→ %q", frag, where, out)
				}
			}
			for _, s := range words {
				if !strings.Contains(out, s) {
					t.Fatalf("%q is gone, %s\n→ %q", s, where, out)
				}
			}
			if len(view) > len(text) {
				t.Fatalf("output grew, %s\n→ %q", where, view)
			}
			for _, m := range marker.FindAll(out) {
				if m.Type != marker.PrivateKey {
					t.Fatalf("unexpected %s marker, %s\n→ %q", m.Type, where, out)
				}
			}
			if again, _ := e.Redact(res.Text, ProfileDefault, store.Origin{Source: store.SourceSandbox}); again.Text != res.Text {
				t.Fatalf("not idempotent, %s", where)
			}
		}
	}
}
