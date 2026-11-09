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

const keyM = "[REDACTED_PRIVATE_KEY]"

var keyTypes = []string{"PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "OPENSSH PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "PGP PRIVATE KEY BLOCK"}

// mismatched is no keyTypes entry, so this footer never closes an opening line.
const mismatched = "DSA PRIVATE KEY"

func begin(typ string) string       { return testkit.PEM("BEGIN " + typ) }
func end(typ string) string         { return testkit.PEM("END " + typ) }
func block(body, typ string) string { return begin(typ) + "\n" + body + "\n" + end(typ) }
func putty(version int) string      { return fmt.Sprintf("PuTTY-User-Key-File-%d:", version) }

// keyMarkerRE finds any private-key header or footer left in an output,
// independently of the detector.
var keyMarkerRE = regexp.MustCompile(`-----(?:BEGIN|END) (?:(?:[A-Z0-9]+ )?PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----|\bPuTTY-User-Key-File-\d+:`)

func TestLegacyPrivateKeyShapes(t *testing.T) {
	ne := engines(t)
	shapes := []struct {
		name  string
		build func(typ string) string
		want  string
	}{
		{"unterminated BEGIN redacts to the end of the string", func(k string) string { return begin(k) + "\nBODY" }, keyM},
		{"text before an unterminated BEGIN is kept", func(k string) string { return "keep\n" + begin(k) + "\nBODY" }, "keep\n" + keyM},
		{"mismatched END is treated as unterminated", func(k string) string { return begin(k) + "\nBODY\n" + end(mismatched) + "\nTAIL" }, keyM},
		{"orphan END redacts back to the string start", func(k string) string { return "BODY\n" + end(k) + "\nkeep" }, keyM + "\nkeep"},
		{"complete block keeps the text after it", func(k string) string { return block("BODY", k) + "\nkeep" }, keyM + "\nkeep"},
		{"CRLF block keeps the text after it", func(k string) string { return begin(k) + "\r\nBODY\r\n" + end(k) + "\r\nkeep" }, keyM + "\r\nkeep"},
		{"extra dashes stay outside the redaction", func(k string) string { return "-" + begin(k) + "-BODY-" + end(k) + "-keep" }, "-" + keyM + "-keep"},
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
		got, n := legacyRedact(t, ne(), "keep "+putty(v)+" ssh-ed25519\nPrivate-Lines: 1\nBODY")
		if got != "keep "+keyM || n != 1 {
			t.Errorf("PuTTY v%d header: got %q (%d markers)", v, got, n)
		}
	}
}

func TestLegacyPrivateKeySequences(t *testing.T) {
	ne := engines(t)
	pk := "PRIVATE KEY"
	for _, c := range []struct {
		name, input, want string
		count             int
	}{
		{"two complete blocks keep the text between them",
			"a " + block("S1", pk) + " b " + block("S2", "EC PRIVATE KEY") + " c", "a " + keyM + " b " + keyM + " c", 2},
		{"orphan END before a block redacts only up to itself",
			"S0 " + end(pk) + " b " + begin(pk) + " S1 " + end(pk) + " c", keyM + " b " + keyM + " c", 2},
		{"second END after a block redacts the text between them",
			"a " + begin(pk) + " S1 " + end(pk) + " S2 " + end(pk) + " c", "a " + keyM + keyM + " c", 2},
		{"inner BEGIN of another type stays inside the outer block",
			"a " + begin(pk) + " S1 " + begin("RSA PRIVATE KEY") + " S2 " + end(pk) + " c", "a " + keyM + " c", 1},
		{"unterminated outer BEGIN swallows a later complete block",
			"a " + begin(pk) + " S1 " + begin("RSA PRIVATE KEY") + " S2 " + end("RSA PRIVATE KEY") + " c", "a " + keyM, 1},
		{"PuTTY header swallows a later END", "a " + putty(3) + " S1 " + end(pk) + " c", "a " + keyM, 1},
		{"PuTTY header after a block keeps the text between them",
			"a " + begin(pk) + " S1 " + end(pk) + " b " + putty(3) + " S2", "a " + keyM + " b " + keyM, 2},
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
	args := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	for _, c := range []struct {
		name        string
		value, want any
	}{
		{"unterminated BEGIN stops at the end of its JSON string",
			map[string]any{"a": "keep1 " + begin(pk) + "\nS1", "b": "keep2"}, map[string]any{"a": "keep1 " + keyM, "b": "keep2"}},
		{"orphan END stops at the start of its JSON string",
			map[string]any{"a": "keep1", "b": "S1\n" + end(pk) + " keep2"}, map[string]any{"a": "keep1", "b": keyM + " keep2"}},
		{"key split across two JSON strings is redacted in both",
			map[string]any{"a": "keep1 " + begin(pk) + "\nS1", "b": "S2\n" + end(pk) + " keep2", "c": "keep3"},
			map[string]any{"a": "keep1 " + keyM, "b": keyM + " keep2", "c": "keep3"}},
		{"marker in a property name is redacted", map[string]any{begin(pk) + " S1": "keep"}, map[string]any{keyM: "keep"}},
		{"Messages text block is redacted and its sibling kept",
			map[string]any{"messages": []any{map[string]any{"role": "user", "content": []any{
				map[string]any{"type": "text", "text": begin(pk) + "\nS1"}, map[string]any{"type": "text", "text": "keep"}}}}},
			map[string]any{"messages": []any{map[string]any{"role": "user", "content": []any{
				map[string]any{"type": "text", "text": keyM}, map[string]any{"type": "text", "text": "keep"}}}}}},
		{"JSON nested in tool arguments is redacted",
			map[string]any{"arguments": args(map[string]any{"k": begin(pk) + " S1", "o": "keep"})},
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
		{"certificate block", block("QUJD", "CERTIFICATE"), marker.Certificate},
		{"public key block", block("QUJD", "PUBLIC KEY"), marker.PublicKey},
		{"RSA public key block", block("QUJD", "RSA PUBLIC KEY"), marker.PublicKey},
		{"unterminated certificate request", begin("CERTIFICATE REQUEST") + "\nQUJD", marker.Certificate},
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
// follows an opening line or precedes a closing one, so it sits inside a
// redacted span. start is how the output must begin.
func pkFuzzCase(seed uint64) (text string, secrets []string, start string) {
	r := rand.New(rand.NewPCG(seed, 0x5eed))
	pick := func(items []string) string { return items[r.IntN(len(items))] }
	seps := []string{" ", "\n", "\r\n", "", "\t"}
	var words []string
	for i := range r.IntN(3) {
		words = append(words, fmt.Sprintf("word%dx%dZ", seed, i))
	}
	prefix := strings.Join(words, " ")
	text = prefix
	first := ""
	for i, n := 0, 1+r.IntN(6); i < n; i++ {
		roll, sep := r.Float64(), pick(seps)
		switch {
		case roll < 0.45:
			secret := testkit.Entropy(16, seed*64+uint64(i))
			secrets = append(secrets, secret)
			if r.Float64() < 0.5 {
				if first == "" {
					first = "open"
				}
				if r.Float64() < 0.5 {
					text += sep + begin(pick(keyTypes))
				} else {
					s := sep
					if s == "" {
						s = " "
					}
					text += s + putty(1+r.IntN(3))
				}
				text += sep + secret
			} else {
				if first == "" {
					first = "end"
				}
				text += sep + secret + sep + end(pick(keyTypes))
			}
		case roll < 0.7:
			if first == "" {
				first = "end"
			}
			text += sep + end(pick(keyTypes))
		default:
			text += fmt.Sprintf("%splain%dx%dP", sep, seed, i)
		}
	}
	switch first {
	case "":
		start = text
	case "end":
		start = keyM
	default:
		start = prefix
	}
	return text, secrets, start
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
			text, secrets, start := pkFuzzCase(seed)
			where := fmt.Sprintf("%s, seed %d: %q", w.name, seed, text)
			e := ne()
			res, err := e.Redact(w.wrap(text), ProfileDefault, store.Origin{Source: store.SourceSandbox})
			if err != nil {
				t.Fatal(err)
			}
			out := w.unwrap(res.Text)
			view := testkit.LegacyView(out)
			if keyMarkerRE.MatchString(out) {
				t.Fatalf("key header survived, %s\n→ %q", where, out)
			}
			for _, s := range secrets {
				if frag, ok := testkit.FindLeak(out, s); ok {
					t.Fatalf("key material %q survived, %s\n→ %q", frag, where, out)
				}
			}
			if !strings.HasPrefix(view, start) {
				t.Fatalf("wrong start, %s\n→ %q, want prefix %q", where, view, start)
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
