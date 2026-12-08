package detect

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// Identity of a known value (the "ship of Theseus" question): once a value
// is in the store, which changed copies of it are still that value?
//
// What the code does (known.go): a known value is matched as its exact
// bytes, as eight fixed encodings of those bytes (JSON escapes, URL
// encoding, hex in one case each, base64), as base64 inside a longer blob,
// and - for secret types of 24 bytes or more - as any aligned 16-byte
// piece, grown to the longest agreeing stretch. Every match becomes a new
// store entry with its own marker, so "the same value" in another form is
// another marker that restores to that form's bytes. Values under 6 bytes
// are never matched again.
//
// What is wanted here, where it is debatable, is the safer reading: a copy
// a reader would recognize as the value should not pass. Cases the code
// doesn't meet carry their gap.

var identOrigin = store.Origin{Source: store.SourceSandbox, InSandbox: true}

// identValues are a short password (16 bytes: no piece matching), a long
// token (40 bytes: piece matching) and a password of awkward characters.
func identValues() (pw, tok, odd string) {
	return "Pw-" + testkit.Entropy(13, 1), testkit.GitHub(2), `a$b"c d&e\f` + testkit.Entropy(6, 3) + "!+/"
}

func identEngine(t *testing.T) (*Engine, *store.Store) {
	t.Helper()
	e, st := newEngine(t, Config{})
	pw, tok, odd := identValues()
	for v, typ := range map[string]marker.Type{pw: marker.Password, tok: marker.Token, odd: marker.Password} {
		if _, err := st.Register(v, typ, identOrigin); err != nil {
			t.Fatal(err)
		}
	}
	return e, st
}

func identRedact(t *testing.T, e *Engine, text string) Result {
	t.Helper()
	res, err := e.Redact(text, ProfileDefault, identOrigin)
	if err != nil {
		t.Fatalf("Redact: %v", err)
	}
	return res
}

// identRestore replaces every registered marker with its stored value.
func identRestore(st *store.Store, s string) string {
	return marker.Pattern.ReplaceAllStringFunc(s, func(mk string) string {
		if en, ok := st.Lookup(marker.FindAll(mk)[0].ID); ok {
			return en.Value
		}
		return mk
	})
}

// identLeft returns an 8-character piece of one of the hidden strings that
// is still readable in out.
func identLeft(out string, hidden ...string) string {
	for _, h := range hidden {
		if w, ok := testkit.FindLeak(out, h); ok {
			return w
		}
	}
	return ""
}

func identReverse(s string) string {
	b := []byte(s)
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return string(b)
}

func identPercentAll(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		fmt.Fprintf(&b, "%%%02X", c)
	}
	return b.String()
}

func identHexColons(s string) string {
	h := hex.EncodeToString([]byte(s))
	var parts []string
	for i := 0; i < len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return strings.Join(parts, ":")
}

// A known value comes back in a changed form. Wanted: no 8-character piece
// of the hidden strings (the form as it stands in the text) is left, and
// restoring the markers gives the text back byte for byte.
func TestIdentKnownValueVariants(t *testing.T) {
	pw, tok, odd := identValues()
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	hx := func(s string) string { return hex.EncodeToString([]byte(s)) }
	spaced := strings.Join(strings.Split(pw, ""), " ")
	perLine := strings.Join(strings.Split(pw, ""), "\n")
	cases := []struct {
		name   string
		text   string
		hidden []string
		gap    testkit.Gap
	}{
		// The exact bytes, whatever surrounds them.
		{"no context", "see " + pw + " here", []string{pw}, testkit.Works},
		{"inside a longer word", "x" + pw + "y prefix_" + pw + "_suffix", []string{pw}, testkit.Works},
		{"twice, glued", pw + pw, []string{pw}, testkit.Works},
		{"single-quoted for the shell", "export P='" + pw + "'", []string{pw}, testkit.Works},

		// Letter case. A password is case-sensitive, so an upper-cased copy
		// is strictly another string; but it gives the value away to anyone
		// who lower-cases it, and tools do print values in one case (hex
		// dumps, SQL, Windows paths). Safer reading: still the value.
		{"upper-cased password", "PASS " + strings.ToUpper(pw), []string{strings.ToUpper(pw)}, testkit.Leak},
		{"lower-cased password", "pass " + strings.ToLower(pw), []string{strings.ToLower(pw)}, testkit.Leak},
		{"upper-cased token", "TOKEN " + strings.ToUpper(tok), []string{strings.ToUpper(tok)}, testkit.Leak},

		// Quoting and escaping.
		{"JSON-escaped in a JSON document", `{"x":"` + jsonEscape(odd, false) + `"}`, []string{odd, jsonEscape(odd, false)}, testkit.Works},
		{"JSON-escaped inside other text", `log: {"x":"` + jsonEscape(odd, false) + `"}`, []string{jsonEscape(odd, false)}, testkit.Works},
		{"JSON-escaped twice (JSON in a JSON string)", `{"a":"{\"x\":\"` + jsonEscape(jsonEscape(odd, false), false) + `\"}"}`, []string{jsonEscape(jsonEscape(odd, false), false)}, testkit.Works},
		{"backslash-escaped for the shell", `echo a\$b\"c\ d\&e\\f` + odd[11:], []string{odd[10:]}, testkit.Leak},
		{"HTML entities", "v=" + strings.NewReplacer("&", "&amp;", `"`, "&quot;").Replace(odd), []string{odd[9:]}, testkit.Leak},
		{"URL-encoded", "q=" + url.QueryEscape(odd), []string{url.QueryEscape(odd)}, testkit.Works},
		{"URL-encoded with lower-case hex digits", "q=" + strings.ToLower(url.QueryEscape(pw+"/+&")), []string{strings.ToLower(url.QueryEscape(pw + "/+&"))}, testkit.Leak},
		{"URL-encoded, every byte", "q=" + identPercentAll(pw), []string{identPercentAll(pw)}, testkit.Works},
		{"URL-encoded twice", "q=" + url.QueryEscape(url.QueryEscape(odd)), []string{url.QueryEscape(url.QueryEscape(odd))}, testkit.Works},
		{"base64", "auth " + b64(pw), []string{b64(pw)}, testkit.Works},
		{"base64 without padding", "auth " + strings.TrimRight(b64(pw), "="), []string{strings.TrimRight(b64(pw), "=")}, testkit.Works},
		{"base64 with other bytes around", "Basic " + b64("user:"+pw+":x"), []string{b64("user:" + pw + ":x")}, testkit.Works},
		{"base64 twice", b64(b64(pw)), []string{b64(b64(pw))}, testkit.Works},
		{"base64 three times", b64(b64(b64(pw))), []string{b64(b64(b64(pw)))}, testkit.Works},
		{"base64 wrapped over two lines", b64(tok)[:20] + "\n" + b64(tok)[20:], []string{b64(tok)[:20], b64(tok)[20:]}, testkit.Works},
		{"hex", "data " + hx(pw), []string{hx(pw)}, testkit.Works},
		{"hex, upper case", "data " + strings.ToUpper(hx(pw)), []string{strings.ToUpper(hx(pw))}, testkit.Works},
		{"hex with 0x", "0x" + hx(pw), []string{hx(pw)}, testkit.Works},
		{"hex with colons", identHexColons(pw), []string{identHexColons(pw)}, testkit.Leak},
		{"hex of base64", hx(b64(pw)), []string{hx(b64(pw))}, testkit.Works},

		// Pieces. A 16-byte password has no piece matching: half of it is
		// just text. A 40-byte token is matched by aligned 16-byte pieces.
		{"first half of a short value", "starts " + pw[:8], []string{pw[:8]}, testkit.Leak},
		{"last half of a short value", "ends " + pw[8:], []string{pw[8:]}, testkit.Leak},
		{"a short value without its first character", "is " + pw[1:], []string{pw[1:]}, testkit.Leak},
		{"a short value without its last character", "is " + pw[:15], []string{pw[:15]}, testkit.Leak},
		{"a short value after its own first 12 characters", pw[:12] + pw, []string{pw[:12]}, testkit.Leak},
		{"first half of a long value", "starts " + tok[:20], []string{tok[:20]}, testkit.Works},
		{"last half of a long value", "ends " + tok[20:], []string{tok[20:]}, testkit.Works},
		{"23 characters of a long value, unaligned", "piece " + tok[1:24], []string{tok[1:24]}, testkit.Works},
		{"16 characters of a long value, unaligned", "piece " + tok[3:19], []string{tok[3:19]}, testkit.Leak},
		{"15 characters of a long value", "piece " + tok[10:25], []string{tok[10:25]}, testkit.Leak},
		// Tools print secrets masked like this; under 8 characters at each
		// end is this suite's own limit for a leak, so this is wanted to stay.
		{"a long value masked to its ends", "token " + tok[:6] + "..." + tok[36:], nil, testkit.Works},

		// One character changed.
		{"one character changed in a short value", pw[:7] + "#" + pw[8:], []string{pw[8:]}, testkit.Leak},
		{"one character changed in a long value", tok[:19] + "#" + tok[20:], []string{tok[:19], tok[20:]}, testkit.Works},
		{"first character changed in a long value", "#" + tok[1:], []string{tok[1:]}, testkit.Works},

		// Reordered or spread out. No 8-character piece survives literally,
		// so the hidden string is the changed form itself. Debatable: none
		// of these is the value, but each gives it to a reader at once.
		{"reversed", identReverse(tok), []string{identReverse(tok)}, testkit.Leak},
		{"a space between all characters", spaced, []string{spaced}, testkit.Leak},
		{"one character per line", perLine, []string{perLine}, testkit.Leak},
		{"a space in the middle of a short value", pw[:8] + " " + pw[8:], []string{pw[:8], pw[8:]}, testkit.Leak},
		{"a space in the middle of a long value", tok[:20] + " " + tok[20:], []string{tok[:20], tok[20:]}, testkit.Works},
		{"a line break in the middle of a long value", tok[:20] + "\n" + tok[20:], []string{tok[:20], tok[20:]}, testkit.Works},
		{"a shell line continuation in a long value", tok[:20] + "\\\n" + tok[20:], []string{tok[:20], tok[20:]}, testkit.Works},
		{"a short value as two string literals", `"` + pw[:8] + `" + "` + pw[8:] + `"`, []string{pw[:8], pw[8:]}, testkit.Leak},

		// A is known, AB appears.
		{"a known value with more text glued on", pw + "Extra99", []string{pw}, testkit.Works},
		{"a known value with more text, under a key", "password=" + pw + "Extra99", []string{pw, "Extra99"}, testkit.Works},
		{"a long known value with more text glued on", tok + "MORE", []string{tok}, testkit.Works},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, st := identEngine(t)
			res := identRedact(t, e, c.text)
			if c.hidden == nil {
				testkit.Check(t, c.gap, res.Text == c.text, "text changed to %q", res.Text)
				return
			}
			left := identLeft(res.Text, c.hidden...)
			testkit.Check(t, c.gap, left == "", "%q is left in %q; findings %s", left, res.Text, describe(res.Findings))
			// Whatever was replaced, the bytes must come back.
			if got := identRestore(st, res.Text); got != c.text && !strings.HasPrefix(strings.TrimSpace(c.text), "{") {
				t.Errorf("restoring gives %q, want %q", got, c.text)
			}
		})
	}
}

// Which marker does a changed copy get? The rule in the code: identity is
// the exact byte string. The same bytes always get the same marker; every
// other form is a new store entry with a new marker, of the type of the
// value it was recognized from, and restores to that form's own bytes.
func TestIdentWhichMarker(t *testing.T) {
	pw, tok, _ := identValues()
	one := func(t *testing.T, e *Engine, text string) marker.Match {
		t.Helper()
		res := identRedact(t, e, text)
		ms := marker.FindAll(res.Text)
		if len(ms) != 1 {
			t.Fatalf("want one marker in %q", res.Text)
		}
		return ms[0]
	}
	t.Run("same bytes, same marker", func(t *testing.T) {
		e, _ := identEngine(t)
		a, b := one(t, e, "first "+pw), one(t, e, "x"+pw+"y")
		testkit.Check(t, testkit.Works, a.ID == b.ID && a.Type == marker.Password, "markers differ: %v %v", a, b)
	})
	// Wanted (debatable): the model can tell that two markers are one
	// value in two encodings; today nothing links them. Safer reading for
	// the round trip is what the code does: another byte string, another
	// marker, restored to exactly the bytes that were there.
	t.Run("an encoded form is another marker that restores to the encoded bytes", func(t *testing.T) {
		e, st := identEngine(t)
		raw := one(t, e, "v "+pw)
		enc := hex.EncodeToString([]byte(pw))
		h := one(t, e, "v "+enc)
		en, _ := st.Lookup(h.ID)
		testkit.Check(t, testkit.Works, h.ID != raw.ID && en.Value == enc && h.Type == marker.Password,
			"hex form: marker %v holds %q", h, en.Value)
	})
	t.Run("a piece of a long value is another marker that restores to the piece", func(t *testing.T) {
		e, st := identEngine(t)
		whole, piece := one(t, e, "v "+tok), one(t, e, "v "+tok[:20])
		en, _ := st.Lookup(piece.ID)
		testkit.Check(t, testkit.Works, piece.ID != whole.ID && en.Value == tok[:20] && piece.Type == marker.Token,
			"piece: marker %v holds %q", piece, en.Value)
	})
	// A known, AB appears glued: A's marker followed by the rest, which is
	// right when the rest isn't secret and the only thing the code can know.
	t.Run("A known, AB glued: A's marker and the rest as text", func(t *testing.T) {
		e, st := identEngine(t)
		a := one(t, e, "v "+pw)
		res := identRedact(t, e, "v "+pw+"Extra99")
		testkit.Check(t, testkit.Works, res.Text == "v "+marker.Format(marker.Password, a.ID)+"Extra99" && identRestore(st, res.Text) == "v "+pw+"Extra99",
			"got %q", res.Text)
	})
	// A known, AB appears where a rule sees AB as one value: AB is a new
	// value with one marker. A alone keeps its marker; the two markers are
	// not linked, and B alone is plain text. Restoring gives AB.
	t.Run("A known, AB under a key: one new marker for AB", func(t *testing.T) {
		e, st := identEngine(t)
		a := one(t, e, "v "+pw)
		ab := one(t, e, "password="+pw+"Extra99")
		en, _ := st.Lookup(ab.ID)
		after := one(t, e, "v "+pw)
		rest := identRedact(t, e, "the rest is Extra99")
		testkit.Check(t, testkit.Works, ab.ID != a.ID && en.Value == pw+"Extra99" && after.ID == a.ID && rest.Text == "the rest is Extra99",
			"AB marker %v holds %q; A afterwards %v; rest %q", ab, en.Value, after, rest.Text)
		// Both spellings of AB now give the one AB marker.
		glued := identRedact(t, e, "v "+pw+"Extra99")
		testkit.Check(t, testkit.Works, glued.Text == "v "+marker.Format(marker.Password, ab.ID), "glued AB afterwards: %q", glued.Text)
	})
	// AB known first, then A alone: for a short value A is just text.
	t.Run("AB known, its first 12 characters alone", func(t *testing.T) {
		e, _ := identEngine(t)
		res := identRedact(t, e, "v "+pw[:12])
		testkit.Check(t, testkit.Leak, identLeft(res.Text, pw[:12]) == "", "%q", res.Text)
	})
}

// Two known values that share a piece (A and AB, both 24 bytes or more):
// the piece stands for whichever the store's map order lists first, and
// the match grows only along that one. Wanted: one output for one input.
func TestIdentSharedPieceOrder(t *testing.T) {
	ab := testkit.Entropy(40, 2)
	a := ab[:24]
	text := "see " + ab[:30] + " end"
	seen := map[string]int{}
	leaked := false
	for range 120 {
		e, st := newEngine(t, Config{})
		st.Register(ab, marker.Token, identOrigin)
		st.Register(a, marker.Token, identOrigin)
		res := identRedact(t, e, text)
		seen[res.Text]++
		leaked = leaked || strings.Contains(res.Text, ab[24:30])
	}
	testkit.Check(t, testkit.Works, len(seen) == 1, "%d different outputs for one input: %v", len(seen), seen)
	// In one of the two orders the six characters after A stay readable.
	// Under 8 characters, so not a leak by this suite's measure.
	t.Logf("six characters of AB after A were left in some runs: %v", leaked)
}

// Short known values. The guard is minKnownLen = 6 bytes, with no word
// boundary: a value of 6 bytes or more is replaced wherever those bytes
// stand, a shorter one never again (declared values: 2 bytes, covered by
// the legacy_declared tests).
func TestIdentShortValues(t *testing.T) {
	prose := "the administrator ran the latest tests on port 12345; my secretary monkeys around with a1b2c3d"
	t.Run("the guard is four bytes", func(t *testing.T) {
		for n, want := range map[int]bool{3: false, 4: true, 5: true, 6: true} {
			e, st := newEngine(t, Config{})
			v := testkit.Entropy(n, 31)
			st.Register(v, marker.Password, identOrigin)
			res := identRedact(t, e, "again: "+v)
			testkit.Check(t, testkit.Works, (testkit.Markers(res.Text) == 1) == want, "%d bytes: %q", n, res.Text)
		}
	})
	// A word of the list (words.go) and a short number: the value is
	// redacted where a rule finds it, the prose is left alone, and the
	// bare value passes later. "admin" as a password is a secret, but
	// replacing every "admin" or "test" would eat the conversation and
	// the user's code: the leak is the price, and it is accepted.
	for _, v := range []string{"test", "admin", "1234", "12345", "4821"} {
		t.Run("matched nowhere else: "+v, func(t *testing.T) {
			e, st := newEngine(t, Config{})
			res := identRedact(t, e, "DB_PASSWORD="+v+"\n"+prose)
			_, registered := st.Lookup(marker.FindAll(res.Text + marker.Format("x", strings.Repeat("0", 32)))[0].ID)
			testkit.Check(t, testkit.Works, registered && strings.HasSuffix(res.Text, "\n"+prose), "registered %v: %q", registered, res.Text)
			again := identRedact(t, e, "then log in with "+v+" as before")
			testkit.Check(t, testkit.Leak, !strings.Contains(again.Text, " "+v+" "), "the bare value passes: %q", again.Text)
		})
	}
	// Six bytes and more: ordinary words that contain the value lose that
	// part. Wanted: a value counts only as a whole word. A word of the
	// list is not matched at all.
	for _, c := range []struct {
		v, word string
		gap     testkit.Gap
	}{
		{"monkey", "monkeys", testkit.FalsePositive}, {"secret", "secretary", testkit.Works},
		{"a1b2c3", "a1b2c3d", testkit.FalsePositive}, {"latest", "latest", testkit.FalsePositive},
		// Four and five bytes are matched as whole tokens.
		{"a1b2", "a1b2c3d", testkit.Works}, {"monk", "monkeys", testkit.Works}, {"tests", "tests", testkit.Works},
	} {
		t.Run("over the guard: "+c.v, func(t *testing.T) {
			e, st := newEngine(t, Config{})
			st.Register(c.v, marker.Password, identOrigin)
			res := identRedact(t, e, prose)
			testkit.Check(t, c.gap, strings.Contains(res.Text, c.word), "%q was eaten: %q", c.word, res.Text)
			testkit.Check(t, testkit.Works, identRestore(st, res.Text) == prose, "restoring gives %q", identRestore(st, res.Text))
		})
	}
	// How such a value gets in: a rule finds it once under a key.
	t.Run("a six-letter word becomes known through a key", func(t *testing.T) {
		e, _ := newEngine(t, Config{})
		res := identRedact(t, e, "DB_PASSWORD=monkey\n"+prose)
		testkit.Check(t, testkit.FalsePositive, strings.Contains(res.Text, "monkeys"), "%q", res.Text)
	})
	// A four-letter word that is on no list is matched as a word from
	// then on: the cost of the four-character rule.
	t.Run("a four-letter word becomes known through a key", func(t *testing.T) {
		e, _ := newEngine(t, Config{})
		res := identRedact(t, e, "DB_PASSWORD=port\n"+prose)
		testkit.Check(t, testkit.FalsePositive, strings.Contains(res.Text, "on port 12345"), "%q", res.Text)
	})
}

// A multi-line value seen again with other line wrapping. The key is known
// as one byte string with its line breaks; other wrapping is caught only
// where an aligned 16-byte piece still lies within one line.
func TestIdentRewrappedKey(t *testing.T) {
	lines := []string{testkit.Entropy(64, 4), testkit.Entropy(64, 5), testkit.Entropy(40, 6)}
	body := strings.Join(lines, "\n")
	flat := strings.Join(lines, "")
	key := testkit.PrivateKey("RSA", body)
	wrap := func(n int) string {
		var parts []string
		for i := 0; i < len(flat); i += n {
			parts = append(parts, flat[i:min(len(flat), i+n)])
		}
		return strings.Join(parts, "\n")
	}
	cases := []struct {
		name string
		text string
		gap  testkit.Gap
	}{
		{"the same block again", "again:\n" + key + "\n", testkit.Works},
		{"the body without its armor", "body:\n" + body + "\n", testkit.Works},
		{"one line of the body", "line 2: " + lines[1], testkit.Works},
		{"CRLF line ends", strings.ReplaceAll(key, "\n", "\r\n"), testkit.Works},
		{"indented", "    " + strings.ReplaceAll(key, "\n", "\n    "), testkit.Works},
		{`line breaks written as \n`, strings.ReplaceAll(key, "\n", `\n`), testkit.Works},
		{"the body in a quoted YAML string", `key: "` + strings.ReplaceAll(body, "\n", `\n`) + `"`, testkit.Works},
		{"the body on one line", "flat: " + flat, testkit.Works},
		{"the body wrapped at 76", "w76:\n" + wrap(76), testkit.Works},
		{"the body wrapped at 60", "w60:\n" + wrap(60), testkit.Works},
		{"the body wrapped at 20", "w20:\n" + wrap(20), testkit.Works},
		{"the body wrapped at 12", "w12:\n" + wrap(12), testkit.Leak},
		{"base64 of the block", base64.StdEncoding.EncodeToString([]byte(key)), testkit.Works},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, st := newEngine(t, Config{})
			first := identRedact(t, e, "key:\n"+key+"\n")
			if testkit.Markers(first.Text) != 1 {
				t.Fatalf("the key wasn't redacted at first sight: %q", first.Text)
			}
			res := identRedact(t, e, c.text)
			left := identLeft(res.Text, lines...)
			testkit.Check(t, c.gap, left == "", "%q is left in %q", left, res.Text)
			if got := identRestore(st, res.Text); got != c.text {
				t.Errorf("restoring gives %q, want %q", got, c.text)
			}
		})
	}
	// Wrapped at 12 no line holds a 16-byte piece: nothing at all is found.
	t.Run("wrapped at 12 nothing is found", func(t *testing.T) {
		e, _ := newEngine(t, Config{})
		identRedact(t, e, key)
		res := identRedact(t, e, wrap(12))
		testkit.Check(t, testkit.Leak, testkit.Markers(res.Text) > 0, "the whole key body passes unchanged")
	})
}

// A known value split over two chunks.
func TestIdentSplitOverChunks(t *testing.T) {
	pw, tok, _ := identValues()
	for name, v := range map[string]string{"short value": pw, "long value": tok} {
		// One stream: the hold-back window joins the halves again.
		t.Run(name+", one stream, every cut", func(t *testing.T) {
			bad := 0
			for cut := 1; cut < len(v); cut++ {
				e, st := identEngine(t)
				s := e.NewTextStream(ProfileDefault, identOrigin)
				a, _ := s.Write("the value is " + v[:cut])
				b, _ := s.Write(v[cut:] + " ok")
				c, _ := s.Close()
				out := a + b + c
				if identLeft(out, v) != "" || identRestore(st, out) != "the value is "+v+" ok" || testkit.Markers(out) != 1 {
					bad++
				}
			}
			testkit.Check(t, testkit.Works, bad == 0, "%d cuts leak or don't restore", bad)
		})
		// RedactAfter with the first half already sent: only the second
		// half can still be replaced, and it is.
		t.Run(name+", first half already sent", func(t *testing.T) {
			e, _ := identEngine(t)
			h := len(v) / 2
			res, err := e.RedactAfter("the value is "+v[:h], v[h:]+" ok", ProfileDefault, identOrigin)
			if err != nil {
				t.Fatal(err)
			}
			testkit.Check(t, testkit.Works, identLeft(res.Text, v[h:]) == "" && strings.HasSuffix(res.Text, " ok"), "%q", res.Text)
		})
	}
	// Two streams (two content blocks, or two messages): each half is
	// judged alone, so this is the "half of a value" case again. A short
	// value passes in two halves; nothing downstream can join them.
	t.Run("short value over two streams", func(t *testing.T) {
		e, _ := identEngine(t)
		out := ""
		for _, part := range []string{"x " + pw[:8], pw[8:] + " y"} {
			s := e.NewTextStream(ProfileDefault, identOrigin)
			a, _ := s.Write(part)
			b, _ := s.Close()
			out += a + b + "|"
		}
		testkit.Check(t, testkit.Leak, identLeft(out, pw) == "", "%q", out)
	})
	t.Run("long value over two streams", func(t *testing.T) {
		e, _ := identEngine(t)
		out := ""
		for _, part := range []string{"x " + tok[:20], tok[20:] + " y"} {
			s := e.NewTextStream(ProfileDefault, identOrigin)
			a, _ := s.Write(part)
			b, _ := s.Close()
			out += a + b + "|"
		}
		testkit.Check(t, testkit.Works, identLeft(out, tok) == "", "%q", out)
	})
}

// identNested returns a text that names v under a key and then, one per
// line, v wrapped in base64 once, twice, ... depth times.
func identNested(v string, depth int) (text string, levels []string) {
	lines := []string{"DB_PASSWORD=" + v}
	cur := v
	for range depth {
		cur = base64.StdEncoding.EncodeToString([]byte("u:" + cur))
		levels = append(levels, cur)
		lines = append(lines, cur)
	}
	return strings.Join(lines, "\n"), levels
}

// The re-scan loop in Redact stops after 3 passes and returns the third
// pass's text whether or not the store still changed. Each level of
// base64 around a value that is new in this text needs the level below to
// be known first, so a deep enough chain needs more passes than there are.
// Decoding looks two levels deep, so each pass gains two levels: six
// levels are found, and from seven on everything above the second level
// passes in the first call (and is found by the next call on the same text).
// Wanted: the text that leaves is a fixed point - a second call can't find
// more in it - or the call fails closed.
func TestIdentRescanPasses(t *testing.T) {
	for _, c := range []struct {
		depth int
		gap   testkit.Gap
	}{{2, testkit.Works}, {6, testkit.Works}, {7, testkit.Works}, {9, testkit.Works}} {
		t.Run(fmt.Sprintf("%d levels of base64", c.depth), func(t *testing.T) {
			e, st := newEngine(t, Config{})
			text, levels := identNested("Zq-"+testkit.Entropy(13, 11), c.depth)
			res := identRedact(t, e, text)
			var left []int
			for i, l := range levels {
				if strings.Contains(res.Text, l[:12]) {
					left = append(left, i+1)
				}
			}
			v := st.Version()
			again := identRedact(t, e, text)
			testkit.Check(t, c.gap, len(left) == 0 && again.Text == res.Text,
				"levels %v pass in the first call; a second call changes the output: %v (store version %d -> %d)",
				left, again.Text != res.Text, v, st.Version())
		})
	}
	// The value known beforehand: the chain is found in one call.
	t.Run("9 levels around an already known value", func(t *testing.T) {
		e, st := newEngine(t, Config{})
		v := "Zq-" + testkit.Entropy(13, 11)
		st.Register(v, marker.Password, identOrigin)
		text, levels := identNested(v, 9)
		res := identRedact(t, e, text)
		left := 0
		for _, l := range levels {
			if strings.Contains(res.Text, l[:12]) {
				left++
			}
		}
		testkit.Check(t, testkit.Works, left == 0, "%d of 9 levels pass in the first call", left)
	})
}
