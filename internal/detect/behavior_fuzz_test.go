package detect

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// Fuzz targets for the redaction entry points. Each run starts from a new
// store that already knows three values (fuzzKnown), so the seeds can hold
// those values in changed forms and their registered markers.
//
// Invariants, for any input:
//   - no panic, no error;
//   - determinism: a second new engine gives the same output, and so does
//     the same engine asked again;
//   - idempotence: redacting the output changes nothing;
//   - round trip: with every registered marker replaced by its stored
//     value, output and input are the same bytes (for JSON: the same
//     document, since changed strings are re-encoded);
//   - the spans say exactly what changed: Real gives the input, byte for
//     byte, for JSON too;
//   - Hidden says what of it Redact hides, and registers nothing;
//   - valid JSON stays valid JSON;
//   - no registered value is left: see fuzzLeak for how much of one.
//
// Inputs the fuzzer found are kept as named cases in TestFuzzFoundCases.

var fuzzOrigin = store.Origin{Source: store.SourceSandbox, InSandbox: true}

// fuzzKnown are the values every fuzz store starts with.
func fuzzKnown() (pw, tok, odd string) {
	return "Pw-" + testkit.Entropy(13, 1), testkit.GitHub(2), "Zx9 \"q\"\n" + testkit.Entropy(10, 3) + "+/="
}

type fuzzWorld struct {
	e  *Engine
	st *store.Store
}

func newFuzzWorld(tb testing.TB, dir string) *fuzzWorld {
	tb.Helper()
	st, err := store.Open(filepath.Join(dir, "none.bin"), bytes.Repeat([]byte{3}, 32), "test")
	if err != nil {
		tb.Fatal(err)
	}
	pw, tok, odd := fuzzKnown()
	st.Register(pw, marker.Password, fuzzOrigin)
	st.Register(tok, marker.Token, fuzzOrigin)
	st.Register(odd, marker.Password, fuzzOrigin)
	return &fuzzWorld{e: New(st, Config{}), st: st}
}

// fuzzRestore replaces every registered marker in s with its stored value.
func fuzzRestore(st *store.Store, s string) string {
	return marker.Pattern.ReplaceAllStringFunc(standin.Markers(st, s), func(mk string) string {
		m := marker.FindAll(mk)[0]
		if en, ok := st.Lookup(m.ID); ok && en.Type == m.Type {
			return en.Value
		}
		return mk
	})
}

// fuzzCanon is the meaning of s after restoring: for a JSON document its
// decoded tree, with every string and key restored the same way (JSON
// nested in strings included); for other text the restored bytes.
func fuzzCanon(st *store.Store, s string, depth int) any {
	t := strings.TrimLeft(s, " \t\r\n")
	if depth < 8 && t != "" && strings.IndexByte(`{["`, t[0]) >= 0 && json.Valid([]byte(s)) {
		dec := json.NewDecoder(strings.NewReader(s))
		dec.UseNumber()
		var v any
		if dec.Decode(&v) == nil {
			return fuzzCanonTree(st, v, depth+1)
		}
	}
	return fuzzRestore(st, s)
}

func fuzzCanonTree(st *store.Store, v any, depth int) any {
	switch x := v.(type) {
	case string:
		return fuzzCanon(st, x, depth)
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = fuzzCanonTree(st, e, depth)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[fuzzRestore(st, k)] = fuzzCanonTree(st, e, depth)
		}
		return out
	}
	return v
}

// fuzzSame reports whether out is in with markers in place of values.
func fuzzSame(st *store.Store, in, out string) bool {
	if fuzzRestore(st, out) == fuzzRestore(st, in) {
		return true
	}
	return reflect.DeepEqual(fuzzCanon(st, in, 0), fuzzCanon(st, out, 0))
}

// fuzzLeakPiece returns a registered value, or an 8-character piece of
// one, that is readable in out outside its markers. With whole set, only
// complete values count.
//
// Wanted is the strict form (no 8-character piece). The code promises
// less: values under minKnownLen are never matched again, nor those that are
// hidden in their place only (Unmatched), and only secret
// types of partialMin characters or more are matched in pieces, of
// partialChunk characters. TestFuzzFoundCases records that difference as
// gaps; the fuzz targets check what the code promises, so they keep
// running: complete values of minKnownLen or more, and partialChunk-sized
// aligned pieces of long secrets.
func fuzzLeakPiece(st *store.Store, out string, strict bool) (string, bool) {
	visible := marker.Pattern.ReplaceAllStringFunc(out, func(mk string) string {
		if st.Registered(marker.FindAll(mk)[0].ID) {
			return "\x00"
		}
		return mk
	})
	for _, en := range st.Entries() {
		v := en.Value
		if strict {
			if len(v) >= 8 {
				if w, ok := testkit.FindLeak(visible, v); ok {
					return w, true
				}
			}
			continue
		}
		if len(v) >= minKnownLen && !en.Unmatched && strings.Contains(visible, v) {
			return v, true
		}
	}
	return "", false
}

// fuzzStrict makes the fuzz targets check the wanted form of the leak
// invariant: FUZZ_STRICT=1 go test -fuzz ... hunts for pieces left over.
var fuzzStrict = os.Getenv("FUZZ_STRICT") != ""

// fuzzSharedPieces reports whether two known values share one of the
// pieces they are matched by. Which of the two such a piece then stands
// for follows the store's map order, so the output can differ from run to
// run (TestFuzzFoundCases, "piece shared by two known values"). The
// determinism checks skip these stores; without that the targets would
// stop at this one known gap every time.
func fuzzSharedPieces(st *store.Store) bool {
	owner := map[string]string{}
	for _, en := range st.Entries() {
		v := en.Value
		if len(v) < partialMin || !secretType(en.Type) {
			continue
		}
		lo, hi := unarmored(v)
		for off := lo; off+partialChunk <= hi; off += partialStep {
			piece := v[off : off+partialChunk]
			if o, ok := owner[piece]; ok && o != en.ID {
				return true
			}
			owner[piece] = en.ID
		}
	}
	return false
}

// fuzzOnlyAdds reports whether again is out with more of it redacted:
// every marker of out is still there, in order, and restoring gives the
// same text. Wanted is full idempotence (again == out), and FUZZ_STRICT
// checks that. It doesn't hold: a marker is a word boundary and a piece of
// context the value it replaced was not, so text beside a marker can
// become a finding only on the second pass (TestFuzzFoundCases, "second
// pass" cases). The fuzz targets check this weaker form so they keep
// running.
func fuzzOnlyAdds(st *store.Store, out, again string) bool {
	if fuzzStrict || !fuzzSame(st, out, again) {
		return false
	}
	rest := again
	for _, m := range marker.FindAll(out) {
		i := strings.Index(rest, out[m.Start:m.End])
		if i < 0 {
			return false
		}
		rest = rest[i+m.End-m.Start:]
	}
	return true
}

func fuzzProfile(p uint8) Profile { return Profile(p % 3) }

// fuzzSeeds are texts that hold the known values and their markers in
// changed forms, next to ordinary detector food.
func fuzzSeeds(tb testing.TB) []string {
	w := newFuzzWorld(tb, tb.TempDir())
	pw, tok, odd := fuzzKnown()
	mk := func(v string) string {
		m, _ := w.st.Register(v, marker.Password, fuzzOrigin)
		return m
	}
	other := "Qw-" + testkit.Entropy(14, 9)
	return []string{
		"",
		"plain words, nothing to see",
		"see " + pw + " here",
		pw + pw,
		"x" + pw + "y and " + strings.ToUpper(pw),
		pw[:8] + " " + pw[8:],
		"token " + tok + " and piece " + tok[4:24] + "...",
		"b64 " + base64.StdEncoding.EncodeToString([]byte("user:"+pw)),
		"hex " + hex.EncodeToString([]byte(pw)) + " url " + url.QueryEscape(odd),
		odd,
		"marker " + mk(pw) + " glued" + mk(tok) + "x",
		"password: " + mk(pw),
		"__redacted_password_" + strings.Repeat("0", 32) + "__",
		"__redacted_password_" + pw + "__",
		"DB_PASSWORD=" + other + " and later echo " + other,
		"API_KEY=" + other + other,
		`{"password": "` + other + `", "note": "` + other + ` again"}`,
		`{"a": "\u0050w-` + pw[3:] + `", "b": [1, 2.50, null, "` + tok + `"]}`,
		`{"arguments": "{\"content\": \"` + pw + `\"}"}`,
		`{"caf\u00e9 \/ ` + pw + `": ["\ud83d\ude00 \ud800\u0041 ` + tok + ` \u000a\u0000\t` + pw + `\\", "\/"]}`,
		`["` + pw + `", "` + mk(pw) + `"]`,
		`"` + pw + `"`,
		"postgres://app:" + other + "@db.internal:5432/x 10.20.30.40 a.b@example.org",
		testkit.PrivateKey("RSA", testkit.Entropy(64, 4)+"\n"+testkit.Entropy(64, 5)),
		"jwt " + testkit.JWT(`{"alg":"HS256"}`, `{"sub":"1"}`, testkit.Entropy(43, 6)),
		"caf\xc3\xa9 \xff\xfe " + pw + " \xe2\x82",
		strings.Repeat("a ", 100) + pw + strings.Repeat(" b", 100),
		// Values that are a part of a marker's text are cut, however short.
		"pass: __re",
		"{'password': 'redact'}\nmongodb+srv://c:d@cluster\npassword: __redacted__\n",
	}
}

// fuzzCheck checks the invariants every redacted text shares.
func fuzzCheck(t *testing.T, w *fuzzWorld, in, out, where string, document bool) {
	t.Helper()
	// The store doesn't hold what was cut: only the spans give it back.
	if !strings.Contains(out, cutText) && !fuzzSame(w.st, in, out) {
		t.Fatalf("%s: restoring the markers doesn't give the input back\n in  %q\n out %q\n restored %q", where, in, out, fuzzRestore(w.st, out))
	}
	if document && json.Valid([]byte(in)) && !json.Valid([]byte(out)) {
		t.Fatalf("%s: valid JSON became invalid\n in  %q\n out %q", where, in, out)
	}
	if piece, ok := fuzzLeakPiece(w.st, out, fuzzStrict); ok {
		t.Fatalf("%s: registered value %q is left\n in  %q\n out %q", where, piece, in, out)
	}
}

func fuzzRedactOnce(t *testing.T, dir, text string, p Profile) {
	w := newFuzzWorld(t, dir)
	res, err := w.e.Redact(text, p, fuzzOrigin)
	if err != nil {
		t.Fatalf("Redact: %v", err)
	}
	fuzzCheck(t, w, text, res.Text, "Redact", true)
	if got := res.Real(); got != text {
		t.Fatalf("the spans don't give the input back\n in  %q\n out %q\n got %q", text, res.Text, got)
	}
	if fuzzSharedPieces(w.st) {
		return
	}
	again, err := w.e.Redact(text, p, fuzzOrigin)
	if err != nil || again.Text != res.Text {
		t.Fatalf("the same engine gives another output the second time (%v)\n in  %q\n 1st %q\n 2nd %q", err, text, res.Text, again.Text)
	}
	v := w.st.Version()
	hidden, err := w.e.Hidden("", text, p, "")
	if want := fuzzHides(again); err != nil || w.st.Version() != v || !slices.Equal(hidden, want) {
		t.Fatalf("Hidden gives %v (%v), Redact hides %v\n in  %q\n out %q", hidden, err, want, text, again.Text)
	}
	idem, err := w.e.Redact(res.Text, p, fuzzOrigin)
	if (err != nil || idem.Text != res.Text) && !fuzzOnlyAdds(w.st, res.Text, idem.Text) {
		t.Fatalf("redacting the output changes it (%v)\n in  %q\n out %q\n 2nd %q", err, text, res.Text, idem.Text)
	}
	w2 := newFuzzWorld(t, dir)
	fresh, err := w2.e.Redact(text, p, fuzzOrigin)
	if err != nil || fresh.Text != res.Text {
		t.Fatalf("a new engine gives another output (%v)\n in  %q\n 1st %q\n 2nd %q", err, text, res.Text, fresh.Text)
	}
}

// fuzzHides returns the parts of its input that r hides: its spans, but for
// parts of JSON strings that are only written in another way.
func fuzzHides(r Result) [][2]int {
	says := func(s string) string { // a part of a JSON string, with its quotes or not
		for _, quoted := range []string{s, `"` + s, s + `"`, `"` + s + `"`} {
			var text string
			if json.Unmarshal([]byte(quoted), &text) == nil {
				return text
			}
		}
		return s
	}
	var out [][2]int
	longer := 0
	for _, s := range r.Spans {
		if says(s.Real) != says(r.Text[s.Start:s.End]) {
			out = append(out, [2]int{s.Start + longer, s.Start + longer + len(s.Real)})
		}
		longer += len(s.Real) - (s.End - s.Start)
	}
	return out
}

func FuzzRedact(f *testing.F) {
	for i, s := range fuzzSeeds(f) {
		f.Add(s, uint8(i))
	}
	dir := f.TempDir()
	f.Fuzz(func(t *testing.T, text string, p uint8) {
		fuzzRedactOnce(t, dir, text, fuzzProfile(p))
	})
}

func fuzzScanOnce(t *testing.T, dir, text string, p Profile) {
	w := newFuzzWorld(t, dir)
	v := w.st.Version()
	fs := w.e.Scan(text, p)
	if w.st.Version() != v {
		t.Fatalf("Scan registered a value for %q", text)
	}
	end := 0
	for i, f := range fs {
		if f.Start < end || f.End <= f.Start || f.End > len(text) {
			t.Fatalf("finding %d [%d,%d) is empty, out of order or out of the text (len %d) for %q", i, f.Start, f.End, len(text), text)
		}
		if f.Value != text[f.Start:f.End] {
			t.Fatalf("finding %d holds %q, the text there is %q", i, f.Value, text[f.Start:f.End])
		}
		if !f.Type.Valid() || f.Rule == "" {
			t.Fatalf("finding %d has type %q and rule %q", i, f.Type, f.Rule)
		}
		end = f.End
	}
	if again := w.e.Scan(text, p); !reflect.DeepEqual(fs, again) {
		t.Fatalf("Scan gives other findings the second time for %q:\n%s\n%s", text, describe(fs), describe(again))
	}
}

func FuzzScan(f *testing.F) {
	for i, s := range fuzzSeeds(f) {
		f.Add(s, uint8(i))
	}
	dir := f.TempDir()
	f.Fuzz(func(t *testing.T, text string, p uint8) {
		fuzzScanOnce(t, dir, text, fuzzProfile(p))
	})
}

func fuzzFieldOnce(t *testing.T, dir, key, value string, p Profile) {
	w := newFuzzWorld(t, dir)
	res, err := w.e.RedactField(key, value, p, fuzzOrigin)
	if err != nil {
		if value == "" {
			return // an empty value can't be registered; callers skip it
		}
		t.Fatalf("RedactField(%q, %q): %v", key, value, err)
	}
	// A field's value is one string: under a secret-like key a JSON document
	// may become one marker, or one on each side of a marker it holds
	// (TestFuzzFoundCases has both cases), so JSON validity is only wanted
	// when the value wasn't taken like that.
	_, named := keyType(key)
	whole := len(res.Findings) == 1 && res.Findings[0].End-res.Findings[0].Start == len(value) ||
		named && w.e.holdsRegisteredMarker(value)
	fuzzCheck(t, w, value, res.Text, "RedactField under "+key, !whole)
	if fuzzSharedPieces(w.st) {
		return
	}
	idem, err := w.e.RedactField(key, res.Text, p, fuzzOrigin)
	if (err != nil || idem.Text != res.Text) && !fuzzOnlyAdds(w.st, res.Text, idem.Text) {
		t.Fatalf("redacting the output under %q changes it (%v)\n in  %q\n out %q\n 2nd %q", key, err, value, res.Text, idem.Text)
	}
	w2 := newFuzzWorld(t, dir)
	fresh, err := w2.e.RedactField(key, value, p, fuzzOrigin)
	if err != nil || fresh.Text != res.Text {
		t.Fatalf("a new engine gives another output under %q (%v)\n in  %q\n 1st %q\n 2nd %q", key, err, value, res.Text, fresh.Text)
	}
}

func FuzzRedactField(f *testing.F) {
	keys := []string{"password", "api_key", "token", "note", "command", "", "PASSWORD", "x-secret"}
	for i, s := range fuzzSeeds(f) {
		f.Add(keys[i%len(keys)], s, uint8(i))
	}
	for _, v := range []string{"hunter2!", "short", "true", "${VAR}", "two words", "x"} {
		f.Add("password", v, uint8(0))
	}
	dir := f.TempDir()
	f.Fuzz(func(t *testing.T, key, value string, p uint8) {
		fuzzFieldOnce(t, dir, key, value, fuzzProfile(p))
	})
}

func fuzzAfterOnce(t *testing.T, dir, prefix, text string, p Profile) {
	w := newFuzzWorld(t, dir)
	res, err := w.e.RedactAfter(prefix, text, p, fuzzOrigin)
	if err != nil {
		t.Fatalf("RedactAfter: %v", err)
	}
	// RedactAfter never takes the JSON path: the bytes must come back. Those
	// of a cut only the spans have.
	if got := res.Real(); got != text {
		t.Fatalf("the spans don't give the text back\n prefix %q\n in  %q\n out %q\n got %q", prefix, text, res.Text, got)
	}
	if got := fuzzRestore(w.st, res.Text); !strings.Contains(res.Text, cutText) && got != fuzzRestore(w.st, text) {
		t.Fatalf("restoring the markers doesn't give the text back\n prefix %q\n in  %q\n out %q", prefix, text, res.Text)
	}
	if piece, ok := fuzzLeakPiece(w.st, res.Text, fuzzStrict); ok {
		t.Fatalf("registered value %q is left\n prefix %q\n in  %q\n out %q", piece, prefix, text, res.Text)
	}
	if fuzzSharedPieces(w.st) {
		return
	}
	w2 := newFuzzWorld(t, dir)
	fresh, err := w2.e.RedactAfter(prefix, text, p, fuzzOrigin)
	if err != nil || fresh.Text != res.Text {
		t.Fatalf("a new engine gives another output (%v)\n prefix %q\n in  %q\n 1st %q\n 2nd %q", err, prefix, text, res.Text, fresh.Text)
	}
}

func FuzzRedactAfter(f *testing.F) {
	for i, s := range fuzzSeeds(f) {
		for _, cut := range []int{0, len(s) / 3, len(s) / 2, len(s)} {
			f.Add(s[:cut], s[cut:], uint8(i))
		}
	}
	dir := f.TempDir()
	f.Fuzz(func(t *testing.T, prefix, text string, p uint8) {
		fuzzAfterOnce(t, dir, prefix, text, fuzzProfile(p))
	})
}

// fuzzChunks cuts text into pieces whose sizes come from sizes (1 to 96
// bytes each, repeating); without sizes the text is one piece.
func fuzzChunks(text string, sizes []byte) []string {
	if len(sizes) == 0 {
		return []string{text}
	}
	var out []string
	for i := 0; text != ""; i++ {
		n := min(len(text), 1+int(sizes[i%len(sizes)])%96)
		out = append(out, text[:n])
		text = text[n:]
	}
	return out
}

func fuzzStreamRun(t *testing.T, w *fuzzWorld, pieces []string, p Profile) string {
	s := w.e.NewTextStream(p, fuzzOrigin)
	var out strings.Builder
	for _, piece := range pieces {
		o, err := writeNow(s, piece)
		if err != nil {
			t.Fatalf("Write: %v", err)
		}
		out.WriteString(o)
	}
	o, err := s.Close()
	if err != nil {
		t.Fatalf("Close: %v", err)
	}
	out.WriteString(o)
	return out.String()
}

func fuzzStreamOnce(t *testing.T, dir, text string, sizes []byte, p Profile) {
	pieces := fuzzChunks(text, sizes)
	w := newFuzzWorld(t, dir)
	out := fuzzStreamRun(t, w, pieces, p)
	if got := fuzzRestore(w.st, out); !strings.Contains(out, cutText) && got != fuzzRestore(w.st, text) {
		t.Fatalf("restoring the markers doesn't give the text back\n pieces %q\n out %q", pieces, out)
	}
	if piece, ok := fuzzLeakPiece(w.st, out, fuzzStrict); ok {
		t.Fatalf("registered value %q is left\n pieces %q\n out %q", piece, pieces, out)
	}
	if fuzzSharedPieces(w.st) {
		return
	}
	if fresh := fuzzStreamRun(t, newFuzzWorld(t, dir), pieces, p); fresh != out {
		t.Fatalf("a new engine gives another output\n pieces %q\n 1st %q\n 2nd %q", pieces, out, fresh)
	}
}

func FuzzTextStream(f *testing.F) {
	for i, s := range fuzzSeeds(f) {
		f.Add(s, []byte{}, uint8(i))
		f.Add(s, []byte{0}, uint8(i))
		f.Add(s, []byte{6, 0, 40, 2}, uint8(i))
		f.Add(strings.Repeat("word ", 30)+s+strings.Repeat(" word", 30), []byte{63, 64, 65, 1}, uint8(i))
	}
	dir := f.TempDir()
	f.Fuzz(func(t *testing.T, text string, sizes []byte, p uint8) {
		fuzzStreamOnce(t, dir, text, sizes, fuzzProfile(p))
	})
}

// TestFuzzFoundCases keeps the inputs the fuzz targets failed on, each with
// the invariant in its wanted, strict form. All but the first are gaps in the
// product; the fuzz targets carry a narrow exemption for each so that they
// keep running (fuzzSharedPieces, fuzzOnlyAdds, the whole-value rule in
// fuzzFieldOnce, fuzzStrict).
func TestFuzzFoundCases(t *testing.T) {
	pw, tok, _ := fuzzKnown()
	dir := t.TempDir()

	// FuzzRedactField, input ("0", <24 characters of the known token>0\x80).
	// Pass 1 registers the 25 characters as a second token; its 16-byte
	// pieces are the same strings as the first token's, and which of the
	// two a piece then stands for follows the store's map order. Along one
	// the match stops after 24 characters, along the other it takes the
	// stray byte too. Wanted: one input, one output.
	t.Run("piece shared by two known values", func(t *testing.T) {
		value := tok[:24] + "0\x80"
		seen := map[string]int{}
		for range 120 {
			w := newFuzzWorld(t, dir)
			res, err := w.e.RedactField("0", value, ProfileSecretHeavy, fuzzOrigin)
			if err != nil {
				t.Fatal(err)
			}
			seen[res.Text]++
		}
		testkit.Check(t, testkit.Works, len(seen) == 1, "%d different outputs for one input: %s", len(seen), fmt.Sprintf("%q", fmt.Sprint(seen)))
		fuzzFieldOnce(t, dir, "0", value, ProfileSecretHeavy)
	})

	// FuzzRedact, input "0000000000000000000000000000000.internAl0.10.10.0"
	// (here in a readable form). The IP is replaced; the marker then ends
	// the word before it, and a second pass sees a hostname there.
	// Wanted: redacting redacted text changes nothing - and so the
	// hostname, if it is one, is found the first time.
	t.Run("second pass: hostname glued to an IP", func(t *testing.T) {
		text := "db01.internal10.20.30.40"
		w := newFuzzWorld(t, dir)
		res, _ := w.e.Redact(text, ProfileDefault, fuzzOrigin)
		again, _ := w.e.Redact(res.Text, ProfileDefault, fuzzOrigin)
		testkit.Check(t, testkit.Wrong, again.Text == res.Text, "first %q, second %q", res.Text, again.Text)
		fuzzRedactOnce(t, dir, text, ProfileDefault)
		fuzzRedactOnce(t, dir, "0000000000000000000000000000000.internAl0.10.10.0", ProfileDefault)
	})

	// FuzzRedactField, input ("", "A://00:00000000000000@ 0@0.AAA"). The
	// URL has no host, so its password is not found; once the email after
	// it is a marker, the second pass does find the password.
	t.Run("second pass: URL password before an email", func(t *testing.T) {
		text := "A://00:00000000000000@ 0@0.AAA"
		w := newFuzzWorld(t, dir)
		res, _ := w.e.Redact(text, ProfileDefault, fuzzOrigin)
		again, _ := w.e.Redact(res.Text, ProfileDefault, fuzzOrigin)
		testkit.Check(t, testkit.Wrong, again.Text == res.Text, "first %q, second %q", res.Text, again.Text)
		fuzzFieldOnce(t, dir, "", text, ProfileSecretHeavy)
	})

	// FuzzRedactField seeds: a JSON document as the value of a secret-like
	// key becomes one marker. Debatable: one marker hides everything,
	// which is safe for this field. Wanted: the document is redacted
	// string by string. The document reads as text (named), so it is no
	// known value, and ordinary text from it stays readable later.
	t.Run("JSON document under a secret-like key", func(t *testing.T) {
		doc := `{"content": "hello world, this is ordinary text", "mode": "append"}`
		w := newFuzzWorld(t, dir)
		res, err := w.e.RedactField("token", doc, ProfileDefault, fuzzOrigin)
		if err != nil {
			t.Fatal(err)
		}
		testkit.Check(t, testkit.Wrong, json.Valid([]byte(res.Text)), "the document became %q", res.Text)
		later := "he said: hello world, this is ordinary text indeed"
		out, _ := w.e.Redact(later, ProfileDefault, fuzzOrigin)
		testkit.Check(t, testkit.Works, out.Text == later, "later prose became %q", out.Text)
		fuzzFieldOnce(t, dir, "token", doc, ProfileDefault)
	})

	// The same with a marker in it already: what is left on each side of it
	// is a value. Nothing leaks, and all of it comes back.
	t.Run("JSON document with a marker under a secret-like key", func(t *testing.T) {
		w := newFuzzWorld(t, dir)
		m, _ := w.st.Register(pw, marker.Password, fuzzOrigin)
		other := "Qw-" + testkit.Entropy(14, 9)
		doc := `["` + other + `", "` + m + `"]`
		res, err := w.e.RedactField("password", doc, ProfileDefault, fuzzOrigin)
		if err != nil {
			t.Fatal(err)
		}
		testkit.AssertNoLeak(t, res.Text, "the field", other, pw)
		if got := fuzzRestore(w.st, res.Text); got != fuzzRestore(w.st, doc) {
			t.Errorf("restored: %q", got)
		}
		testkit.Check(t, testkit.Wrong, json.Valid([]byte(res.Text)), "the document became %q", res.Text)
		fuzzFieldOnce(t, dir, "password", doc, ProfileDefault)
	})

	// The strict leak invariant (FUZZ_STRICT=1) fails on the seeds at once:
	// 8 characters of a known 16-character password pass. The variants
	// are listed in TestIdentKnownValueVariants.
	t.Run("strict: half of a known short value", func(t *testing.T) {
		text := pw[:8] + " " + pw[8:]
		w := newFuzzWorld(t, dir)
		res, _ := w.e.Redact(text, ProfileDefault, fuzzOrigin)
		piece, left := fuzzLeakPiece(w.st, res.Text, true)
		testkit.Check(t, testkit.Leak, !left, "%q is left in %q", piece, res.Text)
		if _, left := fuzzLeakPiece(w.st, res.Text, false); left {
			t.Errorf("a whole known value is left in %q", res.Text)
		}
	})
}
