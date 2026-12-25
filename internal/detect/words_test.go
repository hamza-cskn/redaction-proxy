package detect

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// everyPath runs text through every path that matches known values and
// returns which of them found one: Redact, KnownHits, MaskKnown, the byte
// scanner and the text stream, the last two with the text cut in two at
// every place. All must agree.
func everyPath(t *testing.T, e *Engine, text string) bool {
	t.Helper()
	res, err := e.Redact(text, ProfileDefault, store.Origin{Source: store.SourceSandbox})
	if err != nil {
		t.Fatal(err)
	}
	found := res.Text != text
	if got := len(e.KnownHits(text)) > 0; got != found {
		t.Fatalf("%q: Redact found %v, KnownHits %v", text, found, got)
	}
	if masked, hits := e.MaskKnown(text); (masked != text) != found || (len(hits) > 0) != found {
		t.Fatalf("%q: Redact found %v, MaskKnown gave %q", text, found, masked)
	}
	if got := e.ScanKnown([]byte(text)) != nil; got != found {
		t.Fatalf("%q: Redact found %v, ScanKnown %v", text, found, got)
	}
	for cut := 0; cut <= len(text); cut++ {
		s := e.NewKnownScanner()
		hit := s.Write([]byte(text[:cut]))
		if hit == nil {
			hit = s.Write([]byte(text[cut:]))
		}
		if hit == nil {
			hit = s.End()
		}
		if (hit != nil) != found {
			t.Fatalf("%q cut at %d: Redact found %v, the scanner %v", text, cut, found, hit != nil)
		}
		ts := e.NewTextStream(ProfileDefault, store.Origin{Source: store.SourceResponse})
		a, err := writeNow(ts, text[:cut])
		if err != nil {
			t.Fatal(err)
		}
		b, _ := writeNow(ts, text[cut:])
		c, _ := ts.Close()
		if got := a + b + c; got != res.Text {
			t.Fatalf("%q cut at %d: the stream gave %q, Redact %q", text, cut, got, res.Text)
		}
	}
	return found
}

// A word of the list is a password where a rule finds one, the password
// of a URL, and an ordinary word everywhere else, whatever its case.
func TestListedWordHiddenInPlaceOnly(t *testing.T) {
	for _, w := range []string{"password", "secret", "Password", "SECRET", "admin", "Postgres", "changeme", "test", "xxxxxx", "123456"} {
		e, st := newEngine(t, Config{})
		res, err := e.Redact("see postgres://dbuser:"+w+"@db.example.com/app", ProfileDefault, store.Origin{Source: store.SourceResponse})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(res.Text, ":"+w+"@") || testkit.Markers(res.Text) != 1 {
			t.Errorf("%s in a URL: %q", w, res.Text)
		}
		if n := len(st.Entries()); n != 1 {
			t.Errorf("%s: %d entries", w, n)
		}
		for _, text := range []string{
			"const " + w + " = getSecret();", w, "the " + strings.ToLower(w) + " is " + strings.ToUpper(w), `{"` + w + `":"` + w + `"}`,
			hex.EncodeToString([]byte(w)), base64.StdEncoding.EncodeToString([]byte(w)), "x" + w + "y",
		} {
			if everyPath(t, e, text) {
				t.Errorf("%s is matched in %q", w, text)
			}
		}
		// The same URL again is the same marker.
		again, _ := e.Redact("postgres://dbuser:"+w+"@db.example.com/app", ProfileDefault, store.Origin{Source: store.SourceResponse})
		if !strings.Contains(res.Text, again.Text) {
			t.Errorf("%s: the URL again gave %q", w, again.Text)
		}
	}
}

// A store from before the list holds the word as a value like any other:
// it is matched no more, and its marker still stands for it.
func TestListedWordInAnOldStore(t *testing.T) {
	e, st := newEngine(t, Config{})
	for _, w := range []string{"password", "secret", "postgres", "Admin"} {
		mk, err := st.Register(w, marker.Password, store.Origin{Source: store.SourceResponse, Rule: "url-password"})
		if err != nil {
			t.Fatal(err)
		}
		if everyPath(t, e, "const "+w+" = 1; // "+strings.ToUpper(w)) {
			t.Errorf("%s of an old store is matched", w)
		}
		if en, ok := st.Lookup(marker.FindAll(mk)[0].ID); !ok || en.Value != w || Matched(en) {
			t.Errorf("%s: the marker no longer stands for it, or it is matched", w)
		}
	}
}

// What the user declared is matched wherever its bytes are, a word of the
// list and a short value too.
func TestDeclaredWordMatchedEverywhere(t *testing.T) {
	e, st := newEngine(t, Config{})
	for _, w := range []string{"secret", "admin", "a1b2", "4821"} {
		if _, err := st.Register(w, marker.Declared, store.Origin{Source: store.SourceFile, Ref: "declared"}); err != nil {
			t.Fatal(err)
		}
	}
	for _, text := range []string{"my secretary", "const secret = 1", "administrator", "xa1b2y", "148210", hex.EncodeToString([]byte("admin"))} {
		if !everyPath(t, e, text) {
			t.Errorf("a declared value is not matched in %q", text)
		}
	}
	// A value a rule registered first, declared later.
	e, st = newEngine(t, Config{})
	st.Register("secret", marker.Password, store.Origin{Source: store.SourceResponse})
	if everyPath(t, e, "my secretary") {
		t.Fatal("matched before it was declared")
	}
	st.Register("secret", marker.Declared, store.Origin{Source: store.SourceFile, Ref: "declared"})
	if !everyPath(t, e, "my secretary") {
		t.Error("not matched once declared")
	}
}

// A value of four or five characters is matched where it stands as a
// token of its own, the ends of the text included, and not inside a longer
// one: in every path, and with the text cut anywhere.
func TestShortValueIsAToken(t *testing.T) {
	for _, v := range []string{"a1b2", "zq7wk", "Kx9_", "beef", "p@5s", "ab!9", "-x7-"} {
		e, st := newEngine(t, Config{})
		if _, err := st.Register(v, marker.Password, store.Origin{Source: store.SourceFile}); err != nil {
			t.Fatal(err)
		}
		for _, text := range []string{
			v, v + " at the start", "at the end " + v, "in (" + v + ") brackets", `"` + v + `"`, "pw=" + v + ";", "a\n" + v + "\nb",
			"path/" + v + "/x", "x-" + v + "-y", "say “" + v + "” twice: " + v + ", " + v + ".", "é" + v + "é", "\x00" + v + "\x00",
		} {
			if !everyPath(t, e, text) {
				t.Errorf("%q is not matched in %q", v, text)
			}
		}
		for _, text := range []string{
			"x" + v, v + "x", "9" + v, v + "9", "_" + v, v + "_", "sha512-Zm9v" + v + "YmFy", "0f3c" + v + "77aa", "x" + v + " and " + v + "y",
			v[:len(v)-1], v[1:], strings.ToUpper(v) + strings.ToLower(v),
		} {
			if strings.ToUpper(v)+strings.ToLower(v) == text && (strings.ToUpper(v) == v || strings.ToLower(v) == v) {
				continue
			}
			if everyPath(t, e, text) {
				t.Errorf("%q is matched in %q", v, text)
			}
		}
		// The token alone is replaced.
		res, _ := e.Redact("x"+v+" ("+v+") "+v+"y", ProfileDefault, store.Origin{})
		if testkit.Markers(res.Text) != 1 || !strings.HasPrefix(res.Text, "x"+v+" (__") || !strings.HasSuffix(res.Text, "__) "+v+"y") {
			t.Errorf("%q: %q", v, res.Text)
		}
		masked, hits := e.MaskKnown("x" + v + " (" + v + ") " + v + "y")
		if masked != res.Text || len(hits) != 1 {
			t.Errorf("%q: MaskKnown gave %q", v, masked)
		}
	}
}

// Its encoded forms are long enough to be matched as they are: hex and
// base64 of four bytes are eight characters. A form as short as the value
// is a token like it.
func TestShortValueEncodedForms(t *testing.T) {
	e, st := newEngine(t, Config{})
	const v, odd = "a1b2", `k"7q`
	for _, s := range []string{v, odd} {
		st.Register(s, marker.Password, store.Origin{Source: store.SourceFile})
	}
	h, b := hex.EncodeToString([]byte(v)), base64.StdEncoding.EncodeToString([]byte(v))
	for _, text := range []string{"hex " + h, "HEX " + strings.ToUpper(h), "dump 00" + h + "ff", "b64 " + b, "blob Zm9v" + b, `json "k\"7q"`, "url k%227q"} {
		if !everyPath(t, e, text) {
			t.Errorf("not matched in %q", text)
		}
	}
	for _, text := range []string{`xk\"7qy`, h[:7], b[:5]} {
		if everyPath(t, e, text) {
			t.Errorf("matched in %q", text)
		}
	}
}

// A number of four or five digits is a port, a year, a size: it is hidden
// where a rule finds it and matched nowhere else. Six digits are matched
// as before.
func TestShortNumbersAreNotMatched(t *testing.T) {
	e, st := newEngine(t, Config{})
	for _, v := range []string{"4821", "20261", "0042"} {
		st.Register(v, marker.Password, store.Origin{Source: store.SourceFile})
		if everyPath(t, e, "port "+v+" and "+v+"0") {
			t.Errorf("%s is matched", v)
		}
	}
	st.Register("482193", marker.Password, store.Origin{Source: store.SourceFile})
	if !everyPath(t, e, "id 9482193") {
		t.Error("six digits are not matched")
	}
}

// Six characters and more are matched wherever their bytes are, as before.
func TestLongValuesMatchAsBefore(t *testing.T) {
	e, st := newEngine(t, Config{})
	st.Register("monkey", marker.Password, store.Origin{Source: store.SourceFile})
	if !everyPath(t, e, "the monkeys") || !everyPath(t, e, "xmonkeyx") {
		t.Error("a six-character value is not matched inside a word")
	}
}

// The byte scanner and the text matcher agree on any text, cut anywhere:
// random text over a small alphabet, so values and their neighbours meet
// in every way.
func TestShortValuePathsAgree(t *testing.T) {
	e, st := newEngine(t, Config{})
	values := []string{"ab1a", "b_a1b", "1ab", "aab1ab"}
	for _, v := range values {
		st.Register(v, marker.Password, store.Origin{Source: store.SourceFile})
	}
	r := rand.New(rand.NewPCG(4, 5))
	const alphabet = "ab1_ .-\n"
	hits := 0
	for range 3000 {
		var b []byte
		for range 1 + r.IntN(6) {
			if r.IntN(3) == 0 {
				b = append(b, values[r.IntN(len(values))]...)
			} else {
				b = append(b, alphabet[r.IntN(len(alphabet))])
			}
		}
		text := string(b)
		want := len(e.KnownHits(text)) > 0
		if want {
			hits++
		}
		if got := e.ScanKnown(b) != nil; got != want {
			t.Fatalf("%q: KnownHits %v, ScanKnown %v", text, want, got)
		}
		for cut := 0; cut <= len(b); cut++ {
			for cut2 := cut; cut2 <= len(b); cut2 += 3 {
				s := e.NewKnownScanner()
				var hit *KnownHit
				for _, p := range [][]byte{b[:cut], b[cut:cut2], b[cut2:]} {
					if hit == nil {
						hit = s.Write(p)
					}
				}
				if hit == nil {
					hit = s.End()
				}
				if (hit != nil) != want {
					t.Fatalf("%q cut at %d and %d: KnownHits %v, the scanner %v", text, cut, cut2, want, hit != nil)
				}
			}
		}
	}
	if hits < 100 || hits > 2900 {
		t.Fatalf("%d of 3000 texts hold a value: the test tests little", hits)
	}
}

// The scanner holds back the bytes of a token until the byte after it
// says whether it is one.
func TestScannerSafeHoldsAToken(t *testing.T) {
	e, st := newEngine(t, Config{})
	st.Register("a1b2", marker.Password, store.Origin{Source: store.SourceFile})
	s := e.NewKnownScanner()
	if hit := s.Write([]byte("xx a1b2")); hit != nil || s.Safe() > 3 {
		t.Fatalf("hit %v, safe %d", hit, s.Safe())
	}
	if hit := s.Write([]byte("c")); hit != nil || s.End() != nil {
		t.Fatal("a1b2c is no token")
	}
	s = e.NewKnownScanner()
	s.Write([]byte("xx a1b2"))
	if s.End() == nil {
		t.Fatal("the token at the end of the stream")
	}
	s = e.NewKnownScanner()
	s.Write([]byte("xx a1b2"))
	if s.Write([]byte(" ")) == nil {
		t.Fatal("the token before a space")
	}
}

// A stream that has no white space for longer than it can hold back cuts
// where it must: a short value that ends at the cut is judged with the
// byte after it.
func TestTextStreamTokenAtAForcedCut(t *testing.T) {
	e, st := newEngine(t, Config{})
	st.Register("a1b2", marker.Password, store.Origin{Source: store.SourceFile})
	for _, c := range []struct {
		next string
		want int
	}{{"c", 0}, {"-", 1}} {
		for at := range 6 { // the piece ends at each place of the value and beside it
			pad := streamPiece - streamAhead - at
			text := strings.Repeat("-", pad) + "a1b2" + c.next + strings.Repeat("z", streamAhead)
			ts := e.NewTextStream(ProfileDefault, store.Origin{Source: store.SourceResponse})
			a, _ := ts.Write(text)
			b, _ := ts.Close()
			if len(a) < pad-streamHold || testkit.Markers(a+b) != c.want {
				t.Fatalf("followed by %q, %d bytes before: %d go on, %d markers", c.next, pad, len(a), testkit.Markers(a+b))
			}
		}
	}
}

// A JSON document that holds a short known value as a token is a wrapper
// of it; one that only has its bytes inside a longer word is not.
func TestWrapperDocsShortValue(t *testing.T) {
	doc := func(pw string) store.Entry {
		return store.Entry{Value: fmt.Sprintf(`{"auths":{"registry.example.com":{"password":"%s"}}}`, pw), Type: marker.Token}
	}
	short := store.Entry{Value: "a1b2", Type: marker.Password}
	if w := wrapperDocs([]store.Entry{doc("a1b2"), short}); !w[0] {
		t.Error("the document that holds the value is no wrapper")
	}
	if w := wrapperDocs([]store.Entry{doc("xa1b2y" + testkit.Entropy(8, 3)), short}); w[0] {
		t.Error("the value's bytes inside a longer word made a wrapper")
	}
}

// The list in one place: what the key rules skip is on it, it knows no
// case, and it holds no dictionary.
func TestCommonWord(t *testing.T) {
	for w := range stopwords {
		if !CommonWord(w) {
			t.Errorf("%s", w)
		}
	}
	for _, w := range []string{"password", "PASSWORD", " Secret ", "admin", "root", "test", "guest", "default", "example", "changeme", "postgres", "mysql", "redis", "123456", "xxxx", "****", "0000", "Argon2", "pbkdf2"} {
		if !CommonWord(w) {
			t.Errorf("%s is not on the list", w)
		}
	}
	for _, w := range []string{"", "blue", "monkey", "hunter2", "password1", "Pw-12345", "a1b2", "4821", "s3cret", "argon24", "myargon2"} {
		if CommonWord(w) {
			t.Errorf("%q is on the list", w)
		}
	}
	if n := len(stopwords) + len(defaults); n > 160 {
		t.Errorf("%d words: the list is no dictionary", n)
	}
	// The key rules skip what they skipped before, and hide a default
	// password where it is a value.
	for text, want := range map[string]int{"password: 'secret'": 0, "DB_PASSWORD=admin": 1, "DB_PASSWORD=null": 0} {
		e, _ := newEngine(t, Config{})
		res, _ := e.Redact(text, ProfileDefault, store.Origin{})
		if got := testkit.Markers(res.Text); got != want {
			t.Errorf("%q: %d markers", text, got)
		}
	}
}

// A word that the sandbox put elsewhere by its marker is known as a whole word,
// however long it is. The scanner of a stream has to know what stands before the
// word: it looked at one of the word's own letters when there were more than
// eight, took the word for a piece of a longer one, and let a password through in
// a request, a streamed answer and a binary file.
func TestLongWordInAStream(t *testing.T) {
	for _, v := range []string{"sunshine", "marigolds", "Registration", strings.Repeat("marigold", 9)} {
		e, st := newEngine(t, Config{})
		if _, err := st.Register(v, marker.Password, store.Origin{Source: store.SourceFile, Unmatched: true}); err != nil {
			t.Fatal(err)
		}
		en, _ := st.Find(v)
		st.MatchEverywhere(en.ID, store.AsWord)
		for text, want := range map[string]bool{
			v: true, "x = '" + v + "'": true, "a longer text before the word " + v + " and behind": true, "a-" + v + "-b": true,
			v + "s": false, "a longer text before the word_" + v: false, "x = '" + v + "2'": false,
		} {
			if len(v) > 64 && strings.Contains(text, "_") {
				continue // what stands before so long a word is not known any more: it counts
			}
			if got := everyPath(t, e, text); got != want {
				t.Errorf("%q: known %v", text, got)
			}
		}
	}
}

// What can be a name in code, and what is hidden there as well.
func TestCodeWord(t *testing.T) {
	for v, want := range map[string]bool{
		"tiger": true, "sunshineLane": true, "cf_auth_type": true, "time.Local": true, "correct_horse_battery": true, "TigerService": true,
		"Tiger" + "2024": false, "hunter" + "2": false, "kfjqwpdl": false, "correct-horse-battery": false, "two words": false, "tiger!": false,
		testkit.Entropy(24, 9410): false,
	} {
		if CodeWord(v) != want {
			t.Errorf("%q: %v", v, !want)
		}
	}
}

// A language's own word is matched nowhere, whoever found it as a password, in a store
// from before as well. The user's own declaration holds.
func TestKeywordIsNotMatched(t *testing.T) {
	const code = "class A { import(b) { return new this.class } }"
	for _, cfg := range []Config{{}, paranoid} {
		for _, c := range []struct {
			typ    marker.Type
			o      store.Origin
			hidden bool
		}{
			{marker.Declared, store.Origin{Source: store.SourceFile, Rule: "discover"}, false},
			{marker.Password, store.Origin{Source: store.SourceFile, Rule: "secret-heavy-line"}, false},
			{marker.Declared, store.Origin{Source: store.SourceFile, Ref: "declared"}, true},
		} {
			e, st := newEngine(t, cfg)
			if _, err := st.Register("class", c.typ, c.o); err != nil {
				t.Fatal(err)
			}
			if res, err := e.RedactFile("a.js", code, ProfileDefault, fromFile); err != nil || (res.Text != code) != c.hidden {
				t.Errorf("%+v, paranoid %v: %q %v", c.o, cfg.Paranoid, res.Text, err)
			}
			if res, err := e.RedactFile("a.js", "f({password: \"class\"})", ProfileDefault, fromFile); err != nil || strings.Contains(res.Text, "class") {
				t.Errorf("%+v, paranoid %v: the password shows: %q %v", c.o, cfg.Paranoid, res.Text, err)
			}
		}
	}
}
