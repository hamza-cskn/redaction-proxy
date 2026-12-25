package detect

import (
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// growWorld makes values and texts that have much in common.
type growWorld struct {
	r      *rand.Rand
	long   int      // how long values get
	blocks []string // stretches that several values hold
	vals   []string
	inner  string // stands in a document among vals and is no value yet
}

const growB64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

var growWords = []string{"$decoded", "$jwt", "JWT::decode(", "new Key(", "$publicKey", "'HS256'", "))", ";\n", " = ", ", ", "print_r(",
	"\n\n", "    ", "é", "தமிழ்", `"`, `\`, "<b>", "# ", "password", "https://", "// ", "=> "}

func (w *growWorld) chars(n int, of string) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = of[w.r.IntN(len(of))]
	}
	return string(b)
}

// words is a stretch of code or prose, which any other file has too.
func (w *growWorld) words(n int) string {
	var b strings.Builder
	for b.Len() < n {
		b.WriteString(growWords[w.r.IntN(len(growWords))])
	}
	return b.String()
}

// known is a value registered before, if there is one.
func (w *growWorld) known() string {
	if len(w.vals) == 0 {
		return w.blocks[w.r.IntN(len(w.blocks))]
	}
	return w.vals[w.r.IntN(len(w.vals))]
}

func (w *growWorld) part(s string, n int) string {
	i := w.r.IntN(len(s))
	return s[i:min(len(s), i+n)]
}

func (w *growWorld) value() string {
	r := w.r
	n := 16 + int(float64(w.long)*math.Pow(r.Float64(), 3))
	if in := w.inner; in != "" && r.IntN(3) == 0 {
		w.inner = ""
		return in
	}
	switch r.IntN(18) {
	case 0: // the same few bytes again and again
		return w.chars(n, "abc"[r.IntN(2):])
	case 1: // a part of another
		return w.part(w.known(), 4+r.IntN(n))
	case 2: // holds another
		return w.chars(r.IntN(20), growB64) + w.known() + w.chars(r.IntN(20), growB64)
	case 3: // the end of one and the start of another
		a, b := w.known(), w.known()
		return a[r.IntN(len(a)):] + b[:1+r.IntN(len(b))]
	case 4, 5: // what several have, at another place, and some of them as long as others
		b, i := w.blocks[r.IntN(len(w.blocks))], r.IntN(21)
		return w.chars(i, growB64) + b[len(b)/3*r.IntN(3):] + w.chars(20-i, growB64)
	case 6: // a key: lines, maybe with the same before each
		before := []string{"", "  ", "key.pem:12: ", "// "}[r.IntN(4)]
		var b strings.Builder
		for b.Len() < n {
			b.WriteString("\n" + before + w.chars(64, growB64))
		}
		return testkit.PrivateKey("RSA", b.String()[1:])
	case 7, 8:
		return w.words(n)
	case 9, 14: // a JSON document, with a known value in it or one that will be
		in := w.known()
		if r.IntN(3) > 0 {
			in = w.chars(12, growB64)
			w.inner = in
		}
		return `{"user":"app","password":"` + jsonEscape(in, false) + `","n":"` + w.chars(20, growB64) + `"}`
	case 10, 15: // short: matched as a token, if at all
		return w.chars(2+r.IntN(5), growB64)
	case 11:
		return testkit.JWT(`{"alg":"HS256"}`, `{"sub":"`+w.chars(5, growB64)+`"}`, w.chars(43, growB64[:62]))
	case 12:
		return b64("deploy:" + w.chars(20, growB64))
	case 13:
		return "user" + fmt.Sprint(r.IntN(50)) + "@example.org"
	}
	return w.chars(n, growB64)
}

// text holds values whole, in part, encoded and run into each other. One in
// four is a JSON document, which is redacted string by string: what one
// string teaches is known in the next.
func (w *growWorld) text() string {
	r := w.r
	document := r.IntN(4) == 0
	var b strings.Builder
	for size := 100 + r.IntN(2*w.long+400); b.Len() < size; {
		v := w.known()
		switch r.IntN(9) {
		case 0, 1, 2:
			v = w.part(v, 10+r.IntN(60))
		case 3:
			if f := encodedForms(v); len(f) > 0 {
				v = f[r.IntN(len(f))]
			}
		case 4:
			v = b64(w.chars(r.IntN(4), growB64) + v + w.chars(r.IntN(4), growB64))
			v = v[r.IntN(1+len(v)/4):]
		case 5:
			v = w.words(20 + r.IntN(60))
		case 6:
			v = w.chars(1+r.IntN(40), growB64)
		}
		if document {
			fmt.Fprintf(&b, `,"%s":"%s"`, []string{"password", "note", "token"}[r.IntN(3)], jsonEscape(v, r.IntN(2) == 0))
			continue
		}
		b.WriteString([]string{"", "", " ", "\n", "x", `"`, "é", "_"}[r.IntN(8)] + v)
	}
	if document {
		return "{" + b.String()[1:] + "}"
	}
	return b.String()
}

// growRound lets a dictionary grow by what files teach and by what is found
// in their text, and compares its matcher with a plain search after each
// step. A second dictionary goes the same way with a matcher built of all
// values for every pass over a text. It returns how many of the matchers
// compared had grown.
func growRound(t *testing.T, seed uint64) (grown int) {
	r := rand.New(rand.NewPCG(seed, 1))
	w := &growWorld{r: r, long: []int{30, 300, 30, 300, 30, 300, 30, 3000}[seed%8]}
	for range 3 {
		w.blocks = append(w.blocks, w.chars(40+r.IntN(w.long), growB64), w.words(40+r.IntN(w.long)))
	}
	open := engines(t)
	e, anew := open(), open()
	both := func(do func(e *Engine) error) {
		for _, e := range []*Engine{e, anew} {
			if err := do(e); err != nil {
				t.Fatal(err)
			}
		}
	}
	types := []marker.Type{marker.Password, marker.Token, marker.APIKey, marker.Email, marker.IP, marker.Hostname, marker.JWT, marker.PrivateKey, marker.Certificate}
	file := store.Origin{Source: store.SourceFile}
	words := r.IntN(4) == 3 // the first values are words only, matched nowhere
	for step := range 16 {
		text := w.text()
		switch n := r.IntN(12); {
		case n == 0: // no secret after all
			en, known := e.store.Find(w.known())
			both(func(e *Engine) error {
				if !known {
					return nil // taken out before
				}
				return e.store.Exempt(en.ID)
			})
		case n < 5 && len(w.vals) > 0: // declared later, or matched where it was not
			v, typ, o := w.known(), marker.Token, file
			if n < 3 {
				typ, o.Source = marker.Declared, store.SourceUser
			}
			both(func(e *Engine) error { _, err := e.store.Register(v, typ, o); return err })
		case n < 8: // a file is redacted: a piece in it is a value from then on
			res, err := e.Redact(text, ProfileDefault, file)
			if err != nil {
				t.Fatal(err)
			}
			want := redactAnew(t, anew, text, file)
			if res.Text != want || !slices.Equal(dictionary(e.store), dictionary(anew.store)) {
				t.Fatalf("step %d: %q\nbecomes %q\nwant    %q\nor teaches something else", step, text, res.Text, want)
			}
		default: // several values between two scans
			for range 1 + r.IntN(3) {
				v, typ, o := w.value(), types[r.IntN(len(types))], file
				o.Unmatched = r.IntN(6) == 0 || words && len(w.vals) < 6
				both(func(e *Engine) error { _, err := e.store.Register(v, typ, o); return err })
				w.vals = append(w.vals, v)
			}
		}
		k, plain := e.knownValues(), newPlainMatcher(e.store.Entries())
		if k.more != nil {
			grown++
		}
		for _, s := range []string{text, w.text()} {
			want := plain.find(s)
			if got := foundBy(k, s); !slices.Equal(got, want) {
				i := 0
				for i < min(len(got), len(want)) && got[i] == want[i] {
					i++
				}
				t.Fatalf("step %d, match %d in %q:\ngot  %+v\nwant %+v", step, i, s, got[i:min(i+2, len(got))], want[i:min(i+2, len(want))])
			}
			if err := streamedAs(k, plain, s, want, r); err != nil {
				t.Fatalf("step %d, %q as a stream: %v", step, s, err)
			}
		}
	}
	return grown
}

// redactAnew is Engine.Redact with a matcher built of all values for each
// pass.
func redactAnew(t *testing.T, e *Engine, text string, o store.Origin) string {
	t.Helper()
	for i := 0; ; i++ {
		v := e.store.Version()
		e.known = nil
		res, err := e.redactOnce(text, ProfileDefault, o, nil)
		if err != nil {
			t.Fatal(err)
		}
		if e.store.Version() == v || i == 2 {
			return res.Text
		}
	}
}

func dictionary(st *store.Store) []string {
	var out []string
	for _, en := range st.Entries() {
		out = append(out, fmt.Sprintf("%s %q %v %v", en.Type, en.Value, en.Unmatched, en.Declared))
	}
	slices.Sort(out)
	return out
}

func foundBy(k *knownSet, text string) []knownAt {
	var out []knownAt
	k.each(text, func(en *store.Entry, p knownPat, end int) {
		out = append(out, knownAt{en.ID, en.Value, p.kind, p.off, p.n, end, p.token})
	})
	return out
}

// streamedAs feeds s, in which want is found, to a scanner in chunks. It has
// to report the first value at the byte that decides on it, and to hold back
// what may be the start of one.
func streamedAs(k *knownSet, plain *plainMatcher, s string, want []knownAt, r *rand.Rand) error {
	first, at := knownAt{end: len(s) + 1}, len(s)+2
	for _, h := range want {
		last := h.end
		if h.token {
			last++ // the byte after it says whether it is one
		}
		if last < at {
			first, at = h, last
		}
	}
	sc := &KnownScanner{k: k}
	for i := 0; i < len(s); {
		n := min(len(s), i+1+r.IntN(200))
		hit := sc.Write([]byte(s[i:n]))
		i = n
		if found := hit != nil; found != (at <= i) || found && hit.ID != first.id {
			return fmt.Errorf("after %d bytes: %+v, want %+v", i, hit, first)
		} else if found {
			return nil
		}
		if held := plain.started(s[:i]); sc.Safe() != int64(i-held) {
			return fmt.Errorf("after %d bytes: %d are safe, want %d", i, sc.Safe(), i-held)
		}
	}
	if hit := sc.End(); hit != nil != (first.end <= len(s)) || hit != nil && hit.ID != first.id {
		return fmt.Errorf("at the end: %+v, want %+v", hit, first)
	}
	return nil
}

// Whatever was learned in whatever order, the matcher finds what a plain
// search for every value finds, in the same order: values of a few bytes or
// a few thousand that share stretches, hold each other or run into each
// other, their encodings and their pieces, JSON documents, a value matched
// only later, one declared later, one taken out. GROW_SEEDS=20000 (with
// -timeout 0) tries that many dictionaries.
func TestGrownMatcherIsAPlainSearch(t *testing.T) {
	seeds, grown := 24, 0
	if n, err := strconv.Atoi(os.Getenv("GROW_SEEDS")); err == nil {
		seeds = n
	}
	for seed := range seeds {
		t.Run(fmt.Sprint(seed), func(t *testing.T) { grown += growRound(t, uint64(seed)) })
	}
	if grown < 4*seeds {
		t.Fatalf("only %d of the matchers compared had grown", grown)
	}
}
