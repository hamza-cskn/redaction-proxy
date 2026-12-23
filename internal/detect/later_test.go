package detect

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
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

// Wherever Redact finds a known value, Later finds one learned since: with
// what the value was looked for before, or a text without it, it doesn't.
func TestLaterLooksWhereRedactDoes(t *testing.T) {
	pw, short := testkit.Entropy(20, 71)+`"`+testkit.Entropy(20, 72), testkit.Entropy(4, 73)
	line := "the account of the shop: " + pw + "\n"
	std := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	each := func(format, s string) (out string) {
		for _, c := range []byte(s) {
			out += fmt.Sprintf(format, c)
		}
		return out
	}
	folded := std(strings.Repeat("the shop is open. ", 5) + line)
	folded = folded[:76] + "\n" + folded[76:152] + "\n" + folded[152:]
	quoted := strings.ReplaceAll(pw, `"`, `\"`)
	many := strings.Repeat(std(strings.Repeat("the shop is open. ", 2500))+" ", 1+maxDecodedBytes/2500/18) // more than one scan decodes
	for name, text := range map[string]string{
		"text":                       line,
		"a piece":                    "it starts with " + pw[:20],
		"a short value":              "the pin is " + short + ".",
		"a short value at a marker":  "MARKER" + short + " is the pin",
		"base64":                     "blob " + std(line),
		"base64url":                  "blob " + testkit.B64URL(line+"??>>"),
		"base64 in base64":           "blob " + std("blob "+std(line)),
		"base64 of a marker, too":    "blob " + std("MARKER"+short+" is the pin"),
		"base64 over lines":          "blob:\n" + folded,
		"hex":                        "blob " + hex.EncodeToString([]byte(line)),
		"percent-encoded":            "blob " + each("%%%02x", line),
		"escapes":                    "blob " + each(`\u%04x`, line),
		"a string":                   `{"note": "of the shop: ` + quoted + `"}`,
		"a key":                      `{"` + quoted + `": 1}`,
		"a string with escapes":      `["a\nb", "` + each(`\u%04x`, pw[:3]) + quoted[3:] + `"]`,
		"a short value at an escape": `["the pin:\n` + short + `"]`,
		"a document in a string":     testkit.NestedArgs(`{"note": "` + quoted + `"}`),
		"base64 in a string":         `{"note": "` + std(line) + `"}`,
		"base64 over strings":        `["blob:\n", "` + encWrap(strings.ReplaceAll(folded, "\n", ""), 60, `\n", "`) + `"]`,
		"a string after a lot":       `["` + strings.ReplaceAll(strings.TrimSpace(many), " ", `","`) + `","` + std("blob "+std(line)) + `"]`,
	} {
		t.Run(name, func(t *testing.T) {
			e := engines(t)()
			file := store.Origin{Source: store.SourceFile}
			mk, err := e.store.Register(testkit.Entropy(20, 74), marker.Password, file)
			if err != nil {
				t.Fatal(err)
			}
			if name == "base64 of a marker, too" {
				text = "blob " + std(mk+short+" is the pin")
			}
			text = strings.ReplaceAll(text, "MARKER", mk)
			before, err := e.Redact(text, ProfileDefault, file)
			if err != nil {
				t.Fatal(err)
			}
			if e.Later().In(text, ProfileDefault, before.Seen) {
				t.Error("something later before anything was learned")
			}
			for _, v := range []string{pw, short} {
				if _, err := e.store.Register(v, marker.Password, file); err != nil {
					t.Fatal(err)
				}
			}
			if !e.Later().In(text, ProfileDefault, before.Seen) {
				t.Error("not found")
			}
			if e.Later().In("the shop is open: "+mk+"\n", ProfileDefault, before.Seen) {
				t.Error("found where it isn't")
			}
			after, err := e.Redact(text, ProfileDefault, file)
			if err != nil {
				t.Fatal(err)
			}
			if after.Text == before.Text {
				t.Fatal("Redact doesn't find it either")
			}
			if e.Later().In(text, ProfileDefault, after.Seen) {
				t.Error("found although it was looked for")
			}
		})
	}
}

// A plain word that is a password where it was found is matched everywhere
// once a secret file has it: that is as good as learned then.
func TestLaterFindsWhatIsMatchedMoreWidely(t *testing.T) {
	e := engines(t)()
	file, text := store.Origin{Source: store.SourceFile}, "a day of sunshine\n"
	if _, err := e.Redact("password: sunshine\n", ProfileDefault, file); err != nil {
		t.Fatal(err)
	}
	res, err := e.Redact(text, ProfileDefault, file)
	if err != nil || res.Text != text || e.Later().In(text, ProfileDefault, 0) {
		t.Fatalf("%q, %v: the word is known everywhere at once", res.Text, err)
	}
	if _, err := e.Redact("SHOP_PASSWORD=sunshine\n", ProfileSecretHeavy, file); err != nil {
		t.Fatal(err)
	}
	if !e.Later().In(text, ProfileDefault, res.Seen) {
		t.Error("not found")
	}
}

// Later sees a value that Redact leaves alone: ::ffff:192, known from line 925
// of test/modules/internet.spec.ts of faker-js/faker, is in the address of
// line 156, which is an example's and nobody's. That costs a look, and one
// only.
func TestLaterSeesMoreThanRedact(t *testing.T) {
	e := engines(t)()
	file, text := store.Origin{Source: store.SourceFile}, "{ cidrBlock: '::ffff:192.0.2.128/120' }\n"
	redact := func(s string) Result {
		res, err := e.RedactFile("internet.spec.ts", s, ProfileDefault, file)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	before := redact(text)
	if len(redact("'::ffff:192..2.1/120',\n").Findings) == 0 {
		t.Fatal("nothing to know in line 925")
	}
	if !e.Later().In(text, ProfileDefault, before.Seen) {
		t.Error("not seen: no case for this")
	}
	after := redact(text)
	if after.Text != text {
		t.Errorf("an example is hidden: %q", after.Text)
	}
	if e.Later().In(text, ProfileDefault, after.Seen) {
		t.Error("seen again although it was looked for")
	}
}

// A JWT's stand-in has its header and its payload, which are no secret: only
// the signature is this token's. They are a value of their own all the same
// without a signature, as in parser_test.go and none_test.go of
// golang-jwt/jwt, or as a piece of a known token, as in line 801 of
// ECDSAAlgorithmTest.java of auth0/java-jwt with the token of
// TokenUtilsTest.java, which has no header.
func TestJWTStandinHasAKnownValue(t *testing.T) {
	payload := `{"iss":"auth0"}`
	unsigned := testkit.JWT(`{"alg":"ES256"}`, payload, "")
	signed := `String jwt = "` + unsigned + testkit.Entropy(86, 72) + `";`
	for name, lines := range map[string][]string{
		"without a signature": {`String jwt = "` + unsigned + `" + signature;`},
		"a piece": {
			`String token = "` + testkit.JWT("", payload, testkit.Entropy(43, 71)) + `";`,
			`String content256 = "` + strings.TrimSuffix(unsigned, ".") + `";`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := engines(t)()
			redact := func(line string) (string, string) {
				res, err := e.Redact(line, ProfileDefault, store.Origin{Source: store.SourceFile})
				if err != nil {
					t.Fatal(err)
				}
				if len(res.Findings) != 1 {
					t.Fatalf("found %+v in %q", res.Findings, line)
				}
				return res.Text, res.Findings[0].Value
			}
			redact(signed)
			var own string
			for _, line := range lines {
				_, own = redact(line)
			}
			got, _ := redact(signed)
			testkit.Check(t, testkit.Leak, !strings.Contains(got, own), "%q is in %q", own, got)
		})
	}
}

// Lines 60 and 64 of packages/api/src/channels/discord/webhook.spec.ts of
// danny-avila/LibreChat. A webhook's token has 68 characters. This word in
// its place once was a known value: it was hidden in every file that has it,
// one in eight of that workspace, and an image with it in its metadata was
// withheld.
func TestWordInAWebhooksURL(t *testing.T) {
	for _, c := range []struct {
		name, token string
		hidden      bool // wherever it stands
	}{
		{"a token", testkit.Entropy(68, 71), true},
		{"a word", "changed", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := engines(t)()
			var res [2]Result
			for i, line := range []string{
				"['https://discord.com/api/v10/webhooks/123/" + c.token + "', 'POST'],\n",
				"content: 'Access " + c.token + ". Run /status here.',\n",
			} {
				var err error
				if res[i], err = e.Redact(line, ProfileDefault, store.Origin{Source: store.SourceFile}); err != nil {
					t.Fatal(err)
				}
			}
			for i, where := range []string{"in its URL", "elsewhere"} {
				if hidden := !strings.Contains(res[i].Text, c.token); hidden != c.hidden {
					t.Errorf("hidden %s: %v, want %v: %q", where, hidden, c.hidden, res[i].Text)
				}
			}
		})
	}
}

// Redact looks at a text three times at most, and the third time can teach
// as well: here each time finds what is up to three encodings deep. What is
// left then is Later's.
func TestLaterGoesOnWhereRedactStops(t *testing.T) {
	e := engines(t)()
	run := testkit.Entropy(20, 71)
	file := store.Origin{Source: store.SourceFile}
	if _, err := e.store.Register(run, marker.Password, file); err != nil {
		t.Fatal(err)
	}
	text := ""
	for i := range uint64(12) {
		run = base64.StdEncoding.EncodeToString([]byte(testkit.Entropy(24, i) + " " + run)) // no two have a piece in common
		text = "blob " + run + "\n" + text
	}
	res, err := e.Redact(text, ProfileDefault, file)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Text, run) {
		t.Fatal("Redact finds it: the text is no case of this")
	}
	if !e.Later().In(text, ProfileDefault, res.Seen) {
		t.Error("what the third time taught is not found")
	}
	if res, err = e.Redact(text, ProfileDefault, file); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.Text, run) || e.Later().In(text, ProfileDefault, res.Seen) {
		t.Errorf("still something later in %q", res.Text)
	}
}

// What Later doesn't tell of, nobody hides: a text in which it finds nothing
// is redacted as before, however much was learned since. GROW_SEEDS=20000
// (with -timeout 0) tries that many dictionaries.
func TestNothingLaterIsNothingNew(t *testing.T) {
	seeds := 16
	if n, err := strconv.Atoi(os.Getenv("GROW_SEEDS")); err == nil {
		seeds = n
	}
	quiet, later := 0, 0
	for seed := range seeds {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			q, l := laterRound(t, uint64(seed))
			quiet, later = quiet+q, later+l
		})
	}
	if quiet < 20*seeds || later < 20*seeds {
		t.Fatalf("nothing later in %d texts and something in %d", quiet, later)
	}
}

func laterRound(t *testing.T, seed uint64) (quiet, later int) {
	r := rand.New(rand.NewPCG(seed, 2))
	w := &growWorld{r: r, long: []int{30, 300, 30, 1000}[seed%4]}
	for range 3 {
		w.blocks = append(w.blocks, w.chars(40+r.IntN(w.long), growB64), w.words(40+r.IntN(w.long)))
	}
	e := engines(t)()
	types := []marker.Type{marker.Password, marker.Token, marker.APIKey, marker.Email, marker.JWT, marker.PrivateKey}
	file := store.Origin{Source: store.SourceFile}
	type seen struct {
		text string
		p    Profile
		res  Result
	}
	var texts []seen
	redact := func(text string, p Profile) {
		res, err := e.Redact(text, p, file)
		if err != nil {
			t.Fatal(err)
		}
		texts = append(texts, seen{text, p, res})
	}
	for range 12 {
		v, o := w.value(), file
		o.Unmatched = r.IntN(6) == 0
		if _, err := e.store.Register(v, types[r.IntN(len(types))], o); err != nil {
			t.Fatal(err)
		}
		w.vals = append(w.vals, v)
		p := []Profile{ProfileDefault, ProfileDefault, ProfileSecretHeavy}[r.IntN(3)]
		redact(w.text(), p)
		// What the sandbox wrote has markers in it, and values right beside them.
		vals := e.store.Entries()
		slices.SortFunc(vals, func(a, b store.Entry) int { return strings.Compare(a.ID, b.ID) })
		at := []string{texts[r.IntN(len(texts))].res.Text, vals[r.IntN(len(vals))].Marker()}
		redact(at[r.IntN(2)]+w.value()+at[r.IntN(2)], p)
		for i, s := range texts {
			if e.Later().In(s.text, s.p, s.res.Seen) {
				later++
				redact(s.text, s.p)
				texts[i] = texts[len(texts)-1]
				texts = texts[:len(texts)-1]
				continue
			}
			quiet++
			again, err := e.Redact(s.text, s.p, file)
			if err != nil {
				t.Fatal(err)
			}
			if again.Text != s.res.Text {
				t.Fatalf("nothing later in %q\nwhich becomes %q\nand was      %q", s.text, again.Text, s.res.Text)
			}
		}
	}
	return quiet, later
}

// A large value is no entry of the store, and is looked for as well: by its
// pieces, in the places a value is looked for.
func TestLaterLooksForLargeValues(t *testing.T) {
	v, w := testkit.Entropy(9000, 371), testkit.Entropy(9000, 372)
	e, st := learnt(t, "BLOB="+v+"\n", ProfileSecretHeavy, v)
	between := st.Version()
	if _, err := e.Redact("BLOB="+w+"\n", ProfileSecretHeavy, store.Origin{Source: store.SourceFile, Ref: "b"}); err != nil {
		t.Fatal(err)
	}
	l := e.Later()
	for name, text := range map[string]string{
		"whole":             "see " + w + ", it is new\n",
		"a diff's line":     "+" + w[:80] + "\n",
		"a JSON document":   `{"a": "x\ty ` + w + `"}`,
		"encoded":           "x: " + encStd("the value is "+w+" now") + "\n",
		"beside an old one": v + "\n" + w + "\n",
	} {
		if !l.In(text, ProfileDefault, between) {
			t.Errorf("%s: not seen", name)
		}
		if l.In(text, ProfileDefault, l.Version) {
			t.Errorf("%s: seen, though nothing is new", name)
		}
	}
	if l.In("see "+v+"\n", ProfileDefault, between) {
		t.Error("one that was known before is seen")
	}
	if !l.InBytes([]byte("\x00\x01"+w+"\xff"), between) || l.InBytes([]byte("\x00\x01"+v+"\xff"), between) {
		t.Error("in a binary file")
	}
}
