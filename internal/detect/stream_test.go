package detect

import (
	"errors"
	"math/rand/v2"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// writeNow adds text to a long one and has it read at once, up to a blank that
// 64 bytes follow. A piece of a long text is so long that a test's short one
// would be read whole.
func writeNow(s *TextStream, text string) (string, error) {
	all := s.pending + text
	s.piece, s.ahead = len(all), len(all)-1-strings.LastIndexAny(all[:max(0, len(all)-64)], " \t\r\n")
	return s.Write(text)
}

// Feeding text in any pieces gives output that leaks no value and, with
// markers resolved through the store, equals the input.
func TestTextStreamAnySplit(t *testing.T) {
	token := testkit.GitHub(21)
	pem := block(testkit.Entropy(40, 22), "PRIVATE KEY")
	text := "start " + token + " then 10.20.30.40 and postgres://u:S3cretPass-9@db.example/x\n" + pem + "\nend"
	secrets := []string{token, "10.20.30.40", "S3cretPass-9", pem[len("-----BEGIN PRIVATE KEY-----\n"):][:16]}
	run := func(t *testing.T, e *Engine, pieces []string) {
		t.Helper()
		s := e.NewTextStream(ProfileDefault, store.Origin{Source: store.SourceResponse})
		var out strings.Builder
		for _, p := range pieces {
			o, err := writeNow(s, p)
			if err != nil {
				t.Fatal(err)
			}
			out.WriteString(o)
		}
		o, err := s.Close()
		if err != nil {
			t.Fatal(err)
		}
		out.WriteString(o)
		testkit.AssertNoLeak(t, out.String(), "stream output", secrets...)
		restored := marker.Pattern.ReplaceAllStringFunc(standin.Markers(e.store, out.String()), func(mk string) string {
			en, _ := e.store.Lookup(marker.FindAll(mk)[0].ID)
			return en.Value
		})
		if restored != text {
			t.Fatalf("pieces %q:\nrestored %q\nwant     %q", pieces, restored, text)
		}
	}
	ne := engines(t)
	for cut := 0; cut <= len(text); cut++ {
		run(t, ne(), []string{text[:cut], text[cut:]})
	}
	r := rand.New(rand.NewPCG(1, 2))
	for range 200 {
		var pieces []string
		for rest := text; rest != ""; {
			n := min(len(rest), 1+r.IntN(12))
			pieces = append(pieces, rest[:n])
			rest = rest[n:]
		}
		run(t, ne(), pieces)
	}
}

// cutAt redacts text as a long one whose first piece ends at cut.
func cutAt(t *testing.T, e *Engine, text string, cut int) string {
	t.Helper()
	s := e.NewTextStream(ProfileDefault, store.Origin{Source: store.SourceResponse})
	s.piece, s.ahead = len(text), len(text)-cut
	a, err := s.Write(text)
	b, err2 := s.Close()
	if err := errors.Join(err, err2); err != nil {
		t.Fatal(err)
	}
	return a + b
}

// keyInCode returns the lines of a key as a program prints them, each with much
// beside it, and what of them is secret.
func keyInCode(begin, end bool) (lines []string, body []string) {
	const beside = ` level=info source=deploy.go host=shop-1 worker=12 text="the shop reads its key" `
	if begin {
		lines = append(lines, "line=0"+beside+testkit.PEM("BEGIN RSA PRIVATE KEY")+"\n")
	}
	for i := range 12 {
		body = append(body, testkit.Entropy(64, uint64(8100+i)))
		lines = append(lines, "line="+strconv.Itoa(i+1)+beside+body[i]+"\n")
	}
	if end {
		lines = append(lines, "line=13"+beside+testkit.PEM("END RSA PRIVATE KEY")+"\n")
	}
	return lines, body
}

// A long text gives what a short one gives, wherever its pieces end: what says that a
// value is a secret can stand far before it, or behind it.
func TestLongTextIsReadAsAShortOne(t *testing.T) {
	pw, far := testkit.Entropy(20, 8001), strings.TrimSpace(strings.Repeat("what the shop needs for it ", 30))
	n, d := testkit.Entropy(342, 8002), testkit.Entropy(342, 8003)
	key, body := keyInCode(true, true)
	env := strings.Repeat("SHOP_TITLE=the shop\n", 40) + "DB_PASSWORD=" + pw + "\n" + strings.Repeat("SHOP_TITLE=the shop\n", 40)
	before, after := limProse(3000)+"\n", "\n"+limProse(3000)
	for _, c := range []struct {
		name, text string
		gone       []string
	}{
		{"a name, then its value", `{"key": "DB_PASSWORD", "description": "` + far + `", "value": "` + pw + `"}`, []string{pw}},
		{"a value, then its name", `{"value": "` + pw + `", "description": "` + far + `", "key": "DB_PASSWORD"}`, []string{pw}},
		{"a name in another language", `{"key": "DB_PASSWORT", "description": "` + far + `", "value": "` + pw + `"}`, []string{pw}},
		{"Terraform", "variable \"db_password\" {\n  description = \"" + far + "\"\n  default     = \"" + pw + "\"\n}", []string{pw}},
		{"a JWK in lines", "{\n  \"kty\": \"RSA\",\n  \"n\": \"" + n + "\",\n  \"e\": \"AQAB\",\n  \"d\": \"" + d + "\"\n}", []string{n, d}},
		{"a key among other things", strings.Join(key, ""), body},
		{"a key in a string", `{"key": "` + strings.ReplaceAll(block(encWrap(testkit.Entropy(1600, 8004), 64, "\n"), "RSA PRIVATE KEY"), "\n", `\n`) + `"}`, []string{testkit.Entropy(1600, 8004)[:64]}},
		{"base64 without a line break", encStd(env), []string{encPart(env, pw)}},
		{"base64 in lines", encWrap(encStd(env), 76, "\n"), []string{encPart(env, pw)[:12]}},
		{"a value that the store cuts", `{"password": "` + testkit.Entropy(9000, 8005) + `", "a": 1}`, []string{testkit.Entropy(9000, 8005)[:100], testkit.Entropy(9000, 8005)[8900:]}},
	} {
		text := before + c.text + after
		e, _ := newEngine(t, Config{})
		whole, err := e.Redact(text, ProfileDefault, store.Origin{Source: store.SourceResponse})
		if err != nil {
			t.Fatal(err)
		}
		for i := range 25 {
			e, _ := newEngine(t, Config{})
			out := cutAt(t, e, text, len(before)-3+i*(len(c.text)+6)/24)
			testkit.AssertNoLeak(t, out, c.name, c.gone...)
			if out != whole.Text {
				t.Errorf("%s: with a piece of %d/24 it is %d bytes long, %d in one", c.name, i, len(out), len(whole.Text))
			}
		}
	}
}

// A base64 run says something else from another character on. It is so long that nothing
// but its characters stands around the end of a piece.
func TestLongBase64IsReadAtItsCharacters(t *testing.T) {
	pw := testkit.Entropy(20, 8010)
	for shift := range 4 {
		plain := strings.Repeat("the shop is open; ", 12_000+shift) + "DB_PASSWORD=" + pw + "\n" + strings.Repeat("the shop is open; ", 4000)
		text := strings.Repeat("x", 4+shift) + " " + encStd(plain) + " the end"
		out, _ := limStream(t, (*TextStream).Write, limPieces(text, 32<<10))
		testkit.AssertNoLeak(t, out, "stream output", encPart(plain, pw))
		if !strings.HasSuffix(out, " the end") {
			t.Errorf("the end is gone: %q", out[max(0, len(out)-100):])
		}
	}
}

// What doesn't end is not held back for ever, and not read again and again: a block of
// base64, as in a mail or from `base64 dump.gz`, a key without its last line, a line
// without an end.
func TestStreamOfWhatDoesNotEnd(t *testing.T) {
	lines := func(size int) string { return encWrap(testkit.Entropy(size, 8020), 76, "\n") }
	pieces := func(write func(*TextStream, string) (string, error), size int) func(*TextStream, string) (string, int, error) {
		return func(s *TextStream, text string) (string, int, error) {
			var out strings.Builder
			held := 0
			for text != "" {
				n := min(size, len(text))
				o, err := write(s, text[:n])
				if err != nil {
					return "", 0, err
				}
				out.WriteString(o)
				text, held = text[n:], max(held, len(s.pending))
			}
			o, err := s.Close()
			return out.String() + o, held, err
		}
	}
	for _, c := range []struct {
		name string
		text func(size int) string
		read func(s *TextStream, text string) (string, int, error)
		cut  int // how long one is that is cut, if any is
	}{
		{"base64 in lines", lines, pieces((*TextStream).Write, 32<<10), maxFoldedLen},
		{"base64 in lines, as they come", lines, pieces((*TextStream).Lines, 32<<10), maxFoldedLen},
		{"a key without its last line", func(size int) string { return testkit.PEM("BEGIN RSA PRIVATE KEY") + "\n" + lines(size) }, pieces((*TextStream).Write, 32<<10), maxStoredLen},
		{"a key without its last line, as it comes", func(size int) string { return testkit.PEM("BEGIN RSA PRIVATE KEY") + "\n" + lines(size) }, pieces((*TextStream).Lines, 77), maxStoredLen},
		{"a line without an end", func(size int) string { return testkit.Entropy(size, 8021) }, pieces((*TextStream).Lines, 1<<10), 1 << 30},
		{"JSON in one line", func(size int) string { return strings.Repeat(`"name":"a word","n":12,`, size/23) }, pieces((*TextStream).Lines, 1<<10), 1 << 30},
	} {
		t.Run(c.name, func(t *testing.T) {
			by := testkit.Growth(128<<10, testkit.MostGrowth, func(size int) func() {
				e, _ := newEngine(t, Config{})
				const before, after = "it begins:\n\n", "\n\nthe end\n"
				text := c.text(size)
				return func() {
					s := e.NewTextStream(ProfileDefault, store.Origin{Source: store.SourceSandbox, Ref: "body"})
					out, held, err := c.read(s, before+text+after)
					if err != nil {
						t.Fatal(err)
					}
					if held > streamPiece+streamHold {
						t.Errorf("%d bytes are held back", held)
					}
					got, ok := strings.CutPrefix(out, before)
					got, ok2 := strings.CutSuffix(got, after)
					if cut := len(text) > c.cut; !ok || !ok2 || !cut && got != text || cut && !cutMarkerOnly.MatchString(got) {
						t.Errorf("%d bytes come out: %.80q … %q", len(out), out, out[max(0, len(out)-80):])
					}
				}
			})
			if by >= testkit.MostGrowth {
				t.Errorf("four times the text takes %.0f times as long", by)
			}
		})
	}
}

var cutMarkerOnly = regexp.MustCompile(`^__redacted_cut__[0-9a-f]+__$`)

// Of a value that is left out piece by piece each line is known afterwards.
func TestLinesOfALongKeyAreKnown(t *testing.T) {
	body := encWrap(testkit.Entropy(400<<10, 8030), 64, "\n")
	e, _ := newEngine(t, Config{})
	s := e.NewTextStream(ProfileDefault, store.Origin{Source: store.SourceResponse})
	if _, err := s.Write("the key\n" + block(body, "RSA PRIVATE KEY") + "\nthe end\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Close(); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(body, "\n")
	for i := 0; i < len(lines); i += 97 {
		res, err := e.Redact("it says "+lines[i]+" there", ProfileDefault, store.Origin{Source: store.SourceResponse})
		if err != nil || strings.Contains(res.Text, lines[i]) {
			t.Errorf("line %d of %d: %v, %q", i, len(lines), err, res.Text)
		}
	}
}

// asLines redacts text as a log that is followed: each line goes on when it has ended.
func asLines(t *testing.T, text string) string {
	t.Helper()
	e, _ := newEngine(t, Config{})
	s := e.NewTextStream(ProfileDefault, store.Origin{Source: store.SourceResponse})
	var out strings.Builder
	for l := range strings.Lines(text) {
		o, err := s.Lines(l)
		if err != nil {
			t.Fatal(err)
		}
		out.WriteString(o)
	}
	o, err := s.Close()
	if err != nil {
		t.Fatal(err)
	}
	return out.String() + o
}

// A line is read with the ones above it, and by what looks far with many of them. What
// says only below a value that it is a secret comes too late: it has gone on.
func TestLinesOfALogAreReadWithTheOnesAbove(t *testing.T) {
	pw, far := testkit.Entropy(20, 8040), strings.TrimSpace(strings.Repeat("what the shop needs for it ", 30))
	n, d := testkit.Entropy(342, 8041), testkit.Entropy(342, 8042)
	key, body := keyInCode(true, false)
	tail, _ := keyInCode(false, true)
	der := encWrap(encStd(string(keyFix().rsaPKCS8)), 64, "\n")
	// The lines that follow what opens the key are far more than are read again.
	long := slices.Clone(key)
	for i := range 400 {
		long = append(long, strings.Replace(key[1], body[0], testkit.Entropy(64, uint64(8200+i)), 1))
	}
	for _, c := range []struct {
		gap        testkit.Gap
		name, text string
		gone       []string
	}{
		{testkit.Works, "Terraform", "variable \"db_password\" {\n  description = \"" + far + "\"\n  default     = \"" + pw + "\"\n}\n", []string{pw}},
		{testkit.Works, "a name in another language", "{\n  \"key\": \"DB_PASSWORT\",\n  \"description\": \"" + far + "\",\n  \"value\": \"" + pw + "\"\n}\n", []string{pw}},
		{testkit.Works, "a JWK", "{\n  \"kty\": \"RSA\",\n  \"n\": \"" + n + "\",\n  \"e\": \"AQAB\",\n  \"d\": \"" + d + "\"\n}\n", []string{n, d}},
		{testkit.Works, "a key among other things", strings.Join(key, ""), body},
		{testkit.Works, "a long key among other things", strings.Join(long, ""), []string{testkit.Entropy(64, 8200), testkit.Entropy(64, 8599)}},
		{testkit.Leak, "a JWK whose type comes last", "{\n  \"d\": \"" + d + "\",\n  \"e\": \"AQAB\",\n  \"n\": \"" + n + "\",\n  \"kty\": \"RSA\"\n}\n", []string{d}},
		{testkit.Leak, "a value above its name", "env:\n- value: " + pw + "\n  name: DB_PASSWORD\n", []string{pw}},
		{testkit.Leak, "a key without its first line", strings.Join(tail, ""), body[:8]},
		{testkit.Leak, "a key without either", der + "\n", []string{der[:64]}},
		{testkit.Leak, "a name more than 16 KiB above its value", "{\n  \"key\": \"DB_PASSWORD\",\n  \"description\": [\n" + strings.Repeat("    \"what the shop needs for it\",\n", 600) + "    \"\"\n  ],\n  \"value\": \"" + pw + "\"\n}\n", []string{pw}},
	} {
		out := asLines(t, c.text)
		var shown []string
		for _, s := range c.gone {
			if _, leak := testkit.FindLeak(out, s); leak {
				shown = append(shown, s)
			}
		}
		testkit.Check(t, c.gap, len(shown) == 0, "%s: %d of %d values are shown", c.name, len(shown), len(c.gone))
	}
	// What stood far above says nothing about the next object, or below a key's end.
	for _, text := range []string{
		"variable \"db_password\" {\n  description = \"" + far + "\"\n}\nvariable \"node\" {\n  default     = \"" + pw + "\"\n}\n",
		block(testkit.Entropy(64, 8043), "RSA PRIVATE KEY") + "\n" + limProse(3000) + "\n" + limProse(16<<10) + "\nbuild " + testkit.Entropy(64, 8044) + " of the shop\n",
	} {
		_, end, _ := strings.Cut(text, "\n}\n")
		if end == "" {
			_, end, _ = strings.Cut(text, "\nbuild ")
		}
		if out := asLines(t, text); !strings.HasSuffix(out, end) {
			t.Errorf("%q is changed: %q", end, out[max(0, len(out)-len(end)):])
		}
	}
}
