package detect

import (
	"encoding/base64"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// linesOfAKey returns the lines of a private key. plus: one of them begins with "+", as
// one of 64 does.
func linesOfAKey(plus bool) []string {
	r, raw := rand.New(rand.NewPCG(5, 5)), make([]byte, 1190)
	for i := range raw {
		raw[i] = byte(r.Uint32())
	}
	for i := 0; i < len(raw); i += 48 { // a line of 64 characters
		if raw[i]>>2 == 62 {
			raw[i] = 0
		}
	}
	if plus {
		raw[2*48] = 62 << 2
	}
	ls := []string{testkit.PEM("BEGIN " + "RSA PRIVATE KEY")}
	for x := base64.StdEncoding.EncodeToString(raw); x != ""; x = x[min(64, len(x)):] {
		ls = append(ls, x[:min(64, len(x))])
	}
	return append(ls, testkit.PEM("END "+"RSA PRIVATE KEY"))
}

// A program logs a key line by line, and each line of the log says more than that. With
// about 950 bytes of it beside each all lines were shown. And in quotes a line that
// begins with "+" was taken for one that code adds to the one before, so from there on
// all of them were, if it was more than keyGap.
func TestKeyInALogOfLongLines(t *testing.T) {
	for _, c := range []struct {
		line string // of the log: the key's, its number, and more
		more int
		plus bool
	}{
		{`{"n":%[2]d,"mdc":"%[3]s","message":"%[1]s"}`, 100, true},
		{`{"n":%[2]d,"mdc":"%[3]s","message":"%[1]s"}`, 300, false},
		{`app[%[2]d]: %[3]s%[1]s`, 300, true},
		{`{"n":%[2]d,"mdc":"%[3]s","message":"%[1]s"}`, 300, true},
		{`{"message":"%[1]s","mdc":"%[3]s","n":%[2]d}`, 300, true},
		{`{"n":%[2]d,"mdc":"%[3]s","message":"%[1]s"}`, 1000, false},
		{`app[%[2]d]: %[3]s%[1]s`, 1000, false},
	} {
		var log strings.Builder
		ls := linesOfAKey(c.plus)
		for i, l := range ls {
			fmt.Fprintf(&log, c.line+"\n", l, 1000+i, strings.Repeat("word ", c.more/5))
		}
		e, _ := newEngine(t, Config{})
		res, err := e.Redact(log.String(), ProfileDefault, store.Origin{Source: store.SourceSandbox, Ref: "kubectl logs"})
		if err != nil {
			t.Fatal(err)
		}
		open := 0
		for _, l := range ls[1 : len(ls)-1] {
			if strings.Contains(res.Text, l[1:]) {
				open++
			}
		}
		if open > 0 {
			t.Errorf("%d of the key's %d lines are shown (one begins with a plus: %v) with %d bytes beside each: %s", open, len(ls)-2, c.plus, c.more, c.line)
		}
	}
}

// inALog writes ls, lines of a key, in records of a log, each with more bytes of words
// beside it: the same for each, or others.
func inALog(ls []string, more int, others bool) string {
	words := strings.Fields("alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima")
	r := rand.New(rand.NewPCG(9, 9))
	var log strings.Builder
	for i, l := range ls {
		var mdc []string
		for n := 0; n < more; n += 6 {
			w := words[0]
			if others {
				w = words[r.IntN(len(words))]
			}
			mdc = append(mdc, w)
		}
		fmt.Fprintf(&log, `{"n":%d,"mdc":"%s","message":"%s"}`+"\n", 1000+i, strings.Join(mdc, " "), l)
	}
	return log.String()
}

// A line as long as programs make a key's is one whatever stands beside it, up to the
// other half of the armor. The last line is shorter, and has beside it what the others
// have in common. The words of the log stay.
func TestKeyInALogOfOtherWords(t *testing.T) {
	begin, end := testkit.PEM("BEGIN "+"RSA PRIVATE KEY"), testkit.PEM("END "+"RSA PRIVATE KEY")
	replace := func(from, to string) func(string) string {
		return func(s string) string { return strings.ReplaceAll(s, from, to) }
	}
	same := func(s string) string { return s }
	key := keyBytes("in a log", 1190)
	key[3*48], key[5*48] = 62<<2, 63<<2 // of lines of 64 one begins with a plus, one with a slash
	for _, c := range []struct {
		name  string
		width int                 // of the key's lines
		write func(string) string // how the log's program writes a string
	}{
		{"PEM", 64, same},
		{"OpenSSH", 70, same},
		{"MIME", 76, same},
		{"OpenPGP.js", 60, same},
		{"all on one line", 4000, same},
		{"PHP's JSON", 64, replace("/", `\/`)},
		{"PHP's JSON in a string", 64, replace("/", `\\\/`)},
		{".NET's JSON", 64, replace("+", "\\u002B")},
		{".NET's JSON in a string", 64, replace("+", "\\\\u002b")},
		{"Gson's JSON", 64, replace("=", "\\u003d")},
	} {
		for part, cut := range map[string]func([]string) []string{
			"whole":     func(ls []string) []string { return append(append([]string{begin}, ls...), end) },
			"its start": func(ls []string) []string { return append([]string{begin}, ls...) },
			"its end":   func(ls []string) []string { return append(slices.Clone(ls), end) },
		} {
			for _, more := range []int{0, 1500} {
				var ls []string
				for x := base64.StdEncoding.EncodeToString(key); x != ""; x = x[min(c.width, len(x)):] {
					ls = append(ls, c.write(x[:min(c.width, len(x))]))
				}
				text := inALog(cut(ls), more, true)
				res, _ := redactFresh(t, Config{}, text, ProfileDefault)
				for i, l := range ls {
					if w, ok := testkit.FindLeak(res.Text, l); ok {
						t.Errorf("%s, %s, %d bytes beside each line: line %d of %d shows %q", c.name, part, more, i+1, len(ls), w)
						break
					}
				}
				for _, w := range []string{`{"n":1`, `,"mdc":"`, "alpha", "golf", "lima", `","message":"`} {
					if got, want := strings.Count(res.Text, w), strings.Count(text, w); got != want && more > 0 {
						t.Errorf("%s, %s, %d bytes beside each line: %q stands there %d times, want %d", c.name, part, more, w, got, want)
					}
				}
			}
		}
	}
}

// Others write to the log too, between the lines of the key. What they say stays. (A word
// of four letters or more right below the last whole line would read as the short one.)
func TestKeyInALogOfSeveral(t *testing.T) {
	ls := linesOfAKey(true)
	for _, more := range []int{0, 300} {
		var mixed []string
		for i, l := range ls {
			mixed = append(mixed, l, "ok", "started", fmt.Sprintf("GET /health/%d 200", i))
		}
		text := inALog(mixed, more, true)
		res, _ := redactFresh(t, Config{}, text, ProfileDefault)
		testkit.AssertNoLeak(t, res.Text, fmt.Sprintf("%d bytes beside each line", more), ls[1:len(ls)-1]...)
		for _, w := range []string{`"message":"ok"}`, `"message":"started"}`, `"message":"GET /health/`} {
			if n := strings.Count(res.Text, w); n != len(ls) {
				t.Errorf("%d bytes beside each line: %s stands there %d times, want %d", more, w, n, len(ls))
			}
		}
	}
}

// Where the last line of a key is tell its other lines, no matter where the armor stands
// and what as long as a line comes later. If they have nothing beside them in common,
// nothing tells it, and what is short stays.
func TestLastLineOfALoggedKey(t *testing.T) {
	ls := linesOfAKey(false)
	begin, body := ls[0], ls[1:len(ls)-1]
	last := body[len(body)-1]
	for name, text := range map[string]string{
		"the armor in a line of its own": begin + "\n" + inALog(body, 300, true),
		"a signature later":              inALog(append(ls[:len(ls)-1:len(ls)-1], "ok", testkit.Entropy(88, 1)), 300, true),
	} {
		res, _ := redactFresh(t, Config{}, text, ProfileDefault)
		if w, ok := testkit.FindLeak(res.Text, last); ok {
			t.Errorf("%s: the last line shows %q", name, w)
		}
	}
	text := begin + "\nfirst " + body[0] + " of all\nthen [" + body[1] + "]\nrelease v2beta4 is build7f3a\n"
	res, _ := redactFresh(t, Config{}, text, ProfileDefault)
	testkit.AssertNoLeak(t, res.Text, "lines with nothing in common", body[:2]...)
	if !strings.HasSuffix(res.Text, "\nrelease v2beta4 is build7f3a\n") {
		t.Errorf("the line below the key is gone: %q", res.Text)
	}
}

// Known gaps of a key in a log that says something else in each line. With lines as long
// as no known program makes them nothing tells that they are a key's. And what its lines
// have beside them in common is not known from one alone, so the last line stays.
func TestKeyInALogKnownGaps(t *testing.T) {
	begin, end := testkit.PEM("BEGIN "+"PRIVATE KEY"), testkit.PEM("END "+"PRIVATE KEY")
	x := testkit.Entropy(400, 7)
	for name, c := range map[string]struct {
		ls   []string
		left string
	}{
		"lines of 50":               {[]string{begin, x[:50], x[50:100], x[100:150], x[150:180], end}, x[50:100]},
		"one line and the last one": {[]string{x[:64], x[64:100], end}, x[64:100]},
	} {
		res, _ := redactFresh(t, Config{}, inALog(c.ls, 300, true), ProfileDefault)
		w, leak := testkit.FindLeak(res.Text, c.left)
		testkit.Check(t, testkit.Leak, !leak, "%s: %q is shown", name, w)
	}
}

// An armor line without its other half, as code and documents name it, does not make a
// key of all that is long and stands somewhere below it.
func TestLongTextBelowAnArmorLineStays(t *testing.T) {
	begin := "// isKey tells a private key by its first line.\nfunc isKey(s string) bool { return strings.HasPrefix(s, \"" + testkit.PEM("BEGIN "+"PRIVATE KEY") + "\") }\n\n" +
		"// " + strings.Repeat("What follows has nothing to do with it. ", 8) + "\n"
	url := func(n int, seed uint64) string { return testkit.Entropy(n-2, seed) + "_-" + testkit.Entropy(1, seed) }
	for name, c := range map[string]struct {
		text string
		gap  testkit.Gap
	}{
		"the alphabet of base64":         {"const std = \"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/\"\n", testkit.Works},
		"a sum in hex":                   {"const sum = \"" + fmt.Sprintf("%x", keyBytes("sum", 32)) + "\"\n", testkit.Works},
		"a sum in base64":                {"const sum = \"" + base64.StdEncoding.EncodeToString(keyBytes("sum", 32)) + "\"\n", testkit.Works},
		"a sum as npm writes it":         {"\"integrity\": \"sha512-" + base64.StdEncoding.EncodeToString(keyBytes("sum", 64)) + "\",\n", testkit.Works},
		"a path as long as a key's line": {"import \"packages/core/src/components/Button/tests/Button2SnapshotTest\"\n", testkit.Works},
		"a name as long as a key's line": {"type AbstractAnnotationConfigDispatcherServletInitializerFactoryBean2 struct{}\n", testkit.Works},
		// test_algorithms.py (pyjwt): the coordinates of a public key, in base64url. Those
		// without one of its two signs can't be told from a line of 64.
		"a public JWK":                            {"\"crv\": \"P-384\", \"x\": \"" + url(64, 1) + "\", \"y\": \"" + url(64, 2) + "\"\n", testkit.Works},
		"a public JWK, all letters and digits":    {"\"crv\": \"P-384\", \"x\": \"" + testkit.Entropy(64, 3) + "\"\n", testkit.FalsePositive},
		"a signature in base64, in the same test": {"hello_world_sig = b\"" + base64.StdEncoding.EncodeToString(keyBytes("signature", 64)) + "\"\n", testkit.FalsePositive},
	} {
		text := begin + c.text
		res, _ := redactFresh(t, Config{}, text, ProfileDefault)
		testkit.Check(t, c.gap, res.Text == text, "%s: changed\n got %q\nwant %q", name, res.Text[len(begin):], c.text)
	}
}

// A key is read up to the other half of its armor, so all of a text behind a line that
// opens one. Whatever stands there, that takes as long as it is.
func TestTimeOfAKeyInALog(t *testing.T) {
	begin, end := testkit.PEM("BEGIN "+"PRIVATE KEY")+"\n", "\n"+testkit.PEM("END "+"PRIVATE KEY")
	line := testkit.Entropy(64, 1)
	fill := func(s string) func(int) string { return func(n int) string { return strings.Repeat(s, n/len(s)+1) } }
	for name, text := range map[string]func(int) string{
		"words":                    fill("some words of a text, no key. "),
		"records of a log":         fill(`{"mdc":"` + strings.Repeat("word ", 80) + `","message":"` + line + "\"}\n"),
		"lines beside each other":  fill(line + ","),
		"lines in quotes":          fill(`"` + line + `" + `),
		"a plus before each quote": fill(`"+"+`),
		"the last line":            func(n int) string { return fill("abc1 ")(500) + line + fill(" abc1")(500) + "\n" + fill("abc1 ")(n) },
		"backslashes":              fill(`\`),
		"a plus and backslashes":   fill(`"" +` + strings.Repeat(`\`, 100)),
		"blanks":                   fill(" "),
	} {
		by := testkit.Growth(64<<10, testkit.MostGrowth, func(size int) func() {
			text := begin + text(size) + end
			return func() { keyBlocks(text); keyBlocks(text[:len(text)-len(end)]); keyBlocks(text[len(begin):]) }
		})
		if by >= testkit.MostGrowth {
			t.Errorf("%s behind the line that opens a key: 4 times as much takes %.0f times as long", name, by)
		}
	}
}
