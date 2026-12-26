package detect

import (
	"fmt"
	"math/rand"
	"reflect"
	"regexp/syntax"
	"slices"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// A rule that reads only around its words finds what it finds in the whole
// text, no more and no less: with a token right at the edge of a long run of
// base64, a name glued to one, matches as long and as short as the expression
// allows, words that stand close together, and letters of several bytes.
func TestRuleFindsAroundItsWordsWhatIsThere(t *testing.T) {
	_, cases := gitleaksData(t)
	rng := rand.New(rand.NewSource(11))
	compared := 0
	for _, r := range gitleaksRules() {
		if r.reach == 0 {
			continue
		}
		x, err := syntax.Parse(r.re.String(), syntax.Perl)
		if err != nil {
			t.Fatal(err)
		}
		c := cases[strings.TrimPrefix(r.name, "gitleaks:")]
		theirs := append(slices.Clone(c.TPs), c.FPs...)
		found := 0
		for range 40 {
			var b strings.Builder
			for range 1 + rng.Intn(5) {
				switch rng.Intn(9) {
				case 0, 1, 2:
					b.WriteString(sampleOf(rng, x))
				case 3:
					if len(theirs) > 0 {
						b.WriteString(theirs[rng.Intn(len(theirs))])
					}
				case 4:
					b.WriteString(anyCase(rng, r.keywords[rng.Intn(len(r.keywords))]))
				case 5, 6:
					b.WriteString(testkit.Entropy(1+rng.Intn(3*r.reach), rng.Uint64()))
				default:
					b.WriteString([]string{" ", "\n", "=", "\": \"", "é", "密码", "\xff", "İ", "x", "."}[rng.Intn(10)])
				}
			}
			text := b.String()
			got, want := r.around(text), r.re.FindAllStringSubmatchIndex(text, -1)
			if len(got)+len(want) > 0 && !reflect.DeepEqual(got, want) {
				t.Fatalf("%s: found around its words %v, in the whole text %v\nof %q", r.name, got, want, text)
			}
			found += len(want)
			compared++
		}
		if found == 0 {
			t.Errorf("%s: none of the texts has a match", r.name)
		}
	}
	if compared < 7000 {
		t.Errorf("only %d texts compared", compared)
	}
}

// The same where a match is as long as one can be: what stands beside it and the
// end of the text count, and the end of what is read doesn't.
func TestRuleReadsNoByteTooFew(t *testing.T) {
	rng := rand.New(rand.NewSource(12))
	for _, expr := range []string{`\b[ab]{0,6}key[ab]{0,6}\b`, `\b[ab]{5}key`, `key[ab]{5}\b`, `\Bkey[ab]{3}(?:$|;)`, `(?:^|;)[ab]{5}key`, `(?:a|b;)?key(?:$|-)`, `[ab;]{0,4}?key[ab;]{0,4}?(?:-|$)`} {
		r := &rule{re: re(expr), keywords: []string{"key"}, reach: reach(expr, []string{"key"})}
		found := 0
		for range 20000 {
			var b strings.Builder
			for range rng.Intn(9) {
				b.WriteString([]string{"key", "a", "b", "ab", "aabba", "abababab", ";", "-"}[rng.Intn(8)])
			}
			text := b.String()
			got, want := r.around(text), r.re.FindAllStringSubmatchIndex(text, -1)
			if len(got)+len(want) > 0 && !reflect.DeepEqual(got, want) {
				t.Fatalf("%s: found around its word %v, in the whole text %v\nof %q", expr, got, want, text)
			}
			found += len(want)
		}
		if found < 100 {
			t.Errorf("%s: only %d matches", expr, found)
		}
	}
}

// sampleOf returns a text that x matches. Each repetition has its smallest or its
// largest number, or one between.
func sampleOf(rng *rand.Rand, x *syntax.Regexp) string {
	times := func(from, to int) string {
		n := []int{from, to, from + rng.Intn(to-from+1)}[rng.Intn(3)]
		var b strings.Builder
		for range n {
			b.WriteString(sampleOf(rng, x.Sub[0]))
		}
		return b.String()
	}
	switch x.Op {
	case syntax.OpLiteral:
		if s := string(x.Rune); x.Flags&syntax.FoldCase != 0 {
			return anyCase(rng, s)
		}
		return string(x.Rune)
	case syntax.OpCharClass:
		for { // a letter of ASCII, if there is one
			i := rng.Intn(len(x.Rune)/2) * 2
			if r := x.Rune[i] + rng.Int31n(min(x.Rune[i+1]-x.Rune[i], 200)+1); r < 0x80 || x.Rune[0] >= 0x80 || rng.Intn(20) == 0 {
				return string(r)
			}
		}
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return []string{"x", " ", "é", "密"}[rng.Intn(4)]
	case syntax.OpQuest:
		return times(0, 1)
	case syntax.OpRepeat:
		return times(x.Min, x.Max)
	case syntax.OpAlternate:
		return sampleOf(rng, x.Sub[rng.Intn(len(x.Sub))])
	}
	var b strings.Builder
	for _, sub := range x.Sub {
		b.WriteString(sampleOf(rng, sub))
	}
	return b.String()
}

// anyCase returns s with some letters in upper case.
func anyCase(rng *rand.Rand, s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x80 && rng.Intn(3) == 0 {
			return []rune(strings.ToUpper(string(r)))[0]
		}
		return r
	}, s)
}

// What a rule may read only a part for: every match has a word of it, and there
// is a longest one.
func TestReach(t *testing.T) {
	for _, tc := range []struct {
		expr, words string
		want        int
	}{
		{`okta-[a-f0-9]{8}`, "okta", 13},
		{`[\w.-]{0,50}?(?:okta) ?=`, "okta", 56},
		{`(?i)tla-[0-9]{8}`, "tla", 12},
		{`(?i)okta`, "okta", 6},          // the sign for kelvin is a k of three bytes
		{`(?i)okta[a-z]{2}`, "okta", 12}, //
		{`okta[^"]{2}`, "okta", 12},      // any letter
		{`\b(okta.{2})\b`, "okta", 12},
		{`live|test`, "live test", 4},
		{`((live|test)_[a-f]{3})`, "live_ test_", 8},
		{`linked[_-]?in:x`, "linkedin linked_in linked-in", 11},
		{`(?:new-relic|newrelic|new_relic)=`, "new-relic newrelic new_relic", 10},
		{`(?-i:[Ss]umo|SUMO)=`, "sumo", 5},
		{`(?:okta){2}`, "okta", 8},
		{`(?:okta)+`, "okta", 0},          // no longest
		{`okta-[a-f0-9]{8,}`, "okta", 0},  //
		{`okta.*x`, "okta", 0},            //
		{`(?:okta)?-[0-9]{8}`, "okta", 0}, // one without the word
		{`(?:okta){0,2}x`, "okta", 0},     //
		{`okta-1|[0-9]{8}`, "okta", 0},    //
		{`[a-z]{4}-[0-9]{8}`, "okta", 0},  //
		{`(?i)[\w]{4}`, "okta", 0},        //
	} {
		if got := reach(tc.expr, strings.Fields(tc.words)); got != tc.want {
			t.Errorf("%s with %s: %d, want %d", tc.expr, tc.words, got, tc.want)
		}
	}
}

// An expression that may begin with any 50 letters is tried at each letter
// of a long run in 50 ways. Each such rule reads only around its word, but for
// the one whose token has no longest length.
func TestSlowRulesReadAroundTheirWords(t *testing.T) {
	n := 0
	for _, r := range gitleaksRules() {
		if strings.Contains(r.re.String(), `[\w.-]{0,50}?`) {
			n++
			if r.reach == 0 && r.name != "gitleaks:yandex-access-token" {
				t.Errorf("%s reads every text that has one of %q in full", r.name, r.keywords)
			}
		}
	}
	if n < 90 {
		t.Errorf("only %d such rules", n)
	}
}

// A picture in a notebook, a font in a style sheet or a PDF in an answer is one
// long run of base64, in which the names of services stand by chance. A
// megabyte of it took 14 seconds, each time the file was read.
func TestTimeOfAPicture(t *testing.T) {
	const size = 256 << 10
	names := strings.Fields("okta etsy Sumo snyk adobe Jira sentry plaid looker Heroku linear")
	var picture strings.Builder
	picture.WriteString("iVBORw0KGgo")
	for i, name := range names {
		picture.WriteString(testkit.Entropy(size/len(names), uint64(i)) + name)
	}
	read := func(kind, data string) time.Duration {
		text := `{"cells": [{"cell_type": "code", "outputs": [{"data": {"` + kind + `": "` + data + `"}, "output_type": "display_data"}], "source": ["plt.show()"]}]}`
		best := time.Hour
		for range 3 {
			e, _ := newEngine(t, Config{})
			start := testkit.Spent()
			if _, err := e.Redact(text, ProfileDefault, store.Origin{Source: store.SourceFile}); err != nil {
				t.Fatal(err)
			}
			best = min(best, testkit.Spent()-start)
		}
		return best
	}
	words := read("text/plain", strings.Repeat("the plot shows the sales of all shops by month ", size/47))
	if took := read("image/png", picture.String()); took > 8*words {
		t.Errorf("a picture takes %v, %.0f times as long as words", took, float64(took)/float64(words))
	}
}

// A token is found wherever it stands: right at the edge of a long run of
// base64, before it or behind it, or with its name glued to one.
func TestTokenAtTheEdgeOfALongRun(t *testing.T) {
	run := testkit.Entropy(100<<10, 5)
	hexID := func(seed int64) string { // a UUID
		b := make([]byte, 16)
		rand.New(rand.NewSource(seed)).Read(b)
		return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
	}
	okta, snyk := "00"+testkit.Entropy(40, 6), hexID(7)
	for name, text := range map[string]string{
		"behind the run":           run + "\nokta_token = \"" + okta + "\"\n",
		"the name glued to it":     run + "okta_token=\"" + okta + "\"\n",
		"before it":                "okta_token = \"" + okta + "\"\n" + run,
		"before it, one space":     "okta_token=" + okta + " " + run,
		"between two":              run + " okta_token=" + okta + " " + run,
		"the first of many":        "okta_token=" + okta + "\n" + strings.Repeat("okta ", 2000) + run,
		"the last of many":         run + strings.Repeat(" okta", 2000) + "\nokta_token=" + okta + "\n",
		"fifty letters before":     run + " " + strings.Repeat("x", 50) + "okta_token=" + okta + "\n",
		"in a string of a picture": `{"image": "` + run + `", "okta_token": "` + okta + `"}`,
	} {
		res, _ := redactFresh(t, Config{}, text, ProfileDefault)
		testkit.AssertNoLeak(t, strings.ReplaceAll(res.Text, run, "<run>"), name, okta)
		text = strings.NewReplacer("okta", "snyk", okta, snyk).Replace(text)
		res, _ = redactFresh(t, Config{}, text, ProfileDefault)
		testkit.AssertNoLeak(t, strings.ReplaceAll(res.Text, run, "<run>"), name+", snyk", snyk)
	}
}
