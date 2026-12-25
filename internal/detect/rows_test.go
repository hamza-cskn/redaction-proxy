package detect

import (
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// card returns a number of 16 digits that is one of a card.
func card(fifteen string) string {
	for d := '0'; ; d++ {
		if luhn(fifteen + string(d)) {
			return fifteen + string(d)
		}
	}
}

// iban returns an account number of country with its two check digits.
func iban(country, account string) string {
	for a := '0'; a <= '9'; a++ {
		for b := '0'; b <= '9'; b++ {
			if v := country + string(a) + string(b) + account; ibanOK(v, 0, len(v)) {
				return v
			}
		}
	}
	panic("no check digits for " + account)
}

// rowsScan returns text with each value that is found in it as #, and the
// store: known are values it has from elsewhere.
func rowsScan(t *testing.T, text string, p Profile, known ...string) (string, *store.Store) {
	t.Helper()
	e, st := newEngine(t, Config{})
	for _, v := range known {
		if _, err := st.Register(v, marker.Password, store.Origin{}); err != nil {
			t.Fatal(err)
		}
	}
	var b strings.Builder
	at := 0
	for _, f := range e.Scan(text, p) {
		b.WriteString(text[at:f.Start] + "#")
		at = f.End
	}
	if _, err := e.Redact(text, p, store.Origin{}); err != nil {
		t.Fatal(err)
	}
	return b.String() + text[at:], st
}

// rowsWrap returns the lines of s, n characters each.
func rowsWrap(s string, n int) []string { return strings.Split(encWrap(s, n, "\n"), "\n") }

// rowsHidden checks that not one of lines, the pieces of a value, is left in
// got: not even a short one on a line of its own.
func rowsHidden(t *testing.T, gap testkit.Gap, name, got string, lines []string) {
	t.Helper()
	left := ""
	for l := range strings.Lines(got) {
		if l = strings.TrimSpace(l); slices.Contains(lines, l) {
			left = l
		}
	}
	testkit.Check(t, gap, left == "", "%s: a piece of %d characters of the value is left in %q", name, len(left), got)
}

// A table with one column is a word and a value on each line below it. All of
// it was one stand-in, as wrapped base64 is: the sandbox saw neither the
// column's name nor how many rows there are. It was so for whatever a rule
// finds and for every known value, not for personal data alone.
func TestRowsOfOneColumn(t *testing.T) {
	pw := "Pw" + testkit.Entropy(14, 3)
	for name, v := range map[string][2]string{
		"card":          {card("552879000000000"), card("411111111111112")},
		"iban":          {iban("TR", "0006100519786457841326"), iban("DE", "370400440532013001")},
		"ssn":           {"536-22-" + "8145", "536-22-" + "8146"},
		"phone":         {"+90532418" + "2736", "+90532418" + "2737"},
		"token":         {testkit.GitHub(1), testkit.GitHub(2)},
		"access_key_id": {"AKIA" + strings.ToUpper(testkit.Entropy(16, 4)), "AKIA" + strings.ToUpper(testkit.Entropy(16, 5))},
		"password":      {pw, pw}, // known from another file
	} {
		for form, text := range map[string]string{
			"one row":             name + "\n" + v[0] + "\n",
			"two rows":            name + "\n" + v[0] + "\n" + v[1] + "\n",
			"the same twice":      name + "\n" + v[0] + "\n" + v[0] + "\n",
			"no name":             v[0] + "\n" + v[1] + "\n",
			"CRLF":                name + "\r\n" + v[0] + "\r\n" + v[1] + "\r\n",
			"indented":            "  " + name + "\n  " + v[0] + "\n  " + v[1] + "\n",
			"a word on each side": "note\n" + name + "\n" + v[0] + "\n" + v[1] + "\nend\n",
			"a word in between":   v[0] + "\n" + name + "\n" + v[1] + "\n",
			"names around":        "tcp-backlog\nrepl-mptcp\n" + v[0] + "\nmax_retry_count\n" + v[1] + "\ndb_cfg_xz\n",
			"no last line end":    name + "\n" + v[0] + "\n" + v[1],
			"documents of YAML":   "---\n" + v[0] + "\n---\n" + v[1] + "\n---\n",
			"under a line drawn":  name + "\n----------\n" + v[0] + "\n" + v[1] + "\n----------\nend\n",
			"a diff, all new":     "@@ -0,0 +1,3 @@\n+" + name + "\n+" + v[0] + "\n+" + v[1] + "\n",
			"a diff, one changed": "@@ -1,3 +1,3 @@\n " + name + "\n-" + v[0] + "\n+" + v[1] + "\n " + v[0] + "\n",
			"a diff, one gone":    "@@ -1,3 +1,2 @@\n " + name + "\n-" + v[0] + "\n " + v[1] + "\n",
		} {
			if strings.HasPrefix(form, "a diff") && (name == "ssn" || name == "phone") {
				continue // the sign makes a phone number of the one, and none of the other
			}
			for _, p := range []Profile{ProfileDefault, ProfileSecretHeavy} {
				got, st := rowsScan(t, text, p, pw)
				if want := strings.NewReplacer(v[0], "#", v[1], "#").Replace(text); got != want {
					t.Errorf("%s, %s, %v: %q, want %q", name, form, p, got, want)
				}
				// What the store learns is the value of a row, no more.
				for _, en := range st.Entries() {
					if en.Value != pw && en.Value != v[0] && en.Value != v[1] {
						t.Errorf("%s, %s: the store holds a value of %d characters that is no row", name, form, len(en.Value))
					}
				}
			}
		}
	}
}

// A line that is no value and no word can be a piece of one, so with it a list
// is one stand-in as before, but for the words at its top. Of a number alone
// that is dear: a list of numbers with one in it that is a card's by chance.
func TestRowsWithAnUnknownLine(t *testing.T) {
	a, b := testkit.GitHub(91), testkit.GitHub(92)
	for name, c := range map[string]struct{ text, want string }{
		"in a list of tokens":  {"token\n" + a + "\nref20391\n" + b + "\n", "token\n#\nref20391\n#\n"},
		"in a list of numbers": {"10000001\n10000002\n" + card("552879000000000") + "\n10000003\n", "10000001\n10000002\n#\n10000003\n"},
	} {
		got, _ := rowsScan(t, c.text, ProfileDefault)
		testkit.Check(t, testkit.FalsePositive, got == c.want, "%s: %q", name, got)
	}
	if got, _ := rowsScan(t, "token\n"+a+"\nref20391\n"+b+"\n", ProfileDefault); got != "token\n#\n" {
		t.Errorf("the name of the column or the unknown line: %q", got)
	}
}

// The forms in which the line above a value never was in its stand-in: the
// name, the value or a line beside it has a character that base64 lacks.
func TestRowsAboveOtherValues(t *testing.T) {
	gh, ssn, c := testkit.GitHub(11), "536-22-"+"8145", card("552879000000000")
	for name, text := range map[string]string{
		"a JWT":             "token\n" + testkit.JWT(`{"alg":"HS256"}`, `{"sub":"1234567890"}`, testkit.Entropy(43, 12)) + "\nend\n",
		"an address":        "host\n54.12.34.56\nend\n",
		"an e-mail address": "contact\nalice@" + "corp-mail.io\nend\n",
		"a second column":   "ad,card\nAyse," + c + "\nVeli," + c + "\n",
		"an ID before it":   "id,ssn\n1," + ssn + "\n2," + ssn + "\n",
		"a name of two":     "card number:\n" + c + "\nend\n",
		"quotes":            "\"token\"\n\"" + gh + "\"\n\"" + gh + "\"\n",
		"a blank line":      "token\n\n" + gh + "\n\nend\n",
	} {
		got, _ := rowsScan(t, text, ProfileDefault)
		if n := strings.Count(text, "\n"); strings.Count(got, "\n") != n || strings.Split(got, "\n")[0] != strings.Split(text, "\n")[0] || !strings.Contains(got, "#") {
			t.Errorf("%s: %q", name, got)
		}
	}
	// A password in a URL.
	pw := testkit.Entropy(16, 13)
	if got, _ := rowsScan(t, "url\npostgres://app:"+pw+"@db.example.com/app\nend\n", ProfileDefault); !strings.HasPrefix(got, "url\npostgres://app:#@") || !strings.HasSuffix(got, "\nend\n") {
		t.Errorf("a password in a URL: %q", got)
	}
}

// What the table must not cost: a value that is wrapped over lines is one, and
// no line of it is left. The word above it is none of it.
func TestWrappedValueBelowAWord(t *testing.T) {
	tok := testkit.GitHub(7)
	sk := "sk-ant-api03-" + testkit.Entropy(93, 71) + "AA"
	text := encStd("the deploy token of the shop is " + tok + ", keep it safe and tell nobody about it")
	doc := encStd(`{"apiKey":"` + tok + `","region":"eu-central-1","note":"` + strings.Repeat("a note ", 9) + `"}`)
	acc, key := iban("TR", "0006100519786457841326"), "AKIA"+strings.ToUpper(testkit.Entropy(16, 72))
	fold := func(s string, n int) string { return encWrap(s, n, "\n") }
	for name, c := range map[string]struct{ head, value, end string }{
		"a token in two lines":              {"token\n", fold(tok, 26), "\n"},
		"one in three":                      {"token\n", fold(tok, 24), "\nend\n"},
		"a longer one at 64 columns":        {"token\n", fold(sk, 64), "\nend\n"},
		"at 80 columns, CRLF":               {"token\r\n", encWrap(sk, 80, "\r\n"), "\r\nend\r\n"},
		"in a literal block of YAML":        {"value: |\n  ", encWrap(sk, 40, "\n  "), "\nother: x\n"},
		"in a folded block of YAML":         {"value: >-\n    ", encWrap(sk, 60, "\n    "), "\nother: x\n"},
		"under a key of YAML":               {"value: ", encWrap(sk, 60, "\n  "), "\nother: x\n"},
		"base64 of a text":                  {"note\n", fold(text, 40), "\n"},
		"base64 of a document, 64 columns":  {"config\n", fold(doc, 64), "\nend\n"},
		"base64 of a document, 76 columns":  {"config\r\n", encWrap(doc, 76, "\r\n"), "\r\nend\r\n"},
		"base64 under two words":            {"README\nnotes\n", fold(text, 60), "\nEOF\n"},
		"base64 under a key":                {"note: ", fold(text, 60), "\nother: x\n"},
		"base64 under a word, indented":     {"note\n    ", encWrap(text, 60, "\n    "), "\n"},
		"a token and a line nobody knows":   {"token\n", testkit.GitHub(8) + "\nk3" + testkit.Entropy(20, 9), "\n"},
		"base64 whose first line is a word": {"", "Password\n" + fold(encStd("s3: "+tok+" and "+tok), 8), "\n"},
		"a line above it that is no word":   {"", "k3" + testkit.Entropy(20, 9) + "\n" + testkit.GitHub(8), "\n"},
		"a word as wide as the lines below": {"", strings.Repeat("a", 40) + "\n" + fold(text, 40), "\n"},
		// Rules that ask for the edge of a word found nothing behind one.
		"an account number":     {"iban\n", fold(acc, 13), "\n"},
		"an access key ID":      {"access_key_id\n", fold(key, 10), "\nend\n"},
		"an account number, up": {"", fold(acc, 13), "\n"},
	} {
		if got, _ := rowsScan(t, c.head+c.value+c.end, ProfileDefault); got != c.head+"#"+c.end {
			t.Errorf("%s: %q, want %q", name, got, c.head+"#"+c.end)
		}
	}
	// Base64 of no text is found by the known value in it, which doesn't say
	// where the run starts: the word stays hidden with it.
	bin := fold(encStd("\xff\xfe\x00 "+tok+" \x00\x01 and some more"), 32)
	got, _ := rowsScan(t, "note\n"+bin+"\n", ProfileDefault, tok)
	rowsHidden(t, testkit.Works, "base64 of no text", got, strings.Split(bin, "\n"))
	testkit.Check(t, testkit.FalsePositive, got == "note\n#\n", "the word above base64 of no text is hidden: %q", got)
}

// A value beside a wrapped one doesn't end what is hidden: the wrapped one is
// seldom found with the other in front of it or behind it, and is hidden with
// the block all the same. With an exception for numbers of a fixed form (a
// phone number says where it ends) each of these was in clear.
func TestWrappedValueBesideAnother(t *testing.T) {
	tok := testkit.GitHub(21)
	sk := "sk-ant-api03-" + testkit.Entropy(93, 22) + "AA"
	text := encStd("the deploy token of the shop is " + tok + ", keep it safe and tell nobody about it, not even at night")
	pw := testkit.Entropy(18, 23)
	for what, near := range map[string]string{
		"phone": "+90532418" + "2736", "card": card("552879000000000"), "ssn": "536-22-" + "8145",
		"iban": iban("TR", "0006100519786457841326"), "token": testkit.GitHub(24), "known": pw,
	} {
		for name, lines := range map[string][]string{
			"a token":              rowsWrap(tok, 26),
			"a longer one":         rowsWrap(sk, 64),
			"base64 at 64 columns": rowsWrap(text, 64),
			"base64 at 76 columns": rowsWrap(text, 76),
			"base64, narrow":       rowsWrap(text, 16),
			"hex":                  rowsWrap(digits(64, 25, "0123456789abcdef")+digits(64, 26, "0123456789abcdef"), 64),
		} {
			value := strings.Join(lines, "\n")
			for form, text := range map[string]string{
				"above":           near + "\n" + value + "\n",
				"below":           value + "\n" + near + "\n",
				"with a word":     near + "\nnote\n" + value + "\nend\n",
				"between two":     near + "\n" + value + "\n" + near + "\n",
				"under a heading": "note\n" + value + "\n" + near + "\n",
				"CRLF":            strings.ReplaceAll(near+"\n"+value+"\n", "\n", "\r\n"),
			} {
				got, _ := rowsScan(t, text, ProfileDefault, pw)
				rowsHidden(t, testkit.Works, name+" beside a "+what+", "+form, got, lines)
			}
		}
	}
}

// The first line of a wrapped value can be shorter than the others and read as
// a word (a key's prefix, a passphrase): it is found with the lines below it
// or not at all, so it is no name above them.
func TestFirstPieceReadsAsAWord(t *testing.T) {
	alnum := func(n int, seed uint64) string { return testkit.Entropy(n, seed) }
	doc := encStd(`{"apiKey":"` + testkit.GitHub(31) + `","region":"eu-central-1"}`)
	for name, c := range map[string]struct {
		first, rest string
		known       bool
	}{
		"glpat-":            {"glpat-", alnum(20, 32), false},
		"glpat- and three":  {"glpat-" + "NRO", alnum(17, 33), false},
		"sk-ant-":           {"sk-ant-", "api03-" + alnum(93, 34) + "AA", false},
		"sk-ant-api":        {"sk-ant-api", "03-" + alnum(93, 35) + "AA", false},
		"ghp_":              {"ghp_", alnum(36, 36), false},
		"github_pat_":       {"github_pat_" + "abc", alnum(19, 37) + "_" + alnum(59, 38), false},
		"AGE-SECRET-KEY":    {"AGE-SECRET-KEY", "-1" + digits(58, 39, "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L"), false},
		"xoxb-":             {"xoxb-", digits(12, 40, "0123456789") + "-" + digits(12, 41, "0123456789") + "-" + alnum(24, 42), false},
		"base64":            {doc[:4], doc[4:], false},
		"base64, uneven":    {doc[:3], doc[3:], false},
		"a known password":  {"correct-horse-b", "attery-staple-" + alnum(20, 43), true},
		"a known one, Pass": {"Passwor", "d" + alnum(39, 44), true},
	} {
		var known []string
		if c.known {
			known = []string{c.first + c.rest}
		}
		lines := append([]string{c.first}, rowsWrap(c.rest, 40)...)
		for form, text := range map[string]string{
			"alone":      strings.Join(lines, "\n") + "\n",
			"in a list":  strings.Join(lines, "\n") + "\n" + testkit.GitHub(45) + "\n",
			"with words": "note\ntoken\n" + strings.Join(lines, "\r\n") + "\nend\n",
			"indented":   "value: |\n  " + strings.Join(lines, "\n  ") + "\nother: x\n",
		} {
			got, _ := rowsScan(t, text, ProfileDefault, known...)
			rowsHidden(t, testkit.Works, name+", "+form, got, lines)
		}
	}
	// Known gap: wrapped at a few letters all of its pieces can read as words.
	// Alone it is found joined. Above another value it was hidden by that one's
	// stand-in, which it isn't any more.
	id := "AKIA" + digits(16, 46, "ABCDEFGHIJKLMNOPQRSTUVWXYZ")
	lines := append([]string{id[:4]}, rowsWrap(id[4:], 6)...)
	for below, gap := range map[string]testkit.Gap{"": testkit.Works, card("552879000000000") + "\n": testkit.Leak} {
		got, _ := rowsScan(t, strings.Join(lines, "\n")+"\n"+below, ProfileDefault)
		rowsHidden(t, gap, "an access key ID, six letters in a line", got, lines)
	}
}

// The last line of a wrapped value can read as a word or a number, and those
// below a value are none of it (TestBehaviorLimWordsBelowASecret). A value whose
// other lines are too short for its form is found only with it: all of it was
// in clear.
func TestLastPieceReadsAsAWord(t *testing.T) {
	acc := iban("TR", "0006100519786457841326")
	for name, c := range map[string][]string{
		"an account number":              {acc[:20], acc[20:]},
		"an account number, three lines": {acc[:10], acc[10:20], acc[20:]},
		"an access key ID":               {"AKIA" + strings.ToUpper(testkit.Entropy(11, 51)) + "7", "QKXW"},
		"an npm token":                   {"npm_" + testkit.Entropy(29, 52), "abcdefg"},
		"an age key":                     {"AGE-SECRET-KEY-1" + digits(53, 53, "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L"), "QPZRY"},
	} {
		value := strings.Join(c, "\n")
		for form, f := range map[string]struct{ head, end string }{
			"alone":            {"", "\n"},
			"a word above":     {"token\n", "\n"},
			"a word below":     {"", "\nend\n"},
			"words around":     {"note\ntoken\n", "\nend\nEOF\n"},
			"no last line end": {"", ""},
			"under a key":      {"note: ", "\n"},
		} {
			got, _ := rowsScan(t, f.head+value+f.end, ProfileDefault)
			if want := f.head + "#" + f.end; got != want {
				t.Errorf("%s, %s: %q, want %q", name, form, got, want)
			}
		}
		if got, _ := rowsScan(t, "token\r\n"+strings.Join(c, "\r\n")+"\r\nend\r\n", ProfileDefault); got != "token\r\n#\r\nend\r\n" {
			t.Errorf("%s, CRLF: %q", name, got)
		}
	}
	// In quotes that close behind it, it is of the value, and two rows are two.
	a, b := testkit.GitHub(55), testkit.GitHub(56)
	for text, want := range map[string]string{
		"token = \"" + a + "\nIg\"\n":                 "token = \"#\"\n",
		"token = \"" + a + "\n  Ig\"\nend\n":          "token = \"#\"\nend\n",
		"token = '" + a + "\nword\n" + b + "'\nend\n": "token = '#'\nend\n",
		"TOKENS=\"" + a + "\n" + b + "\"\nend\n":      "TOKENS=\"#\n#\"\nend\n",
	} {
		if got, _ := rowsScan(t, text, ProfileDefault); got != want {
			t.Errorf("in quotes: %q, want %q", got, want)
		}
	}
	// Found without it, the value ends above it: up to seven characters of a
	// token that can be longer are left, as nothing tells them from a word.
	got, _ := rowsScan(t, testkit.GitHub(54)[:33]+"\nabcdefg\n", ProfileDefault)
	testkit.Check(t, testkit.Leak, got == "#\n", "the end of a token is left: %q", got)
}

// That goes for every line above a word, however many there are.
func TestLastPieceBehindManyLines(t *testing.T) {
	acc := iban("TR", "0006100519786457841326")
	line := "c29tZXRoaW5n\nend\n\n"
	many := strings.Repeat(line, maxDecodedBytes/len(line))
	if got, _ := rowsScan(t, many+acc[:20]+"\n"+acc[20:]+"\n", ProfileDefault); got != many+"#\n" {
		t.Errorf("%q behind %d bytes", strings.TrimPrefix(got, many), len(many))
	}
}

// A line above a value or between two that can be a secret is no name: it stays
// hidden with the value, as a line that nobody knows does. Letters that read as
// no text and a passphrase stay hidden below one too.
func TestNoNameAboveAValue(t *testing.T) {
	gh, num := testkit.GitHub(61), card("552879000000000")
	for name, c := range map[string]struct {
		line  string
		below testkit.Gap // whether it is hidden below the value too
	}{
		"a passphrase":              {"correct-horse-battery-staple", testkit.Works},
		"one with short words":      {"winter-is-coming-to-the-north", testkit.Works},
		"an app password":           {"qwmxkrtpzvbnlkjh", testkit.Works},
		"a TOTP secret of letters":  {"JBSWYKDPEHPKPXPA", testkit.Works},
		"one of a phone's vendor":   {"qwmx-krtp-zvbn-lkjh", testkit.Works},
		"a password with a digit":   {"hunter2x", testkit.Works},
		"three characters":          {"x7Q", testkit.Works},
		"a PIN":                     {"482913", testkit.Leak}, // a number below a value is none of it
		"a password of eight signs": {"Kj_4-zQ9", testkit.Works},
	} {
		for _, v := range []string{gh, num} {
			for form, text := range map[string]string{
				"above":           c.line + "\n" + v + "\n",
				"above, two rows": c.line + "\r\n" + v + "\r\n" + v + "\r\n",
				"between":         v + "\n" + c.line + "\n" + v + "\n",
				"below a word":    "note\n" + c.line + "\n" + v + "\n",
			} {
				got, _ := rowsScan(t, text, ProfileDefault)
				rowsHidden(t, testkit.Works, name+", "+form, got, []string{c.line})
			}
			got, _ := rowsScan(t, v+"\n"+c.line+"\n", ProfileDefault)
			rowsHidden(t, c.below, name+", below", got, []string{c.line})
		}
	}
	// Names that read like one of these are hidden with the value as well.
	for _, line := range []string{"server2", "aws-access-key", "2"} {
		got, _ := rowsScan(t, line+"\n"+gh+"\n", ProfileDefault)
		testkit.Check(t, testkit.FalsePositive, got == line+"\n#\n", "the name %s is hidden: %q", line, got)
	}
}

// A name says where its value starts, not that it ends with the line: a
// passphrase goes on below, wrapped or broken at a hyphen, and what is there
// reads as any other words. It stays hidden, up to a line that is no word; what
// stands below a value that is no word is none of it (TestBehaviorLimWordsBelowASecret).
func TestPassphraseBehindANameGoesOnBelow(t *testing.T) {
	pass := []string{"correct", "horse", "battery", "staple"}
	whole := strings.Join(pass, "-")
	for name, c := range map[string]struct{ text, want string }{
		"a word on each line":         {"PASSWORD=" + strings.Join(pass, "\n") + "\n\nend\n", "PASSWORD=#\n\nend\n"},
		"wrapped in a word":           {"password = " + whole[:17] + "\n" + whole[17:] + "\n", "password = #\n"},
		"wrapped, CRLF":               {"password = " + whole[:17] + "\r\n" + whole[17:] + "\r\n", "password = #\r\n"},
		"wrapped below its name":      {"PASSWORD=\n" + whole[:17] + "\n" + whole[17:] + "\n", "PASSWORD=\n#\n"},
		"of a header":                 {"X-Api-Key: " + whole[:17] + "\n" + whole[17:] + "\n", "X-Api-Key: #\n"},
		"broken at a hyphen":          {"password = " + whole[:14] + "\n" + whole[14:] + "\nend\n", "password = #\nend\n"},
		"broken in a list of YAML":    {"password: " + whole[:14] + "\n  " + whole[14:] + "\n", "password: #\n  #\n"}, // it is one of two lines there (lines.go)
		"broken below its name":       {"PASSWORD=\n" + whole[:14] + "\n" + whole[14:] + "\n", "PASSWORD=\n#\n"},
		"broken behind a number":      {"password = Winter2024-\nPasswort\nend\n", "password = #\nend\n"},
		"above a token":               {"KEY=" + whole[:17] + "\n" + whole[17:] + "\n" + testkit.GitHub(62) + "\n", "KEY=#\n"},
		"below its name, and a token": {"KEY=\n" + whole[:17] + "\n" + whole[17:] + "\n" + testkit.GitHub(62) + "\n", "KEY=\n#\n"},
		"a token, whole, and a word":  {"token = " + testkit.GitHub(62) + "\nhorse\n", "token = #\nhorse\n"},
		"a token, whole, and another": {"token = " + testkit.GitHub(62) + "\nhorse\n" + testkit.GitHub(63) + "\n", "token = #\nhorse\n#\n"},
	} {
		if got, _ := rowsScan(t, c.text, ProfileDefault); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	// Without a name nobody finds a wrapped one, known as it may be: its pieces
	// read as words. Above a token it is hidden with that if one of them reads
	// as a passphrase itself; before, any was, by chance.
	names := "winter-is-coming-to-the-north"
	for _, c := range []struct {
		name, first, second, below string
		gap                        testkit.Gap
	}{
		{"alone", whole[:17], whole[17:], "end", testkit.Leak},
		{"above a token", whole[:17], whole[17:], testkit.GitHub(64), testkit.Works},
		{"in pieces like names, above a token", names[:21], names[21:], testkit.GitHub(64), testkit.Leak},
	} {
		got, _ := rowsScan(t, "note\n"+c.first+"\n"+c.second+"\n"+c.below+"\n", ProfileDefault, c.first+c.second)
		testkit.Check(t, c.gap, !strings.Contains(got, c.first) && !strings.Contains(got, c.second),
			"a known passphrase, wrapped, %s: %q", c.name, got)
	}
	// So code below a word that a name makes a secret is in its stand-in.
	for name, c := range map[string]struct{ text, want string }{
		"chatwoot/chatwoot: lib/integrations/google_translate/client.rb": {
			"      config.credentials = credentials\n    end\n  end\nend\n",
			"      config.credentials = #\n    end\n  end\nend\n"},
		"mastodon/mastodon: spec/workers/web/push_notification_worker_spec.rb": {
			"      Rails.configuration.x.vapid.public_key = original_public\n    end\n\n    before do\n",
			"      Rails.configuration.x.vapid.public_key = #\n    end\n\n    before do\n"},
	} {
		got, _ := rowsScan(t, c.text, ProfileDefault)
		testkit.Check(t, testkit.FalsePositive, got == c.want, "%s: %q", name, got)
	}
}

// In a secret file what only looks random is a value too, and says nothing
// about where it starts or ends. Whether such a run is found depended on how
// long the word above it is: with one of three letters in four it didn't
// decode, and was in clear.
func TestRowsInASecretFile(t *testing.T) {
	for n := range 4 {
		lines := rowsWrap(encStd(digits(75+n, 81, "\x00\x07\x1f\x80\x9c\xe3\xff\xabqZ")), 64)
		for _, head := range []string{"", "ca\n", "key\n", "note\n", "token\n", "secret\n", "config\nnote\n"} {
			got, _ := rowsScan(t, head+strings.Join(lines, "\n")+"\n", ProfileSecretHeavy)
			rowsHidden(t, testkit.Works, "under "+head, got, lines)
		}
	}
}
