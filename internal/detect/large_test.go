package detect

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// learnt returns an engine that has cut a large value: text, a file of
// profile p, holds it.
func learnt(t *testing.T, text string, p Profile, value string) (*Engine, *store.Store) {
	t.Helper()
	e, st := newEngine(t, Config{})
	res, err := e.Redact(text, p, store.Origin{Source: store.SourceFile, Ref: "a"})
	if err != nil {
		t.Fatal(err)
	}
	testkit.AssertNoLeak(t, res.Text, "its own file", value)
	if !strings.Contains(res.Text, cutText) {
		t.Fatalf("not cut: %.200q", res.Text)
	}
	return e, st
}

// cutsAs returns what Redact makes of text, with ¶ for every cut.
func cutsAs(t *testing.T, e *Engine, text string) string {
	t.Helper()
	res, err := e.Redact(text, ProfileDefault, store.Origin{Source: store.SourceSandbox})
	if err != nil {
		t.Fatal(err)
	}
	if res.Real() != text {
		t.Error("the spans don't give the text back")
	}
	return CutPattern.ReplaceAllString(res.Text, "¶")
}

func short(s string) string {
	if len(s) > 160 {
		return s[:80] + " … " + s[len(s)-80:]
	}
	return s
}

// A value over 8 KiB is no entry of the store. Its text is known where
// nothing says what it is: that is all git prints of a file.
func TestLargeValueKnownElsewhere(t *testing.T) {
	for kind, v := range map[string]string{
		"letters and digits": testkit.Entropy(9000, 301),
		"base64":             digits(9001, 302, alnum+"+/") + "=",
		"base64url":          digits(9000, 303, alnum+"-_"),
		"hex":                digits(9000, 304, "0123456789abcdef"),
		"signs":              digits(9000, 305, alnum+"!#$%*.~^_-"),
		"100 KB":             testkit.Entropy(100000, 306),
	} {
		e, _ := learnt(t, "APP_BLOB="+v+"\nMODE=x\n", ProfileSecretHeavy, v)
		changed := func(at int, by string) string { return v[:at] + by + v[at+1:] }
		for name, tc := range map[string]struct{ text, want string }{
			"itself":                        {v, "¶"},
			"in a diff":                     {"-APP_BLOB=" + v + "\n+APP_BLOB=\"\"\n", "-APP_BLOB=¶\n+APP_BLOB=\"\"\n"},
			"a diff's line":                 {"+" + v[:4000] + "\n-" + v[:4000] + "\n " + v[:4000] + "\n", "+¶\n-¶\n ¶\n"},
			"in color":                      {"\x1b[32m+\x1b[m\x1b[32m" + v + "\x1b[m\n", "\x1b[32m+\x1b[m\x1b[32m¶\x1b[m\n"},
			"in a blame":                    {"^f0a1b2c3 (A. Writer 2024-05-01 10:00:00 +0200 12) APP_BLOB=" + v + "\n", "^f0a1b2c3 (A. Writer 2024-05-01 10:00:00 +0200 12) APP_BLOB=¶\n"},
			"in grep -n":                    {"conf/app.txt:12:" + v + "\n", "conf/app.txt:12:¶\n"},
			"with CRLF":                     {"APP_BLOB=" + v + "\r\nMODE=x\r\n", "APP_BLOB=¶\r\nMODE=x\r\n"},
			"in quotes":                     {"see '" + v + "', it is new", "see '¶', it is new"},
			"in XML":                        {"<a>" + v + "</a>\n", "<a>¶</a>\n"},
			"in a string with escapes":      {`log("found:\n` + v + `\nand more")`, `log("found:\n¶\nand more")`},
			"in a list":                     {"(x," + v + ",y)", "(x,¶,y)"},
			"a hunk's header, cut at 80":    {"@@ -12,7 +12,7 @@ APP_BLOB=" + v[:71] + "\n", "@@ -12,7 +12,7 @@ APP_BLOB=¶\n"},
			"63 characters, and three dots": {"found " + v[4000:4063] + "...\n", "found ¶\n"},
			"without its first 40":          {"[" + v[40:] + "]\n", "[¶]\n"},
			"one character changed":         {"+APP_BLOB=" + changed(4000, "§") + "\n", "+APP_BLOB=¶\n"},
			"another there":                 {"+APP_BLOB=" + changed(4000, "0") + "\n", "+APP_BLOB=¶\n"},
			"one near its start":            {"+APP_BLOB=" + changed(5, "0") + "\n", "+APP_BLOB=¶\n"},
			"one near its end":              {"+APP_BLOB=" + changed(len(v)-9, "0") + "\n", "+APP_BLOB=¶\n"},
			"one more":                      {"+APP_BLOB=" + changed(4000, "00") + "\n", "+APP_BLOB=¶\n"},
			"wrapped at 64 and quoted":      {"> " + encWrap(v[:8960], 64, "\n> ") + "\n", strings.Repeat("> ¶\n", 140)},
			"wrapped at 100, a comment":     {"# " + encWrap(v[:9000], 100, "\n# ") + "\n", strings.Repeat("# ¶\n", 90)},
		} {
			if got := cutsAs(t, e, tc.text); got != tc.want {
				t.Errorf("%s, %s:\n got %q\nwant %q", kind, name, short(got), short(tc.want))
			}
		}
	}
}

// A value folded over lines, as git and others print its lines, joined, and
// wrapped in another way.
func TestLargeLinesKnownElsewhere(t *testing.T) {
	each := func(prefix string) func([]string) string {
		return func(ls []string) string { return prefix + strings.Join(ls, "\n"+prefix) + "\n" }
	}
	joined := func(sep string) func([]string) string {
		return func(ls []string) string { return "x = '" + strings.Join(ls, sep) + "'\n" }
	}
	for kind, tc := range map[string]struct {
		width, n int
		alphabet string
		file     string // §: the lines, indented
		profile  Profile
		judged   bool // else only its lines are known
	}{
		"a key":              {64, 9000, alnum + "+/", "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\n§\n-----END PGP PRIVATE KEY BLOCK-----\n", ProfileDefault, true},
		"a secret file's":    {76, 12000, alnum + "+/", "data: |\n§\nn: 1\n", ProfileSecretHeavy, true},
		"hex":                {80, 12000, "0123456789abcdef", "data: |\n§\nn: 1\n", ProfileSecretHeavy, true},
		"too large to judge": {76, 20000, alnum + "+/", "data: |\n§\nn: 1\n", ProfileDefault, false},
	} {
		v := digits(tc.n-7, 311, tc.alphabet) + digits(7, 312, tc.alphabet)
		ls := strings.Split(encWrap(v, tc.width, "\n"), "\n")
		e, st := learnt(t, strings.Replace(tc.file, "§", "    "+strings.Join(ls, "\n    "), 1), tc.profile, v)
		if len(st.Entries()) > 0 {
			t.Errorf("%s: %d entries", kind, len(st.Entries()))
		}
		cuts := func(prefix string, n int) string { return strings.Repeat(prefix+"¶\n", n) }
		for name, f := range map[string]struct {
			text, want string
			joined     bool // no line of it ends as one of the value does
		}{
			"added":                     {each("+  ")(ls), cuts("+  ", len(ls)), false},
			"taken away, indented":      {each("-    ")(ls), cuts("-    ", len(ls)), false},
			"around a change":           {" " + ls[3] + "\n-" + ls[4] + "\n+\n " + ls[5] + "\n", " ¶\n-¶\n+\n ¶\n", false},
			"in a blame":                {each("^f0a1b2c3 (A. Writer 2024-05-01 10:00:00 +0200 12)     ")(ls), cuts("^f0a1b2c3 (A. Writer 2024-05-01 10:00:00 +0200 12)     ", len(ls)), false},
			"in grep -n":                {each("a/b.txt:12:")(ls), cuts("a/b.txt:12:", len(ls)), false},
			"a comment, with CRLF":      {strings.ReplaceAll(each("# ")(ls), "\n", "\r\n"), strings.ReplaceAll(cuts("# ", len(ls)), "\n", "\r\n"), false},
			"added, not indented":       {each("+")(ls[len(ls)-9:]), cuts("+", 9), false},
			"its last two lines":        {each("+")(ls[len(ls)-2:]) + "+DONE\n", cuts("+", 2) + "+DONE\n", false},
			"its last line, changed":    {" " + ls[len(ls)-2] + "\n-" + ls[len(ls)-1] + "\n+none\n", " ¶\n-¶\n+none\n", false},
			"joined":                    {joined("")(ls), "x = '¶'\n", true},
			"line ends escaped":         {joined(`\n`)(ls), "x = '¶'\n", true},
			"escaped twice":             {joined(`\\n`)(ls), "x = '¶'\n", true},
			"CRLF escaped":              {joined(`\r\n`)(ls), "x = '¶'\n", true},
			"wrapped at 100 and quoted": {each("> ")(strings.Split(encWrap(v, 100, "\n"), "\n")), cuts("> ", (len(v)+99)/100), true},
		} {
			got := cutsAs(t, e, f.text)
			if want := f.want; got != want && (tc.judged || !f.joined) {
				t.Errorf("%s, %s:\n got %q\nwant %q", kind, name, short(got), short(want))
			}
		}
	}
}

// Text that is only cut because it was too much to judge, an image of a mail,
// is hidden where its lines stand again, and nowhere else: it is no secret
// anybody knows of. What is judged there is as before.
func TestUnjudgedBlockIsNoKnownValue(t *testing.T) {
	r := rand.New(rand.NewPCG(321, 1))
	raw := make([]byte, 15000)
	for i := range raw {
		raw[i] = byte(r.Uint32())
	}
	img := encStd("\x89PNG\r\n\x1a\n" + string(raw))
	ls := strings.Split(encWrap(img, 76, "\n"), "\n")
	mail := "Content-Transfer-Encoding: base64\n\n" + strings.Join(ls, "\n") + "\n\n--b--\n"
	e, st := learnt(t, mail, ProfileDefault, img)
	if got := cutsAs(t, e, "+"+strings.Join(ls, "\n+")+"\n"); strings.Trim(got, "+¶\n") != "" {
		t.Errorf("in a diff: %q", short(got))
	}
	if got := cutsAs(t, e, "x: |\n  "+strings.Join(ls[:100], "\n  ")+"\ny: 1\n"); got != "x: |\n  ¶\ny: 1\n" {
		t.Errorf("a part of it: %q", short(got))
	}
	for name, text := range map[string]string{
		"in one line":          img + "\n",
		"a data URI":           `<img src="data:image/png;base64,` + img + `">` + "\n",
		"another image's head": ls[0] + "\n" + encWrap(digits(4000, 322, alnum+"+/"), 76, "\n") + "\n",
	} {
		if got := cutsAs(t, e, text); got != text {
			t.Errorf("%s: %q", name, short(got))
		}
	}
	if hits := e.KnownHits("+" + strings.Join(ls, "\n+")); len(hits) > 0 {
		t.Errorf("%d known values", len(hits))
	}
	if hit := e.ScanKnown([]byte(mail)); hit != nil {
		t.Errorf("a known value in a stream: %+v", hit)
	}
	// Found by a rule after that, it is one.
	if _, err := e.RedactAs(strings.Join(ls, "\n"), marker.Token, "x", store.Origin{}); err != nil {
		t.Fatal(err)
	}
	if hit := e.ScanKnown([]byte(img)); hit == nil {
		t.Error("not known as a secret")
	} else if en, ok := st.Facts(hit.ID); !ok || en.Rule != "x" {
		t.Errorf("facts: %+v, %v", en, ok)
	}
}

// What is cut can hold ordinary text: code between the lines of a key, a
// list of words under a secret's name. That text is no known value: it stays
// readable in other files.
func TestTextInALargeValueStaysReadable(t *testing.T) {
	// The code is from the bundles of gitea and chatwoot.
	code := strings.Repeat(`var e=t.exports={};Object.defineProperty(e,"__esModule",{value:!0}),e.default=function(t,n){return t.hasOwnProperty(n)&&n.toLowerCase()!==t[n]};
	if (typeof window !== "undefined" && window.crypto && window.crypto.getRandomValues) {
		return base64.StdEncoding.EncodeToString([]byte(strings.TrimSpace(header)))
	github.com/prometheus/client_golang/prometheus/promhttp.InstrumentMetricHandler
	.VPSwitchTransitionEnterActiveContainerWrapper{transform:translateX(100%)}
`, 20)
	words := func(sep string, n int) string {
		list := strings.Fields("password dragon monkey letmein football sunshine princess welcome shadow superman trustno batman phoenix_live_dashboard_history_extra")
		var b strings.Builder
		for i := range n {
			b.WriteString(list[i%len(list)] + sep)
		}
		return b.String()
	}
	for name, text := range map[string]string{
		"code":                    code,
		"code in one line":        strings.ReplaceAll(code, "\n", ";"),
		"words, one a line":       words("\n", 4000),
		"words with commas":       words(",", 2000),
		"prose":                   limProse(9000),
		"foreign prose":           strings.Repeat("Die Schlüssel für das größere Gerät müssen überprüft werden. ", 200),
		"zeros in base64":         strings.Repeat(strings.Repeat("A", 76)+"\n", 300),
		"prose in base64":         encStd(limProse(9000)),
		"one piece over and over": strings.Repeat("0123456789abcdef", 600),
	} {
		for _, typ := range []marker.Type{marker.Token, marker.PrivateKey} {
			e, _ := newEngine(t, Config{})
			res, err := e.RedactAs(text, typ, "x", store.Origin{})
			if err != nil {
				t.Fatal(err)
			}
			if !IsCut(res.Text) {
				t.Fatalf("%s: not cut: %q", name, short(res.Text))
			}
			diff := "+  " + strings.ReplaceAll(strings.TrimSuffix(text, "\n"), "\n", "\n+  ") + "\n"
			fresh, _ := newEngine(t, Config{})
			if got, want := cutsAs(t, e, diff), cutsAs(t, fresh, diff); got != want {
				t.Errorf("%s:\n got %q\nwant %q", name, short(got), short(want))
			}
		}
	}
}

// Long text that is no secret stays as it is: before large values are known,
// and while each of its lines is looked through for their pieces.
func TestLongOrdinaryTextStays(t *testing.T) {
	r := rand.New(rand.NewPCG(351, 1))
	bin := func(n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(r.Uint32())
		}
		return string(b)
	}
	each := func(n int, line func(i int) string) string {
		var b strings.Builder
		for i := range n {
			b.WriteString(line(i))
		}
		return b.String()
	}
	code := `!function(e,t){"use strict";e.login=function(n){return t.post("/session",{user:n.user,password:n.password})},e.token=function(){return t.cookie("csrf_token")||null}}(window,jQuery);`
	img := encStd("\x89PNG\r\n\x1a\n" + bin(40000))
	mapped := encStd(`{"version":3,"sources":["src/login.js"],"sourcesContent":["` + limProse(90000) + `"],"mappings":"` + strings.Repeat("AAAA,SAASA,GAAG;", 4000) + `"}`)
	secret := testkit.Entropy(9000, 352)
	knows, _ := learnt(t, "BLOB="+secret+"\n", ProfileSecretHeavy, secret)
	for name, text := range map[string]string{
		"package-lock.json": "{\n  \"name\": \"web\",\n  \"packages\": {\n" + each(300, func(i int) string {
			return fmt.Sprintf("    \"node_modules/a%d\": {\n      \"version\": \"1.%d.0\",\n      \"resolved\": \"https://registry.npmjs.org/a%d/-/a%d-1.%d.0.tgz\",\n      \"integrity\": \"sha512-%s\"\n    },\n", i, i, i, i, i, encStd(bin(64)))
		}) + "    \"node_modules/z\": {}\n  }\n}\n",
		"yarn.lock": each(300, func(i int) string {
			return fmt.Sprintf("a%d@^1.%d.0:\n  version \"1.%d.0\"\n  resolved \"https://registry.yarnpkg.com/a%d/-/a%d-1.%d.0.tgz#%x\"\n  integrity sha512-%s\n\n", i, i, i, i, i, i, bin(20), encStd(bin(64)))
		}),
		"poetry.lock": "[[package]]\nname = \"cffi\"\nfiles = [\n" + each(300, func(i int) string {
			return fmt.Sprintf("    {file = \"cffi-1.%d.0-cp311-cp311-win32.whl\", hash = \"sha256:%x\"},\n", i, bin(32))
		}) + "]\n",
		"go.sum": each(300, func(i int) string {
			return fmt.Sprintf("example.org/a%d v1.%d.0 h1:%s\nexample.org/a%d v1.%d.0/go.mod h1:%s\n", i, i, encStd(bin(32)), i, i, encStd(bin(32)))
		}),
		"a bundle on one line":  "/*! login 1.2.3 */\n" + strings.Repeat(code, 300) + "\n",
		"an image in a page":    `<p>one</p><img alt="logo" src="data:image/png;base64,` + img + `"><p>two</p>` + "\n",
		"an image in a sheet":   `.logo{background:url("data:image/png;base64,` + img + `")}.a{color:red}` + "\n",
		"an image in a program": `export const logo = "` + img + `";` + "\n",
		"an image in JSON":      `{"cells": [{"data": {"image/png": "` + img + `"}, "n": 1}]}` + "\n",
		"a source map":          "a();\n//# sourceMappingURL=data:application/json;base64," + mapped + "\n",
	} {
		fresh, _ := newEngine(t, Config{})
		for when, e := range map[string]*Engine{"nothing is known": fresh, "a large value is": knows} {
			if got := cutsAs(t, e, text); got != text {
				i := 0
				for i < min(len(got), len(text)) && got[i] == text[i] {
					i++
				}
				t.Errorf("%s, %s: changed at %d: %q", name, when, i, got[max(0, i-60):min(len(got), i+100)])
			}
		}
	}
}

// A value of its own that stands in a large one, too, keeps its marker: a cut
// can't be sent to where the value belongs.
func TestValueInALargeOneKeepsItsMarker(t *testing.T) {
	v := testkit.Entropy(9000, 341)
	token := testkit.GitHub(342)
	e, st := learnt(t, "CREDS="+v+":"+token+"\n", ProfileSecretHeavy, v)
	for name, tc := range map[string][2]string{
		"by its shape":   {"+token " + token + "\n", token},
		"under its name": {"+DB_PASSWORD=" + v[200:240] + "\n", v[200:240]},
	} {
		res, err := e.Redact(tc[0], ProfileDefault, store.Origin{Source: store.SourceSandbox})
		if err != nil {
			t.Fatal(err)
		}
		en, ok := st.Find(tc[1])
		if !ok || res.Text != strings.Replace(tc[0], tc[1], en.Marker(), 1) {
			t.Errorf("%s: %q", name, res.Text)
		}
	}
}

// The large values are known after a restart: a file renamed in one session
// is projected in the next.
func TestLargeValueKnownAfterRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.bin")
	open := func() (*Engine, *store.Store) {
		st, err := store.Open(path, bytes.Repeat([]byte{4}, 32), "test")
		if err != nil {
			t.Fatal(err)
		}
		return New(st, Config{}), st
	}
	v := testkit.Entropy(9000, 351)
	e, st := open()
	if _, err := e.Redact("APP_BLOB="+v+"\n", ProfileSecretHeavy, store.Origin{Source: store.SourceFile, Ref: "a"}); err != nil {
		t.Fatal(err)
	}
	if err := st.Flush(); err != nil {
		t.Fatal(err)
	}
	e, st = open()
	if got := cutsAs(t, e, "x "+v+"\n"); got != "x ¶\n" {
		t.Errorf("after a restart: %q", short(got))
	}
	version := st.Version()
	if _, err := e.Redact("APP_BLOB="+v+"\n", ProfileSecretHeavy, store.Origin{}); err != nil {
		t.Fatal(err)
	}
	if st.Version() != version {
		t.Error("the value was registered again")
	}
}

// The user can say that a large value is no secret (fp on the console): it is
// readable then, where it was found too. Another one stays hidden.
func TestLargeValueLifted(t *testing.T) {
	v, w := testkit.Entropy(9000, 361), testkit.Entropy(9000, 362)
	env := "LOGO=" + v + "\nBLOB=" + w + "\n"
	e, st := learnt(t, env, ProfileSecretHeavy, w)
	if err := st.Exempt(st.ID(v)); err != nil {
		t.Fatal(err)
	}
	profile := map[string]Profile{env: ProfileSecretHeavy} // of the others: the default
	for text, want := range map[string]string{
		env:                                  env[:len("LOGO=")+len(v)] + "\nBLOB=¶\n",
		"see " + v + "\nand " + w + "\n":     "see " + v + "\nand ¶\n",
		"+" + v[:80] + "\n+" + w[:80] + "\n": "+" + v[:80] + "\n+¶\n",
	} {
		res, err := e.Redact(text, profile[text], store.Origin{Source: store.SourceFile, Ref: "a"})
		if err != nil {
			t.Fatal(err)
		}
		if got := CutPattern.ReplaceAllString(res.Text, "¶"); got != want {
			t.Errorf("got %q\nwant %q", short(got), short(want))
		}
	}
	if hits := e.KnownHits(v); len(hits) != 0 || e.ScanKnown([]byte(v)) != nil {
		t.Errorf("it is a known value: %+v", hits)
	}
	if len(e.KnownHits(w)) != 1 || e.ScanKnown([]byte(w)) == nil {
		t.Error("the other one is none")
	}
}

// Requests, streams and the lines the sandbox writes are checked for known
// values without the rules: for the large ones too.
func TestLargeValueHits(t *testing.T) {
	v := testkit.Entropy(9000, 361)
	ls := strings.Split(encWrap(testkit.Entropy(12000, 362), 64, "\n"), "\n")
	small := testkit.GitHub(363)
	e, st := learnt(t, "A="+v+"\nB="+small+"\nKEY: |\n  "+strings.Join(ls, "\n  ")+"\n", ProfileSecretHeavy, v)
	text := "a " + v + " b " + small + " c\n+" + strings.Join(ls, "\n+") + "\n"
	hits := e.KnownHits(text)
	if len(hits) != 3 || !hits[0].Large || hits[1].Large || !hits[2].Large {
		t.Fatalf("hits: %+v", hits)
	}
	for i, want := range []string{v, small, strings.Join(ls, "\n+")} {
		if got := text[hits[i].Start:hits[i].End]; got != want {
			t.Errorf("hit %d: %q", i, short(got))
		}
		if en, ok := st.Facts(hits[i].ID); !ok || en.Type != hits[i].Type || en.Ref != "a" {
			t.Errorf("hit %d: facts %+v, %v", i, en, ok)
		}
		if _, ok := st.Lookup(hits[i].ID); ok != !hits[i].Large {
			t.Errorf("hit %d is an entry: %v", i, ok)
		}
	}
	en, _ := st.Find(small)
	masked, _ := e.MaskKnown(text)
	if got, want := CutPattern.ReplaceAllString(masked, "¶"), "a ¶ b "+en.Marker()+" c\n+¶\n"; got != want {
		t.Errorf("masked: %q", short(got))
	}
	if again, hits := e.MaskKnown(masked); again != masked || len(hits) > 0 {
		t.Errorf("masked again: %+v", hits)
	}
	marked, _ := e.MarkKnown(text)
	if marked != strings.Replace(text, small, en.Marker(), 1) {
		t.Errorf("marked: %q", short(marked))
	}
}

// A stream is cut off when a window of a large value is complete, and what
// came of it by then was held back. The end of a message is not.
func TestLargeValueInAStream(t *testing.T) {
	v := testkit.Entropy(9000, 371)
	e, _ := learnt(t, "A="+v+"\n", ProfileSecretHeavy, v)
	for _, chunk := range []int{1, 7, 100, 5000} {
		s := e.NewKnownScanner()
		stream := "\x00\x01{\"text\":\"" + v[100:] + "\"}"
		var passed string
		found := false
		for i := 0; i < len(stream) && !found; i += chunk {
			found = s.Write([]byte(stream[i:min(len(stream), i+chunk)])) != nil
			if !found {
				passed = stream[:s.Safe()]
			}
		}
		if piece, leak := testkit.FindLeak(passed, v); !found || leak {
			t.Errorf("in chunks of %d: found %v, passed %q (%q)", chunk, found, short(passed), piece)
		}
	}
	s := e.NewKnownScanner()
	for _, msg := range []string{`{"type":"ping"}`, "ready\n", "\x00\x00\x00\x05hello"} {
		if n := s.Safe(); n != s.n {
			t.Fatalf("held before %q", msg)
		}
		if s.Write([]byte(msg)) != nil || s.Safe() != s.n {
			t.Errorf("%q is held back", msg)
		}
	}
}

// Large values cost about what the text costs: nothing holds them whole, and
// taking in one more doesn't build all anew.
func TestLargeValuesBounded(t *testing.T) {
	e, st := newEngine(t, Config{})
	start := testkit.Spent()
	huge := testkit.Entropy(16<<20, 381)
	if _, err := e.RedactAs(huge, marker.Token, "x", store.Origin{}); err != nil {
		t.Fatal(err)
	}
	e.knownValues()
	if took := testkit.Spent() - start; took > 15*time.Second {
		t.Errorf("16 MiB took %v", took)
	}
	start = testkit.Spent()
	const n = 2000
	for i := range n {
		if _, err := e.RedactAs(testkit.Entropy(9000, uint64(1000+i)), marker.Token, "x", store.Origin{}); err != nil {
			t.Fatal(err)
		}
		e.knownValues()
	}
	if took := testkit.Spent() - start; took > 15*time.Second {
		t.Errorf("%d values took %v", n, took)
	}
	l := e.knownValues().large
	sums := 0
	for _, s := range l.sets {
		sums += len(s.sums)
	}
	if len(l.vals) != n+1 || len(l.sets) > 24 || sums > (16<<20+n*9000)/largeWin+n*2 {
		t.Errorf("%d values, %d sets, %d sums", len(l.vals), len(l.sets), sums)
	}
	if len(st.Entries()) > 0 {
		t.Errorf("%d entries", len(st.Entries()))
	}
	text := []byte(strings.Repeat(limProse(1000)+digits(1000, 382, alnum)+"\n", 2000))
	start = testkit.Spent()
	if hit := e.ScanKnown(text); hit != nil {
		t.Errorf("a hit in other text: %+v", hit)
	}
	if hits := l.find(string(text), true); len(hits) > 0 {
		t.Errorf("%d hits in other text", len(hits))
	}
	if took := testkit.Spent() - start; took > 5*time.Second {
		t.Errorf("4 MB of other text took %v", took)
	}
}

// The sums are keyed: another store has others for the same text. And a
// window's sum is the same whatever was before it.
func TestSums(t *testing.T) {
	a, b := newSummer(1<<40+12345), newSummer(1<<50+54321)
	v := testkit.Entropy(300, 391)
	if a.of(v[:largeWin]) == b.of(v[:largeWin]) {
		t.Error("two keys, one sum")
	}
	sum := a.of(v[:largeWin])
	for i := largeWin; i < len(v); i++ {
		sum = a.roll(sum, v[i], a.out[v[i-largeWin]])
		if want := a.of(v[i-largeWin+1 : i+1]); sum != want {
			t.Fatalf("at %d: %x, want %x", i, sum, want)
		}
	}
	var seen []uint64
	r := rand.New(rand.NewPCG(392, 1))
	for range 100000 {
		x, y := r.Uint64()&sumMod, r.Uint64()&sumMod
		if x == sumMod || y == sumMod {
			continue
		}
		seen = append(seen, mulMod(x, y))
	}
	if slices.ContainsFunc(seen, func(n uint64) bool { return n >= sumMod }) {
		t.Error("a product isn't reduced")
	}
	if got := mulMod(sumMod-1, sumMod-1); got != 1 {
		t.Errorf("(-1)² = %d", got)
	}
}
