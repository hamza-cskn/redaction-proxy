package detect

import (
	"cmp"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// Where decoding stops (decode.go): the depth, the size of one encoded run,
// the printable check, the decoded bytes per scan; and what the scanner
// does with inputs built to make it slow. A case that wants a secret found
// beyond a limit carries a leak mark: the limit is where the leak starts.

// limProse returns n bytes of harmless text.
func limProse(n int) string {
	const s = "The quick brown fox jumps over the lazy dog and keeps running through the field. "
	return strings.Repeat(s, n/len(s)+1)[:n]
}

// limRedact redacts text with a fresh engine and returns the output and the
// time it took.
func limRedact(t *testing.T, text string) (string, time.Duration) {
	t.Helper()
	return limRedactFile(t, "", text)
}

func limRedactFile(t *testing.T, name, text string) (string, time.Duration) {
	t.Helper()
	e, st := newEngine(t, Config{})
	start := testkit.Spent()
	res, err := e.RedactFile(name, text, ProfileDefault, store.Origin{})
	if err != nil {
		t.Fatalf("Redact: %v", err)
	}
	took := testkit.Spent() - start
	return standin.Markers(st, res.Text), took
}

// limGone wants no piece of secret left after redacting text. Unlike
// expectRedacted it doesn't print the output, which here can be megabytes.
func limGone(t *testing.T, gap testkit.Gap, text, secret string) {
	t.Helper()
	out, _ := limRedact(t, text)
	_, left := testkit.FindLeak(out, secret)
	testkit.Check(t, gap, !left, "the secret is left in the output (%d bytes in, %d out)", len(text), len(out))
}

func limNest(s string, times int) string {
	for range times {
		s = encStd(s)
	}
	return s
}

// The documented limit: a secret is found through maxDecodeDepth (2) layers
// of encoding and not through one more. This test states what the code
// does; TestBehaviorLimNesting states what is wanted.
func TestBehaviorLimDecodeDepthIsTwo(t *testing.T) {
	tok := testkit.GitHub(9201)
	stops := 0
	for depth := 1; depth <= 8; depth++ {
		enc := limNest(tok, depth)
		out, _ := limRedact(t, "note "+enc+" end")
		_, left := testkit.FindLeak(out, enc)
		t.Logf("base64 × %d (%d characters): found=%v", depth, len(enc), !left)
		if left && stops == 0 {
			stops = depth
		}
		if !left && stops != 0 {
			t.Errorf("found again at depth %d after stopping at %d", depth, stops)
		}
	}
	if stops != maxDecodeDepth+1 {
		t.Errorf("detection stops at depth %d, want maxDecodeDepth+1 = %d", stops, maxDecodeDepth+1)
	}
}

// Wanted: nesting is bounded by work, not by a small depth. Every layer of
// base64 shrinks to 3/4 when decoded, so decoding all layers costs less
// than 4 times one pass over the input; real data reaches 3 and 4 layers
// (a Helm release in a Kubernetes Secret is base64 of base64 of gzip).
func TestBehaviorLimNesting(t *testing.T) {
	tok := testkit.GitHub(9202)
	b1, b2, b3 := limNest(tok, 1), limNest(tok, 2), limNest(tok, 3)
	hx := func(s string) string { return hex.EncodeToString([]byte(s)) }
	pct := encEach(tok, "%%%02X")
	pct2 := url.QueryEscape(pct)
	pct3 := url.QueryEscape(pct2)
	uni := func(s string) string { return encEach(s, `\u%04x`) }
	inJSON := func(s string, times int) string {
		for range times {
			b, _ := json.Marshal(map[string]string{"arguments": s})
			s = string(b)
		}
		return s
	}
	cases := []struct {
		name string
		gap  testkit.Gap
		text string
		gone string
	}{
		{"base64 × 1", testkit.Works, "note " + b1 + " end", b1},
		{"base64 × 2", testkit.Works, "note " + b2 + " end", b2},
		{"base64 × 3", testkit.Leak, "note " + b3 + " end", b3},
		{"base64 × 4", testkit.Leak, "note " + limNest(tok, 4) + " end", limNest(tok, 4)},
		// Nobody nests ten times by accident: beyond real data, this one is
		// an accepted leak unless the limit becomes a work budget.
		{"base64 × 10", testkit.Leak, "note " + limNest(tok, 10) + " end", limNest(tok, 10)},

		{"hex of base64", testkit.Works, "note " + hx(b1) + " end", hx(b1)},
		{"base64 of hex", testkit.Works, "note " + encStd(hx(tok)) + " end", encStd(hx(tok))},
		{"hex of base64 of base64", testkit.Leak, "note " + hx(b2) + " end", hx(b2)},
		{"base64 of percent-encoding", testkit.Works, "note " + encStd("q="+pct) + " end", encStd("q=" + pct)},
		{"percent-encoding × 2", testkit.Works, "GET /?q=" + pct2 + " end", pct2},
		{"percent-encoding × 3", testkit.Leak, "GET /?q=" + pct3 + " end", pct3},
		{"base64 of JSON holding base64", testkit.Works, "note " + encStd(`{"data":"`+b1+`"}`) + " end", encStd(`{"data":"` + b1 + `"}`)},
		{"base64 of JSON holding base64 × 2", testkit.Leak, "note " + encStd(`{"data":"`+b2+`"}`) + " end", encStd(`{"data":"` + b2 + `"}`)},
		{`\u escapes of base64`, testkit.Works, `s = "` + uni(b1) + `"`, uni(b1)},
		{`\u escapes of base64 × 2`, testkit.Leak, `s = "` + uni(b2) + `"`, uni(b2)},

		// JSON layers are free: a JSON document is redacted string by
		// string, and JSON inside a string is opened again, without a limit.
		{`\u escapes of base64 × 2, in a JSON document`, testkit.Works, `{"s":"` + uni(b2) + `"}`, uni(b2)[:60]},
		{"base64 × 2 inside 3 layers of JSON-in-a-string", testkit.Works, inJSON("note "+b2+" end", 3), b2},
		{"base64 × 3 inside 3 layers of JSON-in-a-string", testkit.Leak, inJSON("note "+b3+" end", 3), b3},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) { limGone(t, c.gap, c.text, c.gone) })
	}
}

// A value found by the name before it has no longest length. The expressions
// counted to 512 characters: a longer one stayed in clear between quotes, in
// an element or in a URL, and without quotes behind its 512th. A session token
// of AWS is longer than that. From 8 KiB on the value is cut.
func TestBehaviorLimNamedValueLength(t *testing.T) {
	e, _ := newEngine(t, Config{})
	hexed := func(n int, seed uint64) string { return digits(n, seed, "0123456789abcdef") }
	signs := func(n int, seed uint64) string { return digits(n, seed, `aB3dE5gH7jK9!*+-/:?@^_|~`) }
	for _, c := range []struct {
		name string
		text string
		make func(n int, seed uint64) string
	}{
		{"Python argument", "client = boto3.client(\n    \"s3\",\n    aws_session_token=\"§\",\n)\n", testkit.Entropy},
		{"JavaScript object", "const creds = { accessKeyId: id, sessionToken: '§' };\n", testkit.Entropy},
		{"YAML, in quotes", "aws_session_token: \"§\"\n", testkit.Entropy},
		{"Terraform variables", "aws_session_token = \"§\"\n", testkit.Entropy},
		{".env, in quotes", "AWS_SESSION_TOKEN=\"§\"\n", testkit.Entropy},
		{"shell, in quotes", "export AWS_SESSION_TOKEN=\"§\"\n", testkit.Entropy},
		{"an escaped quote in it", `password = "\"§\"";` + "\n", testkit.Entropy},
		{"hex, in quotes", "encryption_key: '§'\n", hexed},
		{"signs, in quotes", "password: '§'\n", signs},
		{"XML element", "<sessionToken>§</sessionToken>\n", testkit.Entropy},
		{"CDATA", "<password><![CDATA[§]]></password>\n", signs},
		{"password in a URL", "postgres://app:§@db.example.com/app\n", testkit.Entropy},
		{"password in a URL, in code", "const url = 'https://deploy:§@git.example.com/a.git';\n", testkit.Entropy},
		{"password of a data source name", "db, err := sql.Open(\"mysql\", \"app:§@tcp(db.example.com:3306)/app?tls=true\")\n", testkit.Entropy},
		{".env", "AWS_SESSION_TOKEN=§\n", testkit.Entropy},
		{"shell", "export AWS_SESSION_TOKEN=§\n", testkit.Entropy},
		{"AWS credentials file", "[default]\naws_session_token = §\n", testkit.Entropy},
		{"hex", "API_KEY=§\n", hexed},
		{"the target of a link", "[log in](https://app.example.com/login?token=§) today\n", testkit.Entropy},
		{"header", "X-Api-Key: §\n", testkit.Entropy},
		{"JSON", "{\"SessionToken\": \"§\"}\n", testkit.Entropy},
	} {
		t.Run(c.name, func(t *testing.T) {
			before, after, _ := strings.Cut(c.text, "§")
			for _, n := range []int{500, 513, 900, 5000, 9000, 70000} {
				v := c.make(n, uint64(n))
				res, err := e.Redact(before+v+after, ProfileDefault, store.Origin{})
				if err != nil {
					t.Fatal(err)
				}
				if piece, left := testkit.FindLeak(res.Text, v); left {
					t.Errorf("of %d characters those from %d on are left", n, strings.Index(v, piece))
				}
				if !strings.HasPrefix(res.Text, before[:strings.IndexAny(before, "=:>[")]) || !strings.HasSuffix(res.Text, after[len(after)-1:]) || strings.Count(res.Text, "\n") != strings.Count(c.text, "\n") {
					t.Errorf("%d characters: more than the value is hidden: %.300q", n, res.Text)
				}
			}
		})
	}
}

// What is longer than its name vouches for and reads as text or code stays:
// minified code stands between the quotes of its strings, and a sentence has
// a secret's name before it too. What is a secret in it is found.
func TestBehaviorLimLongTextUnderAName(t *testing.T) {
	tok := testkit.GitHub(9207)
	// As jquery-3.5.1.min.js has it (go-gitea/gitea and others), with single
	// quotes only.
	code := `+encodeURIComponent(e)+r.join('&'),l=function(e,t){return new S.fn.init(e,t)};function p(e){var t=!!e&&'length'in e&&e.length,n=w(e);` +
		`return!m(e)&&!x(e)&&('array'===n||0===t||'number'==typeof t&&0<t&&t-1 in e)}S.fn=S.prototype={jquery:f,constructor:S,length:0,toArray:function(){return s.call(this)},` +
		`get:function(e){return null==e?s.call(this):e<0?this[e+this.length]:this[e]},pushStack:function(e){var t=S.merge(this.constructor(),e);return t.prevObject=this,t},` +
		`each:function(e){return S.each(this,e)},map:function(n){return this.pushStack(S.map(this,function(e,t){return n.call(e,t,e)}))},slice:function(){return this.pushStack(s.apply(this,arguments))},first:function(){return this.eq(0)}};var q=`
	prose := limProse(1200)
	// chatwoot/chatwoot has its messages in Tamil and Malayalam.
	foreign := strings.Repeat("பாஸ்வேர்டை மீட்டமைக்கும் ", 60)
	for _, c := range []struct {
		name string
		gap  testkit.Gap
		text string
		stay string
	}{
		{"code between quotes", testkit.Works, `a.data="&password="` + code + `"&grant_type=password";`, code},
		{"a sentence", testkit.Works, `"credentials": "` + prose + `",` + "\n", prose},
		{"a sentence in single quotes", testkit.Works, `no_token: '` + prose + "'\n", prose},
		{"a sentence in another script", testkit.Works, `no_token: "` + foreign + "\"\n", foreign},
		{"a sentence in another script, without quotes and spaces", testkit.Works, "no_token: " + strings.ReplaceAll(foreign, " ", "") + "\n", strings.ReplaceAll(foreign, " ", "")[3000:]},
		{"an element's text", testkit.Works, `<credentials>` + prose + `</credentials>`, prose},
		{"a password between a scheme and an @", testkit.Works, "see http://a:" + strings.ReplaceAll(prose, " ", ".") + "@b.c", strings.ReplaceAll(prose, " ", ".")},
		{"around a secret", testkit.Works, `"credentials": "` + prose + ` token=` + tok + ` ` + prose + `",` + "\n", prose},
	} {
		t.Run(c.name, func(t *testing.T) {
			out, _ := limRedact(t, c.text)
			testkit.AssertNoLeak(t, out, "the output", tok)
			testkit.Check(t, c.gap, strings.Contains(out, c.stay), "the text is hidden: %.300q", out)
		})
	}
	// The other side of it: a passphrase of a hundred words reads as text. Up
	// to 512 characters it is hidden.
	limGone(t, testkit.Leak, `password = "`+prose+`"`, prose)
	limGone(t, testkit.Works, `password = "`+prose[:500]+`"`, prose[:500])
}

// Lines of one word right below a secret without quotes read as more of it,
// as wrapped base64 does (foldedBlocks), and were hidden with it. Deleting the
// line the sandbox sees deleted them (TestWordsBelowASecretStay, fsproj).
func TestBehaviorLimWordsBelowASecret(t *testing.T) {
	tok, words := testkit.GitHub(9206), "\nprofile\nregion\n"
	for _, c := range []struct {
		name string
		gap  testkit.Gap
		text string
	}{
		{"in quotes", testkit.Works, `token = "` + tok + `"` + words},
		{"a blank line between", testkit.Works, "token = " + tok + "\n" + words},
		{"words with a space in them", testkit.Works, "token = " + tok + "\nthe profile\nthe region\n"},
		{"right below a token", testkit.Works, "token = " + tok + words},
		{"right below a line of a .env file", testkit.Works, "GITHUB_TOKEN=" + tok + words},
		{"names and numbers", testkit.Works, "token = " + tok + "\ndb_password\nDevelopment\n5432\nPRODUCTION\nEOF\n"},
		{"a name with a digit", testkit.FalsePositive, "token = " + tok + "\nserver2\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			out, _ := limRedact(t, c.text)
			testkit.AssertNoLeak(t, out, "the output", tok)
			testkit.Check(t, c.gap, strings.HasSuffix(out, c.text[strings.LastIndex(c.text, tok)+len(tok):]), "the words are hidden: %q", out)
		})
	}
}

// An encoded run has no longest length. One of base64 or hex longer than 64
// KiB (longRun) was not decoded at all.
func TestBehaviorLimCandidateLength(t *testing.T) {
	tok := testkit.GitHub(9203)
	plain := func(n int) string { return limProse(n-len(tok)-1) + " " + tok }
	b64 := func(n int) string { return encStd(plain(n)) }
	hx := func(n int) string { return hex.EncodeToString([]byte(plain(n))) }
	if len(b64(49152)) != longRun || len(hx(32768)) != longRun {
		t.Fatal("bad fixture: the runs should be exactly longRun long")
	}
	tail := func(s string) string { return s[len(s)-48:] }
	long := limProse(40000) + tok
	cases := []struct {
		name string
		run  string
	}{
		{"base64 run of 65536 characters", b64(49152)},
		{"base64 run of 65540 characters", b64(49155)},
		{"base64 run of 1 MiB", b64(786432)},
		{"base64 run of 2 MiB", b64(2 * 786432)},
		{"hex run of 65536 characters", hx(32768)},
		{"hex run of 65538 characters", hx(32769)},
		{"hex run of 1 MiB", hx(524288)},
		{"percent-encoded run of 120 000 characters", "/?q=" + encEach(long, "%%%02X")},
		{`\u-escaped run of 240 000 characters`, encEach(long, `\u%04x`)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) { limGone(t, testkit.Works, "note "+c.run+" end", tail(c.run)) })
	}
}

// Long runs with nothing in them stay, one behind the other: each is judged,
// also when the small ones before it have used up the budget. An image is
// not decoded.
func TestBehaviorLimLongRunsStay(t *testing.T) {
	text := encStd(limProse(600000))
	img := encStd("\x89PNG\r\n\x1a\n" + digits(300000, 9208, "\x00\x01\x7f\x80\xc3\xfe\xffaZ"))
	for _, c := range []struct{ name, text, stay string }{
		{"three texts", "a: " + text + "\n\n" + text + "\n\n" + text, ""},
		{"an image", `<img src="data:image/png;base64,` + img + `">`, ""},
		{"behind small runs that used the budget up", strings.Repeat(`"`+encStd(limProse(45000))+`",`, 25) + text, text},
	} {
		if out, _ := limRedact(t, c.text); !strings.HasSuffix(out, cmp.Or(c.stay, c.text)) {
			t.Errorf("%s: something is hidden: %d bytes in, %d out", c.name, len(c.text), len(out))
		}
	}
}

// A provider's token is known by its prefix, and is one however long it is:
// gitleaks' expressions have the length of the longest that was seen, and
// behind it the token's end has to stand.
func TestBehaviorLimProviderTokenLength(t *testing.T) {
	for _, c := range []struct {
		prefix string
		n      int // within the expression's bound
		longer int
	}{
		{"hvb.", 200, 700}, // a batch token of Vault, with its policies in it
		{"hvs.", 95, 300},
		{"glc_", 200, 900},
		{"ABSK", 128, 600},
		{"sk_prod_", 40, 200},
		{"pscale_tkn_", 43, 120},
		{testkit.Entropy(14, 9210) + ".atlasv1.", 67, 200},
	} {
		for _, n := range []int{c.n, c.longer, 9000} {
			v := c.prefix + testkit.Entropy(n, uint64(n))
			limGone(t, testkit.Works, "note "+v+" end", v)
		}
	}
}

// Decoded bytes are scanned only when they are valid UTF-8 and at least 90%
// printable; of a run longer than printCheckLen (1024) the first 1024
// characters are checked first. The rule keeps images cheap. It also skips
// text with one byte that is not UTF-8, and any file with a binary header.
func TestBehaviorLimPrintableCheck(t *testing.T) {
	tok := testkit.GitHub(9204)
	bin := string([]byte{0, 1, 2, 3, 0x1f, 0x7f, 0x10, 0x11})
	cases := []struct {
		name  string
		gap   testkit.Gap
		plain string
	}{
		{"text only", testkit.Works, limProse(500) + tok},
		{"5% control characters", testkit.Works, strings.Repeat("\x01", 10) + limProse(150) + tok},
		{"9% control characters", testkit.Works, strings.Repeat("\x01", 20) + limProse(162) + tok},
		{"token and three NUL bytes (padding)", testkit.Works, tok + "\x00\x00\x00"},
		{"64 bytes of binary header, 8 KB of text", testkit.Works, strings.Repeat(bin, 8) + limProse(8000) + tok},
		// Debatable: a strings(1)-style scan of binary data costs time on
		// every image; the two UTF-8 cases below are not debatable.
		{"11% control characters", testkit.Leak, strings.Repeat("\x01", 30) + limProse(200) + tok},
		{"768 bytes of binary header (the first 1024 characters), 8 KB of text", testkit.Leak, strings.Repeat(bin, 96) + limProse(8000) + tok},
		{"text with one byte that is not UTF-8", testkit.Leak, limProse(500) + "\xff " + tok},
		{"Latin-1 text (caf\\xe9)", testkit.Leak, "caf\xe9 cr\xe8me " + limProse(100) + tok},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := encStd(c.plain)
			limGone(t, c.gap, "note "+b+" end", b[len(b)-48:])
		})
	}
}

// One scan decodes at most maxDecodedBytes (1 MiB) of text. What comes
// after the budget is spent is not decoded: it is cut, not let by. All
// base64 runs are decoded before any hex run, wherever they stand in the
// text.
func TestBehaviorLimDecodeBudget(t *testing.T) {
	tok := testkit.GitHub(9205)
	blob := encStd(limProse(45000)) + "\n" // 60 000 characters, 45 000 bytes decoded
	secret := encStd("x " + tok)
	hx := hex.EncodeToString([]byte(tok))
	var small strings.Builder
	for i := 0; small.Len() < 2400000; i++ {
		small.WriteString(encStd(fmt.Sprintf("item number %07d ok", i)))
		small.WriteByte(' ')
	}
	doc, _ := json.Marshal(map[string]string{"a": strings.Repeat(blob, 30), "z": "note " + secret + " end"})
	cases := []struct {
		name  string
		gap   testkit.Gap
		heavy bool
		text  string
		gone  string
	}{
		{"base64 secret after 450 KB of decoded text", testkit.Works, false, strings.Repeat(blob, 10) + "note " + secret + " end", secret},
		{"base64 secret after 1.03 MiB of decoded text", testkit.Works, false, strings.Repeat(blob, 24) + "note " + secret + " end", secret},
		{"hex secret in the first line, 1.3 MiB of base64 text after it", testkit.Works, true, "note " + hx + " end\n" + strings.Repeat(blob, 30), hx},
		{"base64 secret after 70 000 short base64 words", testkit.Works, true, small.String() + "note " + secret + " end", secret},
		// The budget is for decoding only, and per scan.
		{"secret in clear after the budget is spent", testkit.Works, true, strings.Repeat(blob, 30) + "note " + tok + " end", tok},
		{"JSON document: every string has its own budget", testkit.Works, true, string(doc), secret},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.heavy && testing.Short() {
				t.Skip("slow")
			}
			limGone(t, c.gap, c.text, c.gone)
		})
	}
}

// "Base64 nested 60 000 times" can't exist: each layer makes the text 4/3
// as long, so a 40-character token passes 1 MiB at 36 layers and the
// proxy's 64 MiB body limit at 50. What can exist is large or hostile
// input, and for that the scanner has to finish, in time that grows with
// the size and not faster. The bounds are far above the measured times
// (logged), so a slow machine doesn't fail them.
func TestBehaviorLimPathologicalInputs(t *testing.T) {
	tok := testkit.GitHub(9206)
	const mib = 1 << 20
	words := func(n int, f func(i int) string) string {
		var b strings.Builder
		for i := range n {
			b.WriteString(f(i))
			b.WriteByte(' ')
		}
		return b.String()
	}
	cases := []struct {
		name  string
		heavy bool
		text  func() string
	}{
		{"1 MiB of A", false, func() string { return strings.Repeat("A", mib) }},
		{"1 MiB of hex", false, func() string { return strings.Repeat("deadbeef", mib/8) }},
		{"1 MiB of %41", false, func() string { return strings.Repeat("%41", mib/3) }},
		{"1 MiB of broken %4", false, func() string { return strings.Repeat("%4", mib/2) }},
		{"1 MiB of unicode escapes", false, func() string { return strings.Repeat(encEach("A", `\u%04x`), mib/6) }},
		{"1 MiB of base64 text in 64 K runs", false, func() string { return strings.Repeat(encStd(limProse(49000))+"\n", 16) }},
		{"1 MiB of base64 of base64 in 64 K runs", false, func() string { return strings.Repeat(limNest(limProse(36000), 2)+"\n", 16) }},
		{"100 000 short base64 words", true, func() string {
			return words(100000, func(i int) string { return encStd(fmt.Sprintf("item number %07d ok", i)) })
		}},
		{"20 000 short base64-of-base64 words", true, func() string {
			return words(20000, func(i int) string { return limNest(fmt.Sprintf("item number %07d ok and more text", i), 2) })
		}},
		{"token in base64 × 35 (1 MiB)", true, func() string { return limNest(tok, 35) }},
		{"token in base64 × 43 (10 MiB)", true, func() string { return limNest(tok, 43) }},
		{"1 MiB of ghp_", true, func() string { return strings.Repeat("ghp_", mib/4) }},
		{"1 MiB of PEM BEGIN lines", true, func() string { return strings.Repeat(testkit.PEM("BEGIN PRIVATE KEY")+"\n", mib/28) }},
		{"1 MiB value after password=", true, func() string { return "password=" + strings.Repeat("Ab1", mib/3) }},
		{"5 MiB of prose", true, func() string { return limProse(5 * mib) }},
		{"5 MiB of prose with 5000 tokens", true, func() string { return strings.Repeat(limProse(1000)+" "+tok+"\n", 5*mib/1042) }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.heavy && testing.Short() {
				t.Skip("slow")
			}
			text := c.text()
			out, took := limRedact(t, text)
			t.Logf("%d bytes in, %d out, %v", len(text), len(out), took.Round(time.Millisecond))
			testkit.Check(t, testkit.Works, took < 30*time.Second, "took %v", took)
		})
	}
}

// Eight times the input may take about eight times as long, not 64 times.
func TestBehaviorLimTimeGrowsWithSize(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	shapes := map[string]func(n int) string{
		"one run of A":           func(n int) string { return strings.Repeat("A", n) },
		"one run of %41":         func(n int) string { return strings.Repeat("%41", n/3) },
		"short base64 words":     func(n int) string { return strings.Repeat(encStd("item number 0000017 ok")+" ", n/33) },
		"text without any space": func(n int) string { return strings.Repeat(`"k":"v",`, n/8) },
		// Each name is the value of the one before it (rule.take).
		"names behind each other": func(n int) string { return strings.Repeat("a_key=", n/6) },
		"names with brackets":     func(n int) string { return strings.Repeat("auth:{", n/6) },
		// A name in quotes asks what stands before and behind it (namedPairs).
		"names in quotes":   func(n int) string { return strings.Repeat(`"a_key",`, n/8) },
		"members in a row":  func(n int) string { return strings.Repeat(`["a_key"]=`, n/10) },
		"settings in a row": func(n int) string { return strings.Repeat(`env("a_key","b"),`, n/17) },
		"elements in a row": func(n int) string { return strings.Repeat(`<a name="a_key" `, n/16) },
		// Pairs and options.
		"pairs in a row":         func(n int) string { return strings.Repeat(`{"name":"a_key","value":"b"},`, n/28) },
		"pairs on lines":         func(n int) string { return strings.Repeat("- name: a_key\n  value: b\n", n/25) },
		"pairs in open elements": func(n int) string { return strings.Repeat(`<a name="a_key" value="b" `, n/26) + ">" },
		"brackets that open":     func(n int) string { return strings.Repeat("[", n/2) + strings.Repeat(")", n/2) },
		"quotes in a string":     func(n int) string { return `"` + strings.Repeat(`\"`, n/2) },
		"dashes in a row":        func(n int) string { return strings.Repeat("- ", n/2) },
		"options in a row":       func(n int) string { return strings.Repeat("--a-key b ", n/10) },
		"commands":               func(n int) string { return strings.Repeat("mysql login redis-cli ", n/22) },
		"commands in a list":     func(n int) string { return strings.Repeat(`"redis-cli", "-a", `, n/19) },
		"options with quotes":    func(n int) string { return strings.Repeat(`--a-key "b" `, n/12) },
		"options in quotes":      func(n int) string { return strings.Repeat(`"--a-key",`, n/10) },
		"pairs of options":       func(n int) string { return strings.Repeat("--name a_key --value b ", n/23) },
		"statements in a row":    func(n int) string { return strings.Repeat("set -x a_key b;", n/15) },
		// As does a string of a source file (namedLiterals).
		"a.js": func(n int) string { return strings.Repeat(`a_key ?? "b", `, n/14) },
		"a.rs": func(n int) string { return strings.Repeat(`a_key: String::from("b"), `, n/26) },
	}
	for name, shape := range shapes {
		t.Run(name, func(t *testing.T) {
			_, small := limRedactFile(t, name, shape(512<<10))
			_, large := limRedactFile(t, name, shape(4<<20))
			t.Logf("512 KiB: %v, 4 MiB: %v", small.Round(time.Millisecond), large.Round(time.Millisecond))
			testkit.Check(t, testkit.Works, large < 24*small+2*time.Second, "512 KiB took %v, 4 MiB took %v", small, large)
		})
	}
}

// Deep JSON through Redact: no panic, no stack overflow, the secret found.
// JSON inside a JSON string doubles its backslashes with every layer, so 18
// layers are 2 MiB and 50 layers can't exist (2^50 bytes); the deeper cases
// nest arrays and objects instead. Past 10 000 levels encoding/json calls
// the text invalid and it is scanned as plain text.
func TestBehaviorLimNestedJSON(t *testing.T) {
	tok := testkit.GitHub(9207)
	inner := `"note ` + tok + ` end"`
	inString := func(depth int) string {
		s := `{"k":` + inner + `}`
		for range depth {
			b, _ := json.Marshal(map[string]string{"k": s})
			s = string(b)
		}
		return s
	}
	type shape struct {
		name  string
		heavy bool
		text  func() string
	}
	var cases []shape
	for _, d := range []int{5, 10, 16, 18} {
		cases = append(cases, shape{fmt.Sprintf("JSON in a JSON string, %d layers", d), d > 16, func() string { return inString(d) }})
	}
	for _, d := range []int{5, 50, 1000, 10000, 10001, 100000, 1000000} {
		cases = append(cases,
			shape{fmt.Sprintf("arrays nested %d deep", d), d > 100000, func() string { return strings.Repeat("[", d) + inner + strings.Repeat("]", d) }},
			shape{fmt.Sprintf("objects nested %d deep", d), d > 100000, func() string { return strings.Repeat(`{"a":`, d) + inner + strings.Repeat("}", d) }})
	}
	cases = append(cases, shape{"array of 100 000 strings", false, func() string {
		return "[" + strings.Repeat(`"item",`, 100000) + inner + "]"
	}})
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.heavy && testing.Short() {
				t.Skip("slow")
			}
			text := c.text()
			out, took := limRedact(t, text)
			t.Logf("%d bytes, %v", len(text), took.Round(time.Millisecond))
			_, left := testkit.FindLeak(out, tok)
			testkit.Check(t, testkit.Works, !left, "the token is left in the output")
			testkit.Check(t, testkit.Works, took < 30*time.Second, "took %v", took)
		})
	}
}

// limStream feeds pieces through a text stream and returns the output, and
// the output with its markers resolved, to compare with the input.
func limStream(t *testing.T, write func(*TextStream, string) (string, error), pieces []string) (out, restored string) {
	t.Helper()
	e, _ := newEngine(t, Config{})
	s := e.NewTextStream(ProfileDefault, store.Origin{Source: store.SourceResponse})
	var b strings.Builder
	for _, p := range pieces {
		o, err := write(s, p)
		if err != nil {
			t.Fatal(err)
		}
		b.WriteString(o)
	}
	o, err := s.Close()
	if err != nil {
		t.Fatal(err)
	}
	b.WriteString(o)
	restored = marker.Pattern.ReplaceAllStringFunc(standin.Markers(e.store, b.String()), func(mk string) string {
		en, _ := e.store.Lookup(marker.FindAll(mk)[0].ID)
		return en.Value
	})
	return b.String(), restored
}

func limPieces(text string, size int) []string {
	var out []string
	for i := 0; i < len(text); i += size {
		out = append(out, text[i:min(i+size, len(text))])
	}
	return out
}

// A stream cut anywhere gives what the whole text gives: no piece of a
// secret or of its encoded form gets out, and the markers resolve to the
// input.
func TestBehaviorLimStreamSplits(t *testing.T) {
	tok := testkit.GitHub(9208)
	b := encStd("x " + tok)
	hx := hex.EncodeToString([]byte(tok))
	pct := encEach(tok, "%%%02X")
	uni := encEach(tok, `\u%04x`)
	inLine := limProse(60) + tok + " ok"
	jwt := testkit.JWT(`{"alg":"HS256","typ":"JWT"}`, `{"sub":"1234567890","name":"Some Person","iat":1516239022,"scope":"read write admin"}`, testkit.Entropy(43, 9209))
	jwtSig := jwt[strings.LastIndexByte(jwt, '.')+1:]
	cases := []struct {
		name string
		text string
		gone []string
	}{
		{"base64, hex, percent-encoding and \\u escapes", "start " + b + " mid " + hx + " and /?q=" + pct + ` s="` + uni + `" end ` + limProse(150), []string{b, hx, pct, uni}},
		{"wrapped base64, secret inside one line", "start\n" + encWrap(encStd(inLine), 76, "\n") + "\nend " + limProse(150), []string{encPart(inLine, tok)}},
		{"base64 × 2", "start " + limNest(tok, 2) + " end " + limProse(150), []string{limNest(tok, 2)}},
		// Of a JWT the signature goes: its stand-in keeps the header and the claims.
		{"JWT between words", limProse(100) + " " + jwt + " end " + limProse(150), []string{jwtSig}},
	}
	check := func(t *testing.T, gap testkit.Gap, write func(*TextStream, string) (string, error), gone []string, splits [][]string) {
		t.Helper()
		leaks, changed := 0, 0
		for _, pieces := range splits {
			out, restored := limStream(t, write, pieces)
			if restored != strings.Join(pieces, "") {
				changed++
			}
			for _, s := range gone {
				if _, left := testkit.FindLeak(out, s); left {
					leaks++
					break
				}
			}
		}
		testkit.Check(t, testkit.Works, changed == 0, "%d of %d splits: the output does not resolve to the input", changed, len(splits))
		testkit.Check(t, gap, leaks == 0, "%d of %d splits leak a piece of the secret", leaks, len(splits))
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var splits [][]string
			for cut := 0; cut <= len(c.text); cut++ {
				splits = append(splits, []string{c.text[:cut], c.text[cut:]})
			}
			for _, size := range []int{1, 2, 3, 5, 7, 16, 61, 64, 65} {
				splits = append(splits, limPieces(c.text, size))
			}
			check(t, testkit.Works, writeNow, c.gone, splits)
		})
	}

	// Minified JSON has no space for megabytes, so a piece of a long one ends
	// anywhere, also in a secret. What follows is read with it then
	// (streamAhead), as is what stands before it.
	var fill strings.Builder
	for i := 0; fill.Len() < streamPiece; i++ {
		fmt.Fprintf(&fill, `"k%d":"v%d",`, i, i)
	}
	long := []struct {
		name   string
		gap    testkit.Gap
		secret string
		gone   string
	}{
		{"token (40 characters) without a space before it", testkit.Works, tok, tok},
		{"base64 token (56 characters) without a space before it", testkit.Works, b, b},
		{"JWT (200 characters) without a space before it", testkit.Works, jwt, jwtSig},
		{"base64 of a JWT without a space before it", testkit.Works, encStd("the session is " + jwt + " ok"), encPart("the session is "+jwt+" ok", jwt)},
	}
	for _, c := range long {
		t.Run(c.name, func(t *testing.T) {
			if testing.Short() {
				t.Skip("slow")
			}
			fill, key := fill.String(), `"t":"`
			if out, _ := limRedact(t, "{"+key+c.secret+`"}`); strings.Contains(out, c.gone[:8]) || !strings.Contains(c.secret, c.gone) {
				t.Fatal("bad fixture: the secret is not found in the whole text")
			}
			var splits [][]string
			for i := 0; i <= 10; i++ { // the piece ends behind i tenths of the secret
				before := streamPiece - streamAhead - len(key) - i*len(c.secret)/10
				splits = append(splits, []string{"{" + fill[:before-1] + key + c.secret + `",` + fill[:streamAhead] + `"}`})
			}
			check(t, c.gap, (*TextStream).Write, []string{c.gone}, splits)
		})
	}
}
