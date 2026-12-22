package detect

import (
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
	e, st := newEngine(t, Config{})
	start := time.Now()
	res, err := e.Redact(text, ProfileDefault, store.Origin{})
	if err != nil {
		t.Fatalf("Redact: %v", err)
	}
	took := time.Since(start)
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

// A value found by the name before it has at most 512 characters (assignRE,
// xmlElementRE and maxUserinfo). A longer one stays in clear, and without
// quotes only its first 512 are hidden. JSON strings and headers have no such
// limit. A session token of AWS is longer than that.
func TestBehaviorLimNamedValueLength(t *testing.T) {
	for _, c := range []struct {
		name string
		long testkit.Gap // with 900 characters; 500 are found everywhere
		text string
	}{
		{"Python argument", testkit.Leak, "client = boto3.client(\n    \"s3\",\n    aws_session_token=\"§\",\n)\n"},
		{"JavaScript object", testkit.Leak, "const creds = { accessKeyId: id, sessionToken: '§' };\n"},
		{"YAML, in quotes", testkit.Leak, "aws_session_token: \"§\"\n"},
		{"Terraform variables", testkit.Leak, "aws_session_token = \"§\"\n"},
		{".env, in quotes", testkit.Leak, "AWS_SESSION_TOKEN=\"§\"\n"},
		{"shell, in quotes", testkit.Leak, "export AWS_SESSION_TOKEN=\"§\"\n"},
		{"XML element", testkit.Leak, "<sessionToken>§</sessionToken>\n"},
		{"password in a URL", testkit.Leak, "postgres://app:§@db.example.com/app\n"},
		{".env", testkit.Leak, "AWS_SESSION_TOKEN=§\n"},
		{"shell", testkit.Leak, "export AWS_SESSION_TOKEN=§\n"},
		{"AWS credentials file", testkit.Leak, "[default]\naws_session_token = §\n"},
		{"header", testkit.Works, "X-Api-Key: §\n"},
		{"JSON", testkit.Works, "{\"SessionToken\": \"§\"}\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			for n, gap := range map[int]testkit.Gap{500: testkit.Works, 900: c.long} {
				v := testkit.Entropy(n, 9205)
				limGone(t, gap, strings.Replace(c.text, "§", v, 1), v)
			}
		})
	}
}

// Lines of one word right below a secret without quotes read as more of it,
// as wrapped base64 does (foldedBlocks), and are hidden with it. Deleting the
// line the sandbox sees deletes them (TestWordsBelowASecretStay, fsproj).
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
		{"right below a token", testkit.FalsePositive, "token = " + tok + words},
		{"right below a line of a .env file", testkit.FalsePositive, "GITHUB_TOKEN=" + tok + words},
	} {
		t.Run(c.name, func(t *testing.T) {
			out, _ := limRedact(t, c.text)
			testkit.AssertNoLeak(t, out, "the output", tok)
			testkit.Check(t, c.gap, strings.HasSuffix(out, c.text[strings.LastIndex(c.text, tok)+len(tok):]), "the words are hidden: %q", out)
		})
	}
}

// One base64 or hex run longer than maxCandidateLen (65536 characters, 48
// KiB of decoded text) is not decoded at all. Percent-encoded and
// \u-escaped runs have no such limit.
func TestBehaviorLimCandidateLength(t *testing.T) {
	tok := testkit.GitHub(9203)
	plain := func(n int) string { return limProse(n-len(tok)-1) + " " + tok }
	b64 := func(n int) string { return encStd(plain(n)) }
	hx := func(n int) string { return hex.EncodeToString([]byte(plain(n))) }
	if len(b64(49152)) != maxCandidateLen || len(hx(32768)) != maxCandidateLen {
		t.Fatal("bad fixture: the runs should be exactly maxCandidateLen long")
	}
	tail := func(s string) string { return s[len(s)-48:] }
	long := limProse(40000) + tok
	cases := []struct {
		name string
		gap  testkit.Gap
		run  string
	}{
		{"base64 run of 65536 characters", testkit.Works, b64(49152)},
		{"base64 run of 65540 characters", testkit.Leak, b64(49155)},
		{"base64 run of 1 MiB", testkit.Leak, b64(786432)},
		{"hex run of 65536 characters", testkit.Works, hx(32768)},
		{"hex run of 65538 characters", testkit.Leak, hx(32769)},
		{"percent-encoded run of 120 000 characters", testkit.Works, "/?q=" + encEach(long, "%%%02X")},
		{`\u-escaped run of 240 000 characters`, testkit.Works, encEach(long, `\u%04x`)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) { limGone(t, c.gap, "note "+c.run+" end", tail(c.run)) })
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
	}
	for name, shape := range shapes {
		t.Run(name, func(t *testing.T) {
			_, small := limRedact(t, shape(512<<10))
			_, large := limRedact(t, shape(4<<20))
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
func limStream(t *testing.T, pieces []string) (out, restored string) {
	t.Helper()
	e, _ := newEngine(t, Config{})
	s := e.NewTextStream(ProfileDefault, store.Origin{Source: store.SourceResponse})
	var b strings.Builder
	for _, p := range pieces {
		o, err := s.Write(p)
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
	check := func(t *testing.T, gap testkit.Gap, text string, gone []string, splits [][]string) {
		t.Helper()
		leaks, changed := 0, 0
		for _, pieces := range splits {
			out, restored := limStream(t, pieces)
			if restored != text {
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
			check(t, testkit.Works, c.text, c.gone, splits)
		})
	}

	// The stream never cuts inside a word, until a word passes
	// streamMaxPending (64 KiB): minified JSON has no space for megabytes.
	// Then all but the last streamHoldBack (64) bytes go out, and a secret
	// longer than that, still arriving, is cut: its head leaves unredacted.
	var fill strings.Builder
	for i := 0; fill.Len() < streamMaxPending+4096; i++ {
		fmt.Fprintf(&fill, `"k%d":"v%d",`, i, i)
	}
	long := []struct {
		name   string
		gap    testkit.Gap
		secret string
		gone   string
	}{
		{"token (40 characters) after 68 KiB without a space", testkit.Works, tok, tok},
		{"base64 token (56 characters) after 68 KiB without a space", testkit.Works, b, b},
		{"JWT (200 characters) after 68 KiB without a space", testkit.Leak, jwt, jwt},
		{"base64 of a JWT after 68 KiB without a space", testkit.Leak, encStd("the session is " + jwt + " ok"), encPart("the session is "+jwt+" ok", jwt)},
	}
	for _, c := range long {
		t.Run(c.name, func(t *testing.T) {
			if testing.Short() {
				t.Skip("slow")
			}
			text := "{" + fill.String() + `"t":"` + c.secret + `"}`
			if out, _ := limRedact(t, text); strings.Contains(out, c.gone[:8]) {
				t.Fatal("bad fixture: the secret is not found in the whole text")
			}
			start := fill.Len() + 6
			var splits [][]string
			for i := 0; i <= 10; i++ {
				cut := start + i*len(c.secret)/10
				splits = append(splits, []string{text[:cut], text[cut:]})
			}
			check(t, c.gap, text, []string{c.gone}, splits)
		})
	}
}
