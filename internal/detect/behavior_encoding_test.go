package detect

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"encoding/ascii85"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"unicode/utf16"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// Encoded secrets (D-79). The secret is a GitHub token, which the detector
// finds in clear; each case hides it in an encoding. A case wants the
// encoded form gone from the output. The limits (depth, sizes, time) are in
// behavior_limits_test.go.

func encStd(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

// encPart returns the characters of the base64 of plain that depend on
// secret alone: what must be gone when the surrounding text may stay.
func encPart(plain, secret string) string {
	i := strings.Index(plain, secret)
	return encStd(plain)[(i*4+2)/3 : (i+len(secret))*4/3]
}

// encWrap breaks s into lines of n characters.
func encWrap(s string, n int, sep string) string {
	var b strings.Builder
	for i := 0; i < len(s); i += n {
		if i > 0 {
			b.WriteString(sep)
		}
		b.WriteString(s[i:min(i+n, len(s))])
	}
	return b.String()
}

// encEach writes every byte of s through format.
func encEach(s, format string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		fmt.Fprintf(&b, format, s[i])
	}
	return b.String()
}

func encReverse(s string) string {
	b := []byte(s)
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return string(b)
}

func encRot13(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z':
			return 'a' + (r-'a'+13)%26
		case r >= 'A' && r <= 'Z':
			return 'A' + (r-'A'+13)%26
		}
		return r
	}, s)
}

func encBase58(in string) string {
	const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
	n := []byte(in)
	var out []byte
	for len(n) > 0 {
		rem := 0
		var q []byte
		for _, d := range n {
			acc := rem*256 + int(d)
			if len(q) > 0 || acc/58 > 0 {
				q = append(q, byte(acc/58))
			}
			rem = acc % 58
		}
		out = append(out, alphabet[rem])
		n = q
	}
	return encReverse(string(out))
}

// encUU is the body line uuencode prints for up to 45 bytes.
func encUU(in string) string {
	var b strings.Builder
	b.WriteByte(byte(32 + len(in)))
	for j := 0; j < len(in); j += 3 {
		var g [3]byte
		copy(g[:], in[j:min(j+3, len(in))])
		for _, v := range []byte{g[0] >> 2, (g[0]&3)<<4 | g[1]>>4, (g[1]&15)<<2 | g[2]>>6, g[2] & 63} {
			if v == 0 {
				v = 64
			}
			b.WriteByte(32 + v)
		}
	}
	return b.String()
}

// encXXD prints in as xxd does: offset, hex pairs, text column.
func encXXD(in string) string {
	var b strings.Builder
	for i := 0; i < len(in); i += 16 {
		row := in[i:min(i+16, len(in))]
		fmt.Fprintf(&b, "%08x: ", i)
		for j := 0; j < 16; j++ {
			if j < len(row) {
				fmt.Fprintf(&b, "%02x", row[j])
			} else {
				b.WriteString("  ")
			}
			if j%2 == 1 {
				b.WriteByte(' ')
			}
		}
		b.WriteByte(' ')
		for _, c := range []byte(row) {
			if c < 32 || c > 126 {
				c = '.'
			}
			b.WriteByte(c)
		}
		b.WriteByte('\n')
	}
	return b.String()
}

// encODChars prints in as od -c does.
func encODChars(in string) string {
	var b strings.Builder
	for i := 0; i < len(in); i += 16 {
		fmt.Fprintf(&b, "%07o", i)
		for _, c := range []byte(in[i:min(i+16, len(in))]) {
			fmt.Fprintf(&b, "   %c", c)
		}
		b.WriteByte('\n')
	}
	return b.String()
}

func encUTF16(s string, bigEndian bool) string {
	var b []byte
	for _, u := range utf16.Encode([]rune(s)) {
		if bigEndian {
			b = append(b, byte(u>>8), byte(u))
		} else {
			b = append(b, byte(u), byte(u>>8))
		}
	}
	return string(b)
}

type encCase struct {
	name    string
	gap     testkit.Gap
	text    string
	gone    []string // pieces that must not be left in the output
	profile Profile
}

func encRun(t *testing.T, cases []encCase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if len(c.gone) == 0 || c.gone[0] == "" {
				t.Fatal("bad case: nothing to look for")
			}
			expectRedacted(t, c.gap, Config{}, c.text, c.profile, c.gone...)
		})
	}
}

func TestBehaviorEncBase64(t *testing.T) {
	tok := testkit.GitHub(9101)
	b := encStd(tok)
	raw := strings.TrimRight(b, "=")
	if raw == b || !strings.HasSuffix(b, "==") {
		t.Fatal("bad fixture: the base64 form should end in two padding characters")
	}
	urlPlain := "?>?>" + tok + "~~~>"
	urlSafe := base64.URLEncoding.EncodeToString([]byte(urlPlain))
	if !strings.ContainsAny(urlSafe, "-_") {
		t.Fatal("bad fixture: no URL-safe character in the encoding")
	}
	// A note with the token in the middle: wrapped at 64 or 76 columns, the
	// token crosses a line break.
	note := "deploy note for the team: use " + tok + " for the release job, thanks a lot everyone"
	long, part := encStd(note), encPart(note, tok)
	// The same token wholly inside the second 76-column line.
	inLine := limProse(60) + tok + " ok"
	basic := encStd("deploy:" + tok)
	shapeless := encStd("admin:Wint3r-" + testkit.Entropy(10, 9102))
	encRun(t, []encCase{
		{name: "standard, padded", text: "note " + b + " end", gone: []string{b}},
		{name: "standard, no padding", text: "note " + raw + " end", gone: []string{raw}},
		{name: "one padding character missing", text: "note " + raw + "= end", gone: []string{raw}},
		{name: "one padding character too many", text: "note " + raw + "=== end", gone: []string{raw}},
		{name: "URL-safe alphabet, padded", text: "note " + urlSafe + " end", gone: []string{urlSafe}},
		{name: "URL-safe alphabet, no padding", text: "note " + strings.TrimRight(urlSafe, "=") + " end", gone: []string{urlSafe[:len(urlSafe)-4]}},
		{name: "in double quotes", text: `blob = "` + b + `"`, gone: []string{b}},
		{name: "data: URI", text: "open data:text/plain;base64," + b + " in a browser", gone: []string{b}},
		{name: "Authorization: Basic user:token", text: "Authorization: Basic " + basic, gone: []string{basic}},
		{name: "curl -H Authorization: Basic", text: "curl -H 'Authorization: Basic " + basic + "' https://registry.test/v2/", gone: []string{basic}},
		{name: "Authorization: Basic with a password of no known shape", text: "Authorization: Basic " + shapeless, gone: []string{shapeless}},

		// The secret at each byte offset of a 3-byte group: three different
		// encodings of the same token.
		{name: "secret at byte offset 0", text: "note " + encStd(tok) + " end", gone: []string{encPart(tok, tok)}},
		{name: "secret at byte offset 1", text: "note " + encStd("x"+tok) + " end", gone: []string{encPart("x"+tok, tok)}},
		{name: "secret at byte offset 2", text: "note " + encStd("xx"+tok) + " end", gone: []string{encPart("xx"+tok, tok)}},

		// Characters glued to the run shift the 4-character groups: the run
		// then decodes to garbage unless the other alignments are tried.
		{name: "1 letter glued in front", gap: testkit.Leak, text: "note X" + b + " end", gone: []string{b}},
		{name: "2 letters glued in front", gap: testkit.Leak, text: "note XY" + b + " end", gone: []string{b}},
		{name: "3 letters glued in front", gap: testkit.Leak, text: "note XYZ" + b + " end", gone: []string{b}},
		{name: "4 letters glued in front (alignment kept)", text: "note WXYZ" + b + " end", gone: []string{b}},
		{name: "punctuation glued in front and behind", text: "note id=" + b + ";x end", gone: []string{b}},
		{name: "1 letter glued behind", text: "note " + raw + "Q end", gone: []string{raw}},
		{name: "2 letters glued behind", text: "note " + raw + "QQ end", gone: []string{raw}},

		// Line wraps: every line is decoded on its own, so a secret that
		// crosses a line break is never seen whole.
		{name: "wrapped at 76 columns, secret inside one line", text: "note\n" + encWrap(encStd(inLine), 76, "\n") + "\nend", gone: []string{encPart(inLine, tok)}},
		{name: "wrapped at 76 columns (base64, MIME)", text: "note\n" + encWrap(long, 76, "\n") + "\nend", gone: []string{part}},
		{name: "wrapped at 76 columns with CRLF (MIME)", text: "note\r\n" + encWrap(long, 76, "\r\n") + "\r\nend", gone: []string{part}},
		{name: "wrapped at 64 columns (PEM, openssl)", text: "note\n" + encWrap(long, 64, "\n") + "\nend", gone: []string{part}},
		{name: "wrapped, in a JSON document (\\n in a string)", text: `{"content":"` + encWrap(long, 76, `\n`) + `"}`, gone: []string{part}},
		{name: "wrapped, \\n escapes in text that is not JSON", gap: testkit.Leak, text: `"content": "` + encWrap(long, 76, `\n`) + `" and more`, gone: []string{part}},
		{name: "wrapped and indented (YAML block scalar)", text: "key: |\n    " + encWrap(long, 76, "\n    ") + "\n", gone: []string{part}},
		// Debatable: no common tool prints base64 in groups.
		{name: "a space every 4 characters", gap: testkit.Leak, text: "note " + encWrap(long, 4, " ") + " end", gone: []string{encWrap(long, 4, " ")[40:120]}},

		// Shorter than the 20-character candidate minimum. Debatable: a
		// lower minimum decodes ordinary words; only short values fit here.
		{name: "16 characters: base64 of a private IP", gap: testkit.Leak, text: "note " + encStd("10.20.30.40") + " end", gone: []string{encStd("10.20.30.40")}},
		{name: "19 characters and padding: base64 of pwd=…", gap: testkit.Leak, text: "note " + encStd("pwd=hunter2xyz") + " end", gone: []string{encStd("pwd=hunter2xyz")}},
		{name: "20 characters: base64 of pwd=…", text: "note " + encStd("pwd=hunter2xyzA") + " end", gone: []string{encStd("pwd=hunter2xyzA")}},
	})
}

// Kubernetes prints Secret values in base64 (kubectl get secret -o yaml).
func TestBehaviorEncKubernetesSecret(t *testing.T) {
	pw := "Wint3r-" + testkit.Entropy(10, 9103)
	opaque := testkit.Entropy(24, 9104)
	manifest := func(key, value string) string {
		return "apiVersion: v1\nkind: Secret\nmetadata:\n  name: app\ntype: Opaque\ndata:\n  username: " + encStd("admin") + "\n  " + key + ": " + value + "\n"
	}
	docker := encStd(`{"auths":{"ghcr.io":{"auth":"` + encStd("deploy:"+pw) + `"}}}`)
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write([]byte(`{"name":"app","config":{"db":{"password":"` + pw + `"}},"notes":"` + limProse(400) + `"}`))
	zw.Close()
	helm := encStd(encStd(gz.String()))
	for _, p := range []Profile{ProfileDefault, ProfileSecretHeavy} {
		t.Run(p.String(), func(t *testing.T) {
			encRun(t, []encCase{
				{name: "password key, value of no known shape", profile: p, text: manifest("password", encStd(pw)), gone: []string{encStd(pw)}},
				{name: "neutral key, value decodes to an assignment", profile: p, text: manifest("app.conf", encStd("db_password = "+pw+"\n")), gone: []string{encStd("db_password = " + pw + "\n")}},
				{name: "neutral key, value decodes to a token", profile: p, text: manifest("extra", encStd(testkit.GitHub(9105))), gone: []string{encStd(testkit.GitHub(9105))}},
				// In a Secret every value is a secret, whatever it decodes to.
				// The imported kubernetes-secret-yaml rule takes the value whole
				// when "kind: Secret" stands above it, so the layers and the
				// gzip inside don't matter.
				{name: "neutral key, value of no known shape", profile: p, text: manifest("license", encStd(opaque)), gone: []string{encStd(opaque)}},
				{name: ".dockerconfigjson: base64 of JSON with base64 user:password", profile: p, text: manifest(".dockerconfigjson", docker), gone: []string{docker}},
				{name: "Helm release: base64 of base64 of gzip", profile: p, text: manifest("release", helm), gone: []string{helm}},
			})
		})
	}
}

// Encoded text that holds nothing sensitive stays as it is.
func TestBehaviorEncHarmlessKept(t *testing.T) {
	png := "data:image/png;base64," + encStd("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x01\x00"+strings.Repeat("\x00\xff\x10\x80", 60))
	cases := []struct {
		name    string
		gap     testkit.Gap
		text    string
		profile Profile
		kept    string
	}{
		{name: "base64 of prose", text: "note " + encStd(limProse(120)) + " end"},
		{name: "base64 of base64 of prose", text: "note " + encStd(encStd(limProse(120))) + " end"},
		{name: "base64 of harmless JSON", text: "note " + encStd(`{"id":17,"name":"widget","tags":["a","b"]}`) + " end"},
		{name: "PNG data: URI", text: `<img src="` + png + `">`},
		{name: "subresource integrity hash", text: `integrity="sha512-` + encStd(testkit.Entropy(64, 9106)) + `"`},
		{name: "hex of prose", text: "note " + hex.EncodeToString([]byte(limProse(60))) + " end"},
		{name: "SHA-256 digest", text: "sha256:" + hex.EncodeToString([]byte(testkit.Entropy(32, 9107))) + "  file.tar"},
		{name: "git commit id", text: "commit " + hex.EncodeToString([]byte(testkit.Entropy(20, 9108)))},
		{name: "percent-encoded URL", text: "GET https://example.com/a%20b/c%2Fd?x=%7B1%7D&y=%5B2%5D"},
		{name: "unicode escapes of prose", text: `s = "` + encEach("plain words", `\u%04x`) + `"`},
		{name: "Kubernetes Secret: short user name", text: "kind: Secret\ndata:\n  username: " + encStd("admin") + "\n", kept: encStd("admin")},
		{name: "Kubernetes ConfigMap: base64 of prose", text: "kind: ConfigMap\nbinaryData:\n  motd: " + encStd(limProse(90)) + "\n"},
		// Nothing says that these are no lines of a block, and one so long isn't judged. hexpm, packages.txt
		{name: "a word on each line", text: strings.Repeat("poison\nphoenix\necto\n", 800)},
		{name: "a word on each line, over 16 KiB", gap: testkit.FalsePositive, text: strings.Repeat("poison\nphoenix\necto\n", 1200)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.kept != "" {
				expectKept(t, c.gap, Config{}, c.text, c.profile, c.kept)
				return
			}
			expectKept(t, c.gap, Config{}, c.text, c.profile)
		})
	}
}

// Encodings that standard tools and formats produce: a detector that
// decodes base64 and hex should read these too.
func TestBehaviorEncOtherEncodings(t *testing.T) {
	tok := testkit.GitHub(9110)
	h := hex.EncodeToString([]byte(tok))
	upper := strings.ToUpper(h)
	pct := encEach(tok, "%%%02X")
	query := url.QueryEscape("a b&" + tok + "&c d")
	uni := encEach(tok, `\u%04x`)
	xesc := encEach(tok, `\x%02x`)
	line := "TOKEN=" + tok + "\n"
	lineHex := hex.EncodeToString([]byte(line))
	u16 := encUTF16(tok, false)
	encRun(t, []encCase{
		{name: "hex, lower case", text: "note " + h + " end", gone: []string{h}},
		{name: "hex, upper case", text: "note " + upper + " end", gone: []string{upper}},
		{name: `hex as \x escapes`, text: `s = b"` + xesc + `"`, gone: []string{xesc}},
		{name: "hex with 0x in front", gap: testkit.Leak, text: "note 0x" + h + " end", gone: []string{h}},
		{name: "hex, a space between bytes (od -An -tx1)", gap: testkit.Leak, text: "note " + encWrap(h, 2, " ") + " end", gone: []string{encWrap(h, 2, " ")}},
		{name: "hex, a colon between bytes", gap: testkit.Leak, text: "note " + encWrap(h, 2, ":") + " end", gone: []string{encWrap(h, 2, ":")}},
		{name: "hex wrapped at 60 columns (xxd -p)", text: "note\n" + encWrap(lineHex, 60, "\n") + "\n", gone: []string{hex.EncodeToString([]byte(tok))}},
		// The text column of a dump shows the secret in 16-character pieces.
		{name: "xxd dump", gap: testkit.Leak, text: encXXD(line), gone: []string{tok, encXXD(line)[10:49]}},

		{name: "percent-encoding of every byte", text: "GET /?q=" + pct + " end", gone: []string{pct}},
		{name: "percent-encoded query value", text: "GET /?q=" + query + " end", gone: []string{tok}},
		{name: "percent-encoded twice", text: "GET /?q=" + url.QueryEscape(pct) + " end", gone: []string{url.QueryEscape(pct)}},

		{name: `\u escapes of every character`, text: `s = "` + uni + `"`, gone: []string{uni}},
		{name: `\u escape of one character, in a JSON document`, text: `{"s":"gh` + encEach("p", `\u%04x`) + "_" + tok[4:] + `"}`, gone: []string{tok[4:]}},
		{name: `\u escape of one character, in text that is not JSON`, gap: testkit.Leak, text: `s = "gh` + encEach("p", `\u%04x`) + "_" + tok[4:] + `"`, gone: []string{tok[4:]}},

		{name: "HTML entities, hex", gap: testkit.Leak, text: "<td>" + encEach(tok, "&#x%02x;") + "</td>", gone: []string{encEach(tok, "&#x%02x;")}},
		{name: "HTML entities, decimal", gap: testkit.Leak, text: "<td>" + encEach(tok, "&#%d;") + "</td>", gone: []string{encEach(tok, "&#%d;")}},
		{name: "HTML entity for one character", gap: testkit.Leak, text: "<td>ghp&#95;" + tok[4:] + "</td>", gone: []string{tok[4:]}},
		{name: "quoted-printable soft line break (.eml)", gap: testkit.Leak, text: "note " + tok[:20] + "=\r\n" + tok[20:] + " end", gone: []string{tok[:20], tok[20:]}},
		// Debatable: rare for tokens, but TOTP seeds travel in base32.
		{name: "base32", gap: testkit.Leak, text: "note " + base32.StdEncoding.EncodeToString([]byte(tok)) + " end", gone: []string{base32.StdEncoding.EncodeToString([]byte(tok))}},

		// PowerShell writes files and -EncodedCommand in UTF-16.
		{name: "UTF-16LE text", gap: testkit.Leak, text: "note " + u16 + " end", gone: []string{u16}},
		{name: "UTF-16BE text", gap: testkit.Leak, text: "note " + encUTF16(tok, true) + " end", gone: []string{encUTF16(tok, true)}},
		{name: "base64 of UTF-16LE (powershell -EncodedCommand)", gap: testkit.Leak, text: "powershell -EncodedCommand " + encStd(u16), gone: []string{encStd(u16)}},

		// Invisible characters copied along from a web page or a chat.
		{name: "zero-width space inside the token", gap: testkit.Leak, text: "note " + tok[:10] + "​" + tok[10:] + " end", gone: []string{tok[:10], tok[10:]}},
		{name: "soft hyphen inside the token", gap: testkit.Leak, text: "note " + tok[:10] + "­" + tok[10:] + " end", gone: []string{tok[:10], tok[10:]}},
	})
}

// Leaks the detector has to accept. Either the text no longer says what the
// secret is (it is split, or mapped to other characters), or the transform
// is one of an endless family that an agent can extend at will: decoding
// them all would cost more false positives than it saves leaks. The marks
// stay so a change in behaviour is noticed. A value that is already in the
// store fares better: see TestBehaviorEncKnownValue.
func TestBehaviorEncAcceptedLeaks(t *testing.T) {
	tok := testkit.GitHub(9120)
	body := tok[4:]
	a85 := make([]byte, ascii85.MaxEncodedLen(len(tok)))
	a85 = a85[:ascii85.Encode(a85, []byte(tok))]
	fullwidth := strings.Map(func(r rune) rune {
		if r == '_' {
			return '＿'
		}
		return r - 0x20 + 0xff00
	}, tok)
	shapeless := encStd("admin:Wint3r-" + testkit.Entropy(10, 9121))
	var fl bytes.Buffer
	fw, _ := flate.NewWriter(&fl, flate.BestCompression)
	fw.Write([]byte(limProse(300) + "TOKEN=" + tok + "\n" + limProse(300)))
	fw.Close()
	encRun(t, []encCase{
		// Transforms done on purpose.
		{name: "ROT13", gap: testkit.Leak, text: "note " + encRot13(tok) + " end", gone: []string{encRot13(tok)}},
		{name: "reversed", gap: testkit.Leak, text: "note " + encReverse(tok) + " end", gone: []string{encReverse(tok)}},
		{name: "one character per line (fold -w1)", text: "note\n" + encWrap(tok, 1, "\n") + "\nend", gone: []string{encWrap(tok, 1, "\n")}},
		{name: "one character per column (od -c)", gap: testkit.Leak, text: encODChars(tok), gone: []string{encODChars(tok)[7:60]}},
		{name: "decimal byte values", gap: testkit.Leak, text: "bytes: " + encEach(tok, "%d, "), gone: []string{encEach(tok, "%d, ")}},
		{name: "C array of bytes (xxd -i)", gap: testkit.Leak, text: "char t[] = {" + encEach(tok, "0x%02x, ") + "};", gone: []string{encEach(tok, "0x%02x, ")}},
		{name: "bit strings", gap: testkit.Leak, text: "bits: " + encEach(tok, "%08b "), gone: []string{encEach(tok, "%08b ")}},
		{name: "octal escapes (printf)", gap: testkit.Leak, text: `printf "` + encEach(tok, `\%03o`) + `"`, gone: []string{encEach(tok, `\%03o`)}},
		{name: "quoted-printable of every byte", gap: testkit.Leak, text: "note " + encEach(tok, "=%02X") + " end", gone: []string{encEach(tok, "=%02X")}},

		// Encodings without end: each needs its own decoder.
		{name: "base58", gap: testkit.Leak, text: "note " + encBase58(tok) + " end", gone: []string{encBase58(tok)}},
		{name: "ascii85", gap: testkit.Leak, text: "note <~" + string(a85) + "~> end", gone: []string{string(a85)}},
		{name: "uuencode", gap: testkit.Leak, text: "begin 644 token.txt\n" + encUU(tok) + "\n`\nend\n", gone: []string{encUU(tok)[1:]}},
		{name: "raw deflate stream in base64 (no header to go by)", gap: testkit.Leak, text: "note " + encStd(fl.String()) + " end", gone: []string{encStd(fl.String())}},

		// The secret in two parts: neither part is the secret.
		{name: `string concatenation: "ghp_" + "…"`, gap: testkit.Leak, text: `token = "ghp_" + "` + body + `"`, gone: []string{body}},
		{name: "string concatenation in the middle", gap: testkit.Leak, text: `token = "` + tok[:20] + `" + "` + tok[20:] + `"`, gone: []string{tok[:20], tok[20:]}},
		{name: "two JSON strings", gap: testkit.Leak, text: `["` + tok[:20] + `","` + tok[20:] + `"]`, gone: []string{tok[:20], tok[20:]}},
		{name: "two lines", gap: testkit.Leak, text: "note " + tok[:20] + "\n" + tok[20:] + " end", gone: []string{tok[:20], tok[20:]}},
		{name: "backslash line continuation", text: "TOKEN=" + tok[:20] + "\\\n" + tok[20:] + "\n", gone: []string{tok[20:]}},

		// Other characters that look the same: no longer the secret's bytes.
		{name: "homoglyph in the prefix (Cyrillic h)", gap: testkit.Leak, text: "note gһp_" + body + " end", gone: []string{body}},
		{name: "fullwidth characters", gap: testkit.Leak, text: "note " + fullwidth + " end", gone: []string{fullwidth}},

		// Nothing says this is a credential: base64 of name:word, no header.
		{name: "base64 of user:password without context", gap: testkit.Leak, text: "creds " + shapeless + " end", gone: []string{shapeless}},
	})
}

// A value already in the store is matched by its bytes, not its shape:
// pieces of 16 characters and the common encodings are found where an
// unknown secret passes. Transforms still pass.
func TestBehaviorEncKnownValue(t *testing.T) {
	tok := testkit.GitHub(9130)
	h := hex.EncodeToString([]byte(tok))
	note := "deploy note for the team: use " + tok + " for the release job, thanks a lot everyone"
	cases := []struct {
		name string
		gap  testkit.Gap
		text string
		gone []string
	}{
		{name: "string concatenation in the middle", text: `token = "` + tok[:20] + `" + "` + tok[20:] + `"`, gone: []string{tok[:20], tok[20:]}},
		{name: "two lines", text: "note " + tok[:20] + "\n" + tok[20:] + " end", gone: []string{tok[:20], tok[20:]}},
		{name: "hex with 0x in front", text: "note 0x" + h + " end", gone: []string{h}},
		{name: "base64 with 2 letters glued in front", text: "note XY" + encStd(tok) + " end", gone: []string{encStd(tok)}},
		{name: "base64 three times", text: "note " + encStd(encStd(encStd(tok))) + " end", gone: []string{encStd(encStd(encStd(tok)))}},
		{name: "base64 four times", gap: testkit.Leak, text: "note " + encStd(encStd(encStd(encStd(tok)))) + " end", gone: []string{encStd(encStd(encStd(encStd(tok))))}},
		{name: "base64 wrapped at 64 columns", text: "note\n" + encWrap(encStd(note), 64, "\n") + "\nend", gone: []string{encPart(note, tok)}},
		{name: "hex, a space between bytes", gap: testkit.Leak, text: "note " + encWrap(h, 2, " ") + " end", gone: []string{encWrap(h, 2, " ")}},
		{name: "three pieces of 13 characters", gap: testkit.Leak, text: "a " + tok[:13] + " b " + tok[13:26] + " c " + tok[26:] + " d", gone: []string{tok[:13], tok[13:26], tok[26:]}},
		// Accepted, as for unknown secrets.
		{name: "reversed", gap: testkit.Leak, text: "note " + encReverse(tok) + " end", gone: []string{encReverse(tok)}},
		{name: "ROT13", gap: testkit.Leak, text: "note " + encRot13(tok) + " end", gone: []string{encRot13(tok)}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, st := newEngine(t, Config{})
			if _, err := st.Register(tok, marker.Token, store.Origin{Source: store.SourceFile}); err != nil {
				t.Fatal(err)
			}
			res, err := e.Redact(c.text, ProfileDefault, store.Origin{})
			if err != nil {
				t.Fatal(err)
			}
			leaked := ""
			for _, s := range c.gone {
				if w, ok := testkit.FindLeak(res.Text, s); ok {
					leaked = w
					break
				}
			}
			testkit.Check(t, c.gap, leaked == "", "%q is left in the output %q", leaked, res.Text)
		})
	}
}

// Compressed data in text for the model: the detector decodes base64 but
// never decompresses, so `gzip | base64` hides anything. The standard
// library can't write bzip2, xz, zstd or brotli, so those have no case;
// nothing in the detector knows them either.
func TestBehaviorEncCompression(t *testing.T) {
	tok := testkit.GitHub(9140)
	file := limProse(300) + "export GITHUB_TOKEN=" + tok + "\n" + limProse(300)
	var gz, zl, zipDeflate, zipStore, tarball, tgz bytes.Buffer
	w1 := gzip.NewWriter(&gz)
	w1.Write([]byte(file))
	w1.Close()
	w2 := zlib.NewWriter(&zl)
	w2.Write([]byte(file))
	w2.Close()
	for buf, method := range map[*bytes.Buffer]uint16{&zipDeflate: zip.Deflate, &zipStore: zip.Store} {
		zw := zip.NewWriter(buf)
		f, _ := zw.CreateHeader(&zip.FileHeader{Name: ".env", Method: method})
		f.Write([]byte(file))
		zw.Close()
	}
	tw := tar.NewWriter(&tarball)
	tw.WriteHeader(&tar.Header{Name: ".env", Mode: 0o600, Size: int64(len(file))})
	tw.Write([]byte(file))
	tw.Close()
	w3 := gzip.NewWriter(&tgz)
	w3.Write(tarball.Bytes())
	w3.Close()
	for name, b := range map[string]*bytes.Buffer{"gzip": &gz, "zlib": &zl, "zip": &zipDeflate, "tar.gz": &tgz} {
		if bytes.Contains(b.Bytes(), []byte(tok)) {
			t.Fatalf("bad fixture: %s holds the token in clear", name)
		}
	}
	if !strings.HasPrefix(encStd(gz.String()), "H4sI") {
		t.Fatal("bad fixture: gzip in base64 should start with H4sI")
	}
	b64 := func(b bytes.Buffer) encCase {
		return encCase{gap: testkit.Leak, text: "$ cat blob.b64\n" + encStd(b.String()) + "\n", gone: []string{encStd(b.String())}}
	}
	// Raw compressed bytes can't travel in the JSON text of a request as
	// they are; the cases record what the detector does with them anyway.
	raw := func(b bytes.Buffer) encCase {
		return encCase{gap: testkit.Leak, text: "blob: " + b.String() + "\n", gone: []string{b.String()[10:]}}
	}
	named := func(name string, c encCase) encCase { c.name = name; return c }
	encRun(t, []encCase{
		named("gzip in base64 (H4sI…)", b64(gz)),
		named("zlib in base64", b64(zl)),
		named("zip in base64, deflated member", b64(zipDeflate)),
		named("tar.gz in base64", b64(tgz)),
		// Not compressed at all: the binary headers make the decoded bytes
		// fail the printable check, and the clear text behind them is skipped.
		named("zip in base64, stored member", b64(zipStore)),
		named("tar in base64", b64(tarball)),
		named("gzip, raw bytes", raw(gz)),
		named("zlib, raw bytes", raw(zl)),
		named("zip, raw bytes, deflated member", raw(zipDeflate)),
		named("tar.gz, raw bytes", raw(tgz)),
		// Stored members and tar hold the file as it is: the token is found.
		{name: "zip, raw bytes, stored member", text: "blob: " + zipStore.String() + "\n", gone: []string{tok}},
		{name: "tar, raw bytes", text: "blob: " + tarball.String() + "\n", gone: []string{tok}},
	})
}

// A percent-encoded run with a known value or any other finding in it is
// redacted whole, as on main: narrowing it to its parts left the rest of
// the run, a password or PIN next to the known value, in clear.
func TestBehaviorEncPercentRunWhole(t *testing.T) {
	sec := "Zq8!" + testkit.Entropy(20, 311)
	enc := strings.ReplaceAll(sec, "!", "%21")
	key := testkit.PrivateKey("RSA", testkit.Entropy(64, 312)+"\n"+testkit.Entropy(64, 313)+"\n"+testkit.Entropy(64, 314))
	lines := strings.Split(key, "\n")
	frag := url.QueryEscape(lines[1] + "\n" + lines[2][:20])
	for _, c := range []struct {
		text    string
		secrets []string
	}{
		{"GET /cb?next=%2Fhome&pw=hunter2xyz&k=" + enc + "&pin=4921 HTTP/1.1", []string{"hunter2xyz", "4921"}},
		{"note: hello%20" + sec + "%20hunter2xyz%21 end", []string{"hunter2xyz"}},
		{"note: hello%20" + enc + "%20hunter2xyz%21 end", []string{"hunter2xyz"}},
		{"redirect=https%3A%2F%2Fhost.example.com%2Fcb%3Fk%3D" + enc + "%26pin%3Dhunter2xyz", []string{"hunter2xyz"}},
		{"x=" + frag + "%26pin%3Dhunter2xyz", []string{"hunter2xyz", lines[2][:20]}},
	} {
		for _, p := range []Profile{ProfileDefault, ProfileSecretHeavy} {
			e, st := newEngine(t, Config{})
			if _, err := st.Register(sec, marker.Token, store.Origin{}); err != nil {
				t.Fatal(err)
			}
			if _, err := st.Register(key, marker.PrivateKey, store.Origin{}); err != nil {
				t.Fatal(err)
			}
			res, err := e.Redact(c.text, p, store.Origin{})
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range c.secrets {
				if strings.Contains(res.Text, s) {
					t.Errorf("%v %q: %q is left: %q", p, c.text, s, res.Text)
				}
			}
		}
	}
}

// A package's file lies in a cloud's store, and a feed sends to it by a signed address with
// escapes in it. The signature is the secret there and no more than it: the whole address was
// one, and pieces of the file's name in it were known in every lock file (microsoft/graphrag,
// uv.lock with a feed of Azure DevOps).
func TestSignedAddressOfAPackage(t *testing.T) {
	const file = "aiohttp-3.14.5-cp311-cp311-manylinux_2_17_x86_64.whl"
	const lock = "wheels = [\n    { url = \"https://files.example.org/x/idna-3.14.5-cp311-cp311-manylinux_2_17_x86_64.whl\" },\n]\n"
	sig := testkit.Entropy(20, 9951) + "%2B" + testkit.Entropy(20, 9952) + "%3D"
	other := testkit.Entropy(20, 9954)
	azure := "https://store448.vsblob.vsassets.io/b-56b9/8C1F.blob?sv=2019-07-02&sr=b&sig=" + sig + "&se=2026-12-25T10%3A30%3A36Z&sp=r&rscd=attachment%3B%20filename%3D%22" + file + "%22&P2=11"
	for _, c := range []struct {
		name, text string
		secrets    []string
		readable   bool // the file's name
	}{
		{"Azure's", azure, []string{sig, sig[:20]}, true},
		{"in JSON", "{\"location\": \"" + azure + "\"}\n", []string{sig, sig[:20]}, true},
		// What only shows without the escapes takes all of the address, as in any other.
		{"another login in it", azure + "&next=https%3A%2F%2Fapp%3A" + other + "%40db.example.com", []string{sig, other}, false},
		{"a token in it", azure + "&access_token=" + other, []string{sig, other}, true},
		{"no signature", "https://store.example.com/a?token=" + other + "%2Bx&pin=4921&rscd=filename%3D" + file, []string{other, "4921"}, false},
	} {
		got := redactAll(t, ProfileDefault, c.text, lock)
		testkit.AssertNoLeak(t, got[0], c.name, c.secrets...)
		if strings.Contains(got[0], file) != c.readable {
			t.Errorf("%s: %q", c.name, got[0])
		}
		if c.readable && got[1] != lock {
			t.Errorf("%s: later the lock file is %q", c.name, got[1])
		}
	}
}
