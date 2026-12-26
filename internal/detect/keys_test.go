package detect

import (
	"fmt"
	"strconv"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// Armor lines as real repositories hold them: in an error message, a test,
// a document, a function that puts armor on or takes it off. No line holds
// a key, so every text stays as it is. Before, the code after such a BEGIN
// line was "the key", to the end of the file, and 16-byte pieces of it,
// such as throw new Error(, were markers in thousands of other files.
func TestArmorWithoutKeyStays(t *testing.T) {
	bC, eC := testkit.PEM("BEGIN CERTIFICATE"), testkit.PEM("END CERTIFICATE")
	bK, eK := testkit.PEM("BEGIN PRIVATE KEY"), testkit.PEM("END PRIVATE KEY")
	bR, eR := testkit.PEM("BEGIN RSA PRIVATE KEY"), testkit.PEM("END RSA PRIVATE KEY")
	bP, eP := testkit.PEM("BEGIN PUBLIC KEY"), testkit.PEM("END PUBLIC KEY")
	bG, eG := testkit.PEM("BEGIN PGP PUBLIC KEY BLOCK"), testkit.PEM("END PGP PUBLIC KEY BLOCK")
	for name, text := range map[string]string{
		"error message": "throw new OperationalError(\n\t'The certificate must start with " + bC + ").',\n\t{ cause: error },\n);\n" +
			"export function createSecureContextOptions(settings) {\n\tconst validatedSettings = checkSettings(settings);\n}\n",
		"list of headers":      "PEM_HEADERS = [\n    b\"" + bC + "\",\n    b\"" + bK + "\",\n    b\"" + bP + "\",\n]\n\ndef is_pem_format(key):\n    return any(h in key for h in PEM_HEADERS)\n",
		"comments with b\"\"":  "# b\"" + bC + "\",\n# b\"" + bP + "\",\nPEM_BLOCK_PATTERN = 1\n",
		"header alone in code": "tJ=\"" + bP + "\";function n2t(t){let e=t.publicKey.keyDetails;return e}\n",
		"header in a test":     "const key = '" + bR + "';\n\nconst storage = new Storage();\nexpect(storage.privateKeyFileName).toBe(key);\n",
		"header with a dummy":  "const key = '" + bR + "\\n' +\n  'yabba dabba doo';\nconst other = '" + bK + "vertex-test-key';\n",
		"header and dots":      "expect(parse(\"" + bK + "\\nMIIE...\"));\nexpect(parse('" + bC + " ...'));\n",
		"header repeated":      "    data = b\"" + bP + "\" * 10000\n    with pytest.raises(InvalidKeyError):\n        algorithm.prepare_key(data)\n",
		"header in a regexp":   "assert.Regexp(t, \"^" + bP + ".*\", pub)\nregexache.MustCompile(\"^" + bC + "\")),\n",
		"header prefix check":  "if (!value.startsWith('" + bP + "\\n')) return false;\nconst body = value.slice(PUBLIC_KEY_HEADER_LENGTH);\n",

		"armor taken off":      "String key = pem.replace(\"" + bK + "\", \"\")\n    .replace(\"" + eK + "\", \"\")\n    .replaceAll(\"\\\\s\", \"\");\n",
		"armor off, by regexp": "return pem\n    .replace(/" + bP + "/g, '')\n    .replace(/" + eP + "/g, '')\n    .replace(/\\s+/g, '');\n",
		"armor matched":        "const re = /" + bC + "[\\s\\S]*?" + eC + "/g;\npattern: \"" + bC + "\\\\n(?P<Padding>[\\\\t ]+)\\\\.\\\\.\\\\.\\\\n" + eC + "\"\n",
		"armor put on, Java":   "String pem = \"" + bC + "\\n\"\n    + Base64.getMimeEncoder(64, \"\\n\".getBytes()).encodeToString(cert.getEncoded())\n    + \"\\n" + eC + "\\n\";\n",
		"armor put on, PHP":    "return \"" + bP + "\\r\\n\" .\n    \\chunk_split(\\base64_encode($rsaPublicKey), 64) .\n    '" + eP + "';\n",
		"armor put on, shell":  "{\n  echo \"" + bC + "\"\n  echo \"$CERT_BODY\"\n  echo \"" + eC + "\"\n} > cert.pem\n",
		"armor put on, Elixir": "if String.starts_with?(cleaned, \"" + bC + "\") do\n  cleaned\nelse\n  \"" + bC + "\\n\" <> cleaned <> \"\\n" + eC + "\"\nend\n",
		"armor put on, Python": "out.write(\"" + bC + "\\n\")\nfor i in range(0, len(b64), 64):\n    out.write(b64[i:i + 64] + \"\\n\")\nout.write(\"" + eC + "\\n\")\n",
		"template":             "const cert = `" + bC + "\\n${TEST_CERT_MULTILINE}\\n" + eC + "`;\nconst key = `" + bK + "${'A'.repeat(130)}" + eK + "`;\n",
		"variables":            "lines := []string{\n\t\"" + bC + "\",\n\tcertificateBody64,\n\t\"" + eC + "\",\n}\n",
		"other END in a test":  "expect(parse('" + bR + "\\nabc\\n" + testkit.PEM("END EC PRIVATE KEY") + "')).toBe(null);\nit('keeps the padding', () => {\n\tconst padded = pad(key);\n});\n" + eR + "\n",

		"placeholder of dots":  "key: |\n  " + bK + "\n  ...\n  " + eK + "\n",
		"commented dots":       "# key: |\n  # " + bC + "\n  # ...\n  # " + eC + "\n",
		"placeholder of words": "   " + bK + "\n   <private key contents here delimited at 64 characters per row>\n   " + eK + "\n",
		"dummy body":           "expect(parse('" + bK + "\\ntest-key\\n" + eK + "'));\nexpect(parse('" + bC + "\\nTEST\\n" + eC + "'));\n",
		"empty block":          bC + "\n" + eC + "\n",
		"body of words":        bR + "\nsomethingSuperRandomAndSecretHereThatShouldNeverBeShared\n" + eR + "\n", // detect-secrets
		"PGP without a key": bG + "\nComment: Gitea isn't a key server. The keys are exported as the user uploaded them.\n" +
			"Note: This user hasn't uploaded any GPG keys.\n\n\n=twTO\n" + eG + "`)\n\t// Import the key\n",
	} {
		for _, p := range []Profile{ProfileDefault, ProfileSecretHeavy} {
			if res, _ := redactFresh(t, Config{}, text, p); res.Text != text {
				t.Errorf("%s, %v profile: changed\n got %q\nwant %q", name, p, res.Text, text)
			}
		}
	}
}

// A key cut short, without its END line, in every place an armor line was
// found alone in: its lines are hidden and the code after them stays.
func TestCutKeyIsHidden(t *testing.T) {
	const after = "func parseSettings(input string) error { return nil }"
	joined := func(before, sep, end string) func(string, []string) string {
		return func(begin string, l []string) string { return before + begin + sep + strings.Join(l, sep) + end }
	}
	each := func(before, open, between, end string) func(string, []string) string {
		return func(begin string, l []string) string {
			return before + open + begin + between + open + strings.Join(l, between+open) + end
		}
	}
	forms := map[string]func(begin string, l []string) string{
		"file":                         joined("", "\n", "\n\n"),
		"CRLF file":                    joined("", "\r\n", "\r\n\r\n"),
		"raw string":                   joined("const key = `", "\n", "\n`\n\n"),
		"triple quotes":                joined("KEY = \"\"\"", "\n", "\n\"\"\"\n"),
		"triple quotes, new line":      joined("key = \"\"\"\\\n", "\n", "\"\"\"\n"),
		"escaped line ends":            joined("key := \"", `\n`, "\\n\"\n"),
		"escaped CRLF":                 joined("key := \"", `\r\n`, "\\r\\n\"\n"),
		"escaped twice":                joined("body := `{\"key\":\"", `\\n`, "\"}`\n"),
		"escaped, no last line end":    joined("{ key: '", `\n`, "', name: 'web' }\n"),
		"one line, spaces":             joined("key = '", " ", "'\n"),
		"one line, in an error":        joined("Error: invalid key '", " ", "': no END line\n"),
		"line ends escaped by a slash": joined("KEY='", "\\\n", "'\n"),
		"Go literals joined":           each("key := ", "\"", "\\n\" +\n\t", "\\n\"\n"),
		"PHP literals joined":          each("$key = ", "'", "' . \"\\n\" .\n    ", "';\n"),
		"Python literals side by side": each("key = (\n    ", "b\"", "\\n\"\n    ", "\\n\"\n)\n"),
		"C literals with backslashes":  each("static const char *key = ", "\"", "\\r\\n\" \\\n    ", "\\r\\n\";\n"),
		"JavaScript array":             each("const key = [\n  ", "'", "',\n  ", "',\n].join('\\n');\n"),
		"statements":                   each("", "pem += \"", "\\n\"\n", "\\n\"\n"),
		"echo lines":                   each("", "echo '", "' >> key.pem\n", "' >> key.pem\n"),
		"Java builder":                 each("", "    builder.append(\"", "\").append('\\n');\n", "\").append('\\n');\n"),
		"XML element":                  joined("<key>", "\n", "</key>\n"),
		"YAML block":                   each("tls:\n  key: |\n", "    ", "\n", "\n  port: 8443\n"),
		"comment":                      each("", "# ", "\n", "\n#\n"),
		"comment in code":              each("", " * ", "\n", "\n */\n"),
		"quoted mail":                  each("", "> ", "\n", "\n\n"),
		"git diff":                     each("", "+", "\n", "\n+\n"),
		"grep -n":                      each("", "deploy/tls/server.pem:12:", "\n", "\ndeploy/tls/server.pem:13:\n"),
		"slashes escaped": func(begin string, l []string) string {
			return "key := '" + begin + `\n` + strings.ReplaceAll(strings.Join(l, `\n`), "/", `\/`) + "'\n"
		},
	}
	f := keyFix()
	// One line in 64 begins with a plus. In quotes it was taken for an operator, so the
	// line had other code beside it than the next one, and the last line stayed.
	pluses := keyBytes("pluses", 300)
	for i := 0; i < len(pluses); i += 48 {
		pluses[i] = 62 << 2
	}
	for _, k := range []struct {
		label  string
		fields string
		der    []byte
	}{
		{"PRIVATE KEY", "", f.rsaPKCS8},
		{"RSA PRIVATE KEY", "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,0A1B2C3D4E5F60718293A4B5C6D7E8F9\n\n", keyBytes("encrypted", 300)},
		{"PGP PRIVATE KEY BLOCK", "Version: GnuPG v2.0.22 (GNU/Linux)\nComment: it's the build server's\n\n", keyBytes("pgp", 300)},
		{"CERTIFICATE", "", f.cert},
		{"PUBLIC KEY", "", f.rsaPKIX},
		{"EC PRIVATE KEY", "", pluses},
	} {
		lines := certLines(k.der)[:3]
		for name, form := range forms {
			// The last line is whole, or cut too.
			for _, last := range []int{64, 23} {
				l := []string{lines[0], lines[1], lines[2][:last]}
				text := form(testkit.PEM("BEGIN "+k.label), l) + after + "\n"
				if k.fields != "" {
					if name != "file" && name != "raw string" {
						continue
					}
					text = strings.Replace(text, "KEY-----\n", "KEY-----\n"+k.fields, 1)
					text = strings.Replace(text, "BLOCK-----\n", "BLOCK-----\n"+k.fields, 1)
				}
				res, _ := redactFresh(t, Config{}, text, ProfileDefault)
				for _, s := range l {
					if w, ok := testkit.FindLeak(res.Text, s); ok {
						t.Errorf("%s, %s: %q of the key is left in %q", k.label, name, w, res.Text)
						break
					}
				}
				if !strings.HasSuffix(res.Text, after+"\n") {
					t.Errorf("%s, %s: the code after the key is gone: %q", k.label, name, res.Text)
				}
			}
		}
	}
}

// One line in 64 begins with a "+". It was read as one with a sign in front of it, so the
// next one had other code around it than the last, and a key that is cut ended there.
func TestCutKeyWithAPlus(t *testing.T) {
	body := testkit.Entropy(151, 9990)
	for _, format := range []string{"const key = [\n  '%s',\n  '%s',\n  '+%s',\n  '%s',\n].join('\\n');\n", "echo '%s' >> key.pem\necho '%s' >> key.pem\necho '+%s' >> key.pem\necho '%s' >> key.pem\n"} {
		res, _ := redactFresh(t, Config{}, fmt.Sprintf(format, testkit.PEM("BEGIN PRIVATE KEY"), body[:64], body[65:128], body[128:]), ProfileDefault)
		testkit.Check(t, testkit.Works, !strings.Contains(res.Text, body[128:136]), "the last line is shown: %q", res.Text)
	}
}

// Some JSON encoders escape a slash. One line of a key in 64 begins with one:
// in text that is no JSON document the last, short line stayed in clear then.
func TestKeyLineBeginsWithAnEscapedSlash(t *testing.T) {
	for _, label := range []string{"PRIVATE KEY", "PUBLIC KEY", "CERTIFICATE"} {
		for i := range 3 {
			for _, last := range []int{64, 23} {
				l := certLines(keyBytes("slash", 144))[:3]
				l[i] = "/" + l[i][1:]
				l[2] = l[2][:last]
				const after = `const root = '\/srv\/www'; const web = "\/";` + "\n"
				text := "key := '" + testkit.PEM("BEGIN "+label) + `\n` + strings.ReplaceAll(strings.Join(l, `\n`), "/", `\/`) + "'\n" + after
				res, _ := redactFresh(t, Config{}, text, ProfileDefault)
				for _, s := range l {
					testkit.AssertNoLeak(t, res.Text, label+", line "+strconv.Itoa(i)+", "+strconv.Itoa(last)+" characters in the last", s[1:])
				}
				if !strings.HasSuffix(res.Text, after) {
					t.Errorf("%s, line %d: what follows is hidden: %q", label, i, res.Text)
				}
			}
		}
	}
}

// A private key in a log, a hunk of git's diff or on a screen has something
// around each line, and often a part of it is missing. The lines are hidden, the
// short one at the end too, and what is around them stays. Of the end of a
// key, without its BEGIN line, only lines that stood alone were found.
func TestKeyWithCodeAroundEachLine(t *testing.T) {
	far := strings.Repeat(`,"label":"a service of the shop"`, 9)
	for _, f := range []struct{ name, before, after string }{
		{"an echo each", "echo \"", "\" >> deploy.pem"},
		{"a page", "", "<br>"},
		{"a page's list", "  <li><code>", "</code></li>"},
		{"a list", "", ","},
		{"a list of strings", "    \"", "\","},
		{"a statement each", "+pem += \"", "\\n\";"},
		{"a log", "2024-05-01T12:00:0§ INFO [main] ", " (deploy.go:14§)"},
		{"a line's number", "  §:  ", " |"},
		{"docker's log", "{\"log\":\"", "\\n\",\"stream\":\"stdout\",\"time\":\"2024-05-01T12:00:0§.12345678§Z\"}"},
		{"an id each, and long lines", "{\"text\":\"", "\",\"id\":\"b§f3-ce1§a\"" + far + "}"},
	} {
		for _, last := range []int{0, 2, 6, 22, 38} { // letters in the last line, but for its two signs
			key := []string{testkit.Entropy(64, 51), testkit.Entropy(64, 52), testkit.Entropy(64, 53)}
			if last > 0 {
				key = append(key, testkit.Entropy(last, 54)+"==")
			}
			bK, eK := testkit.PEM("BEGIN RSA PRIVATE KEY"), testkit.PEM("END RSA PRIVATE KEY")
			for part, lines := range map[string][]string{
				"the key":       append(append([]string{bK}, key...), eK),
				"its beginning": append([]string{bK}, key...),
				"its end":       append(key[:len(key):len(key)], eK),
			} {
				var b, left strings.Builder
				for i, line := range lines {
					n := strings.NewReplacer("§", strconv.Itoa(i))
					b.WriteString(n.Replace(f.before) + line + n.Replace(f.after) + "\n")
					if line != bK && line != eK {
						line = "<privatekey>"
					}
					left.WriteString(n.Replace(f.before) + line + n.Replace(f.after) + "\n")
				}
				res, _ := redactFresh(t, Config{}, b.String(), ProfileDefault)
				testkit.AssertNoLeak(t, res.Text, f.name+", "+part, key...)
				// A BEGIN line may be hidden with the key, and what is between them.
				if got := marker.Pattern.ReplaceAllString(res.Text, "<$1>"); part == "its end" && got != left.String() {
					t.Errorf("%s, %d letters in the last line:\n got %q\nwant %q", f.name, last, got, left.String())
				}
			}
		}
	}
}

// A terminal's colours are no part of a line, and no code: the key goes on behind them.
func TestKeyInColours(t *testing.T) {
	bK, eK := testkit.PEM("BEGIN PRIVATE KEY"), testkit.PEM("END PRIVATE KEY")
	coloured := func(lines ...string) string {
		return "\x1b[1;32m" + strings.Join(lines, "\x1b[0m\n\x1b[1;32m") + "\x1b[0m\n"
	}
	for _, last := range []string{testkit.Entropy(22, 53) + "==", testkit.Entropy(24, 53), testkit.Entropy(12, 53)} {
		key := []string{testkit.Entropy(64, 51), testkit.Entropy(64, 52), last}
		for name, tc := range map[string]struct{ text, want string }{
			"the whole key": {coloured(append(append([]string{bK}, key...), eK)...), coloured("<privatekey>")},
			"its beginning": {coloured(append([]string{bK}, key...)...) + "$ ls\n", coloured("<privatekey>") + "$ ls\n"},
			"its end":       {"$ tail key.pem\n" + coloured(append(key[:len(key):len(key)], eK)...), "$ tail key.pem\n" + coloured("<privatekey>")},
		} {
			res, _ := redactFresh(t, Config{}, tc.text, ProfileDefault)
			if got := marker.Pattern.ReplaceAllString(res.Text, "<$1>"); got != tc.want {
				t.Errorf("%s, %d letters in the last line: got %q, want %q", name, len(last), got, tc.want)
			}
		}
	}
}

// Below a key that is cut, a word in the same code is no line of it. (With
// nothing around it, it may be: there it is hidden.)
func TestWordBelowACutKeyStays(t *testing.T) {
	key := []string{testkit.Entropy(64, 51), testkit.Entropy(64, 52)}
	lines := append([]string{testkit.PEM("BEGIN RSA PRIVATE KEY")}, key...)
	for name, f := range map[string]struct{ before, after string }{
		"an echo each":     {"echo \"", "\" >> notes.txt"},
		"a list":           {"  \"", "\","},
		"a list in a page": {"<li>", "</li>"},
		"a statement each": {"out += \"", "\\n\""},
	} {
		for _, word := range []string{"web", "server", "production"} {
			behind := f.before + word + f.after + "\n"
			text := f.before + strings.Join(lines, f.after+"\n"+f.before) + f.after + "\n" + behind
			res, _ := redactFresh(t, Config{}, text, ProfileDefault)
			testkit.AssertNoLeak(t, res.Text, name, key...)
			if !strings.HasSuffix(res.Text, behind) {
				t.Errorf("%s: %q is gone from the end of %q", name, word, res.Text)
			}
		}
	}
}

// A program that names an armor line, or takes one off, has other things above an
// END and below a BEGIN: words in the same code, and sums of files further away.
// They stay.
func TestTextAroundAnArmorLineStays(t *testing.T) {
	bC, eC := testkit.PEM("BEGIN CERTIFICATE"), testkit.PEM("END CERTIFICATE")
	sum := func(seed uint64) string { return testkit.Entropy(43, seed) + "=" }
	for name, text := range map[string]string{
		"sums of files, then code": "var sums = []string{\n\t\"" + sum(1) + "\",\n\t\"" + sum(2) + "\",\n}\n\n" +
			"// trim takes the armor off a certificate, so that what is left of it can be decoded by the caller.\nfunc trim(text string) string {\n" +
			"\ttext = strings.TrimSpace(text)\n\ttext = strings.TrimPrefix(text, armor)\n\treturn strings.TrimSuffix(text, \"" + eC + "\")\n}\n",
		"code, then sums of files": "func holds(text string) bool {\n\treturn strings.HasPrefix(strings.TrimSpace(text), \"" + bC + "\")\n}\n\n" +
			"// These are the sums of the files that a release has. They are written by the script beside this file, once a release is built,\n" +
			"// and a client compares them with what it has got, before it unpacks anything.\nvar sums = []string{\n\t\"" + sum(1) + "\",\n\t\"" + sum(2) + "\",\n}\n",
		"words, each with a comma":      "header,\nbody,\n" + eC + ",\n",
		"words, each with an echo":      "echo \"$HEADER\"\necho \"nothing\"\necho \"" + eC + "\"\n",
		"a sum in hex above it":         "echo \"" + strings.Repeat("0123456789abcdef", 4) + "\"\necho \"" + eC + "\"\n",
		"names as long as a key's line": "echo \"somethingSuperRandomAndSecretHereThatShouldNeverBeShared\"\necho \"" + eC + "\"\n",
	} {
		if res, _ := redactFresh(t, Config{}, text, ProfileDefault); res.Text != text {
			t.Errorf("%s: changed\n got %q\nwant %q", name, res.Text, text)
		}
	}
}

// Known gaps of a cut key: what is too short to tell a key from code. The
// whole lines above it are hidden.
func TestCutKeyKnownGaps(t *testing.T) {
	l := certLines(keyFix().rsaPKCS8)
	bK := testkit.PEM("BEGIN PRIVATE KEY")
	statements := func(lines ...string) string {
		return "pem = \"" + bK + "\\n\"\npem += \"" + strings.Join(lines, "\\n\"\npem += \"") + "\\n\"\nserver.use(pem);\n"
	}
	for _, tc := range []struct {
		name, text   string
		hidden, left []string
	}{
		{"short lines, code between them", statements(l[0][:32], l[0][32:], l[1][:32]), nil, []string{l[0][:32], l[0][32:], l[1][:32]}},
		{"a last line that reads as a word", bK + "\n" + l[0] + "\n" + l[1] + "\nMain (the log ends here)\n", l[:2], []string{"\nMain "}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, _ := redactFresh(t, Config{}, tc.text, ProfileDefault)
			for _, s := range tc.hidden {
				testkit.AssertNoLeak(t, res.Text, tc.name, s)
			}
			for _, s := range tc.left {
				testkit.Check(t, testkit.Leak, !strings.Contains(res.Text, s), "%q is left in %q", s, res.Text)
			}
		})
	}
}

// Code between a BEGIN and an END line: with a key's lines in it, they are
// hidden, whether the code is part of the block or stays.
func TestKeyInCodeBetweenArmorLines(t *testing.T) {
	f := keyFix()
	l := certLines(f.rsaPKCS8)
	bK, eK := testkit.PEM("BEGIN PRIVATE KEY"), testkit.PEM("END PRIVATE KEY")
	for name, text := range map[string]string{
		"a variable for the first line": "key := \"" + bK + "\\n\" + firstLineOfTheKey + \"\\n" + strings.Join(l[1:], "\\n") + "\\n" + eK + "\"\n",
		"a mask in the middle":          bK + "\n" + l[1] + "\n[...]\n" + l[2] + "\n" + eK + "\n",
		"statements":                    "pem = \"" + bK + "\\n\"\npem += \"" + strings.Join(l[1:4], "\\n\"\npem += \"") + "\\n\"\npem += \"" + eK + "\"\n",
		"a loop after the key": "const begin = \"" + bK + "\"\nconst body = \"" + l[1] + "\"\nfor _, line := range strings.Split(body, \"\\n\") {\n\twriter.WriteString(line)\n" +
			"\tif err := writer.Flush(); err != nil {\n\t\treturn fmt.Errorf(\"writing the key: %w\", err)\n\t}\n}\nconst end = \"" + eK + "\"\n",
	} {
		res, _ := redactFresh(t, Config{}, text, ProfileDefault)
		for _, s := range l[1:] {
			if w, ok := testkit.FindLeak(res.Text, s); ok {
				t.Errorf("%s: %q of the key is left in %q", name, w, res.Text)
			}
		}
		if name == "a loop after the key" && !strings.Contains(res.Text, "\nfor _, line := range strings.Split(body, \"\\n\") {\n") {
			t.Errorf("%s: the code is gone: %q", name, res.Text)
		}
	}
}

// The text that comes with a key's lines, a PGP comment or an indent, is
// part of the value and is no piece to look for in other files.
func TestTextOfAKeyIsNoKnownValue(t *testing.T) {
	body := certLines(keyBytes("pgp body", 300))
	key := "    " + testkit.PEM("BEGIN PGP PRIVATE KEY BLOCK") + "\n    Comment: These keys are exported as the user uploaded them\n\n    " +
		strings.Join(body, "\n    ") + "\n    " + testkit.PEM("END PGP PRIVATE KEY BLOCK") + "\n"
	e, _ := newEngine(t, Config{})
	file := store.Origin{Source: store.SourceFile}
	if res, err := e.Redact(key, ProfileDefault, file); err != nil || !strings.HasPrefix(res.Text, "    __redacted_"+string(marker.PrivateKey)) {
		t.Fatalf("the key is not hidden: %v", err)
	}
	other := "// These keys are exported as the user uploaded them\nif ok {\n                return\n}\n"
	if res, _ := e.Redact(other, ProfileDefault, file); res.Text != other {
		t.Errorf("got %q", res.Text)
	}
	if res, _ := e.Redact("part: "+body[1][5:45], ProfileDefault, file); strings.Contains(res.Text, body[1][20:36]) {
		t.Errorf("a part of the key is left: %q", res.Text)
	}
}
