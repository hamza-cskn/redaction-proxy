package detect

import (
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
	} {
		lines := certLines(k.der)[:3]
		for name, form := range forms {
			// The last line is whole, or cut too.
			for _, last := range []int{64, 23} {
				l := []string{lines[0], lines[1], lines[2][:last]}
				if last < keyLineLen && (name == "JavaScript array" || name == "statements" || name == "echo lines" || name == "Java builder") {
					continue // code between the lines: see keyLineLen
				}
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
		{"a last line that is cut, behind code", statements(l[0], l[1], l[2][:23]), l[:2], []string{l[2][:23]}},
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
