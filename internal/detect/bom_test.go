package detect

import (
	"encoding/json"
	"strings"
	"testing"

	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// Visual Studio and PowerShell begin a file with a byte order mark, and Go's JSON
// takes no document behind one: such an appsettings.json was read as if it were
// source, where "\"" in a password ends it and a value with an escape is another
// one than in the .env beside it.
func TestJSONBehindAByteOrderMark(t *testing.T) {
	pw, tok := testkit.Entropy(20, 7301), testkit.GitHub(7302)
	var body strings.Builder
	for i := range uint64(150) {
		body.WriteString(testkit.Entropy(64, 7310+i) + "\n")
	}
	pem, err := json.Marshal(testkit.PrivateKey("RSA", body.String()))
	if err != nil {
		t.Fatal(err)
	}
	for name, doc := range map[string]string{
		"an escape in a password":   `{"ConnectionStrings": {"Password": "` + pw[:8] + `\"` + pw[8:] + `"}, "port": 5432}`,
		"a letter as an escape":     `{"Password": "` + pw[:8] + `\u0026` + pw[8:] + "\"}\n",
		"JSON in a string":          `{"payload": "{\"token\": \"` + tok + `\", \"n\": 1}", "after": "` + tok + `"}`,
		"a value for a cut":         `{"key": ` + string(pem) + `, "after": "` + tok + `"}`,
		"a list":                    "\r\n [\"" + tok + "\", 1]\r\n",
		"nothing to hide":           `{"port": 5432}`,
		"no document, but its half": `{"Password": "` + pw + `", "port": 5432`,
	} {
		t.Run(name, func(t *testing.T) {
			redact := func(text string) (Result, *Engine) {
				e, _ := newEngine(t, Config{})
				res, err := e.RedactFile("appsettings.json", text, ProfileDefault, store.Origin{Source: store.SourceFile})
				if err != nil {
					t.Fatal(err)
				}
				return res, e
			}
			plain, _ := redact(doc)
			res, e := redact(byteOrderMark + doc)
			if res.Real() != byteOrderMark+doc {
				t.Errorf("real: %.200q", res.Real())
			}
			if res.Text != byteOrderMark+plain.Text {
				t.Errorf("with the mark: %.300q\nwithout: %.300q", res.Text, plain.Text)
			}
			if name != "nothing to hide" {
				testkit.AssertNoLeak(t, res.Text, "the document", pw[8:], tok, string(pem[100:160]))
			}
			if JSONDocument(doc) != JSONDocument(byteOrderMark+doc) {
				t.Error("a document is one behind the mark, and nothing else is")
			}
			// What a file taught is found elsewhere.
			if strings.Contains(doc, pw[:8]+`\"`) {
				if out, _ := e.MaskKnown("it is " + pw[:8] + `"` + pw[8:] + " there"); strings.Contains(out, pw[8:]) {
					t.Errorf("elsewhere: %q", out)
				}
			}
		})
	}
	if JSONDocument(byteOrderMark+byteOrderMark+"{}") || JSONDocument(byteOrderMark) {
		t.Error("two marks, or one and nothing, are no document")
	}
}

// The first line of any other file is read behind the mark as without it.
func TestFirstLineBehindAByteOrderMark(t *testing.T) {
	word, tok := testkit.Word(7304), testkit.GitHub(7305)
	for _, c := range []struct {
		file, text string
		gap        testkit.Gap
	}{
		{".env", "DB_PASSWORD=" + word + "\nPORT=1\n", testkit.Works},
		{".env", "export DB_PASSWORD='" + word + "'\n", testkit.Works},
		{"app.properties", "db.password=" + word + "\n", testkit.Works},
		{"config.yml", "password: " + word + "\nport: 1\n", testkit.Works},
		{"settings.ini", "password = " + word + "\n", testkit.Works},
		{"Program.cs", `var password = "` + word + `";`, testkit.Works},
		// libpq takes the mark for a part of the host's name: no such file works.
		{".pgpass", "db.corp-tools.io:5432:app:app:" + word + "\n", testkit.Leak},
		{".netrc", "machine git.corp-tools.io login me password " + word + "\n", testkit.Works},
		{"users.csv", "email,password\nayse@corp-tools.io," + word + "\n", testkit.Works},
		{"token.txt", tok + "\n", testkit.Works},
	} {
		p := ProfileDefault
		if strings.HasPrefix(c.file, ".") {
			p = ProfileSecretHeavy
		}
		redact := func(text string) string {
			e, _ := newEngine(t, Config{})
			res, err := e.RedactFile(c.file, text, p, store.Origin{Source: store.SourceFile})
			if err != nil {
				t.Fatal(err)
			}
			return res.Text
		}
		plain, marked := redact(c.text), redact(byteOrderMark+c.text)
		testkit.Check(t, c.gap, marked == byteOrderMark+plain, "%s: %q\nwithout the mark: %q", c.file, marked, plain)
	}
}
