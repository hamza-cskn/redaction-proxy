package detect

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"iter"
	"net/url"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// lineForm is a way to write a value over several lines, or on another line than its
// name: head, with NAME in it, stands before the value, tail behind it, and sep
// between two of its lines. A program reads then for sep.
type lineForm struct {
	gap                         testkit.Gap
	name, file, head, sep, tail string
	then                        string
	oneLine                     bool // it is none with one line
	aWord                       bool // a line of it with a blank is no value without quotes
}

func (f lineForm) text(name string, lines ...string) string {
	return strings.ReplaceAll(f.head, "NAME", name) + strings.Join(lines, f.sep) + strings.ReplaceAll(f.tail, "NAME", name)
}

const (
	kubeHead = "kind: Deployment\nspec:\n  containers:\n    - env:\n        - name: NAME\n          value: "
	kubeTail = "\n        - name: LOG_LEVEL\n          value: debug\n"
	twelve   = "\n            "
	dataHead = "kind: Secret\nstringData:\n  NAME: "
	dataTail = "\n  LOG_LEVEL: debug\n"
)

var lineForms = []lineForm{
	// YAML, a name and its value in one object.
	{name: "a block", file: "app.yaml", head: kubeHead + "|" + twelve, sep: twelve, tail: kubeTail, then: "\n"},
	{name: "a block without its last line break", file: "app.yaml", head: kubeHead + "|-" + twelve, sep: twelve, tail: kubeTail, then: "\n"},
	{name: "a block with its indent and a comment", file: "app.yaml", head: kubeHead + "|2- # the shop's" + twelve, sep: twelve, tail: kubeTail, then: "\n"},
	{name: "a folded block", file: "app.yaml", head: kubeHead + ">-" + twelve, sep: twelve, tail: kubeTail, then: " "},
	{name: "a block with its type", file: "app.yaml", head: kubeHead + "!!str |" + twelve, sep: twelve, tail: kubeTail, then: "\n"},
	{name: "quotes with a backslash", file: "app.yaml", head: kubeHead + `"`, sep: `\` + twelve, tail: `"` + kubeTail},
	{name: "quotes", file: "app.yaml", head: kubeHead + `"`, sep: twelve, tail: `"` + kubeTail, then: " "},
	{name: "single quotes", file: "app.yaml", head: kubeHead + "'", sep: twelve, tail: "'" + kubeTail, then: " "},
	{name: "quotes with an empty line", file: "app.yaml", head: kubeHead + `"`, sep: "\n" + twelve, tail: `"` + kubeTail, then: "\n"},
	{name: "without quotes", file: "app.yaml", head: kubeHead, sep: twelve, tail: kubeTail, then: " "},
	{name: "on the next line", file: "app.yaml", head: strings.TrimRight(kubeHead, " ") + twelve, sep: twelve, tail: kubeTail, then: " "},
	{name: "on the next line in quotes", file: "app.yaml", head: strings.TrimRight(kubeHead, " ") + twelve + `"`, sep: twelve, tail: `"` + kubeTail, then: " "},
	{name: "a block, the value first", file: "app.yaml", head: "    env:\n      - value: |" + twelve, sep: twelve, tail: "\n        name: NAME\n", then: "\n"},
	{name: "a block, CRLF", file: "app.yaml", head: strings.ReplaceAll(kubeHead, "\n", "\r\n") + "|\r" + twelve, sep: "\r" + twelve, tail: strings.ReplaceAll(kubeTail, "\n", "\r\n"), then: "\n"},
	// Under a key of its own.
	{name: "a key's block", file: "secret.yaml", head: dataHead + "|\n    ", sep: "\n    ", tail: dataTail, then: "\n"},
	{name: "a key's folded block", file: "secret.yaml", head: dataHead + ">\n    ", sep: "\n    ", tail: dataTail, then: " "},
	{name: "a key's quotes", file: "secret.yaml", head: dataHead + `"`, sep: "\n    ", tail: `"` + dataTail, then: " "},
	{name: "a key's quotes with a backslash", file: "secret.yaml", head: dataHead + `"`, sep: "\\\n    ", tail: `"` + dataTail},
	{name: "a key's, without quotes", file: "secret.yaml", head: dataHead, sep: "\n    ", tail: dataTail, then: " ", aWord: true},
	{name: "a key's, on the next line", file: "secret.yaml", head: "stringData:\n  NAME:\n    ", sep: "\n    ", tail: dataTail, then: " ", aWord: true},
	{name: "a key's at the left", file: "values.yaml", head: "NAME: |\n  ", sep: "\n  ", tail: "\nlog: debug\n", then: "\n"},
	{name: "a key's in a list", file: "values.yaml", head: "users:\n  - NAME: |\n      ", sep: "\n      ", tail: "\n    log: debug\n", then: "\n"},
	{name: "a key in quotes", file: "values.yaml", head: "\"NAME\": |\n  ", sep: "\n  ", tail: "\nlog: debug\n", then: "\n"},
	{name: "a key's at the end", file: "values.yaml", head: "log: debug\nNAME: |\n  ", sep: "\n  ", then: "\n"},
	// Settings.
	{name: "TOML", file: "config.toml", head: "NAME = \"\"\"\n", sep: "\n", tail: "\n\"\"\"\nlog = \"debug\"\n", then: "\n"},
	{name: "TOML with a backslash", file: "config.toml", head: "NAME = \"\"\"\\\n    ", sep: "\\\n    ", tail: "\"\"\"\nlog = \"debug\"\n"},
	{name: "TOML's literal", file: "config.toml", head: "NAME = '''\n", sep: "\n", tail: "'''\nlog = \"debug\"\n", then: "\n"},
	{name: "a .env file", file: ".env", head: "NAME=\"", sep: "\n", tail: "\"\nLOG=debug\n", then: "\n"},
	{name: "a .env file's single quotes", file: ".env", head: "NAME='", sep: "\n", tail: "'\nLOG=debug\n", then: "\n"},
	{name: "a .env file with an indent", file: ".env", head: "NAME=\"\n  ", sep: "\n  ", tail: "\"\nLOG=debug\n", then: "\n  "},
	{name: "GitHub's file of variables", file: "github_env", head: "NAME<<EOF\n", sep: "\n", tail: "\nEOF\nLOG=debug\n", then: "\n"},
	{name: "HCL", file: "main.tf", head: "  NAME = <<EOT\n", sep: "\n", tail: "\nEOT\n", then: "\n"},
	{name: "HCL with an indent", file: "main.tf", head: "  NAME = <<-EOT\n    ", sep: "\n    ", tail: "\n  EOT\n", then: "\n"},
	{name: "HCL in a call", file: "main.tf", head: "  NAME = trimspace(<<EOT\n", sep: "\n", tail: "\nEOT\n  )\n", then: "\n"},
	{name: "a file of properties", file: "app.properties", head: "NAME=", sep: "\\\n    ", tail: "\nlog=debug\n", oneLine: true},
	{name: "a file of properties, with a colon", file: "app.properties", head: "NAME: ", sep: "\\\n    ", tail: "\nlog: debug\n", oneLine: true},
	{name: "an element", file: "web.xml", head: "<server>\n  <NAME>\n    ", sep: "\n    ", tail: "\n  </NAME>\n</server>\n", then: "\n    "},
	{name: "a named element", file: "web.xml", head: "<server>\n  <entry key=\"NAME\">", sep: "\n    ", tail: "</entry>\n</server>\n", then: "\n    ", aWord: true},
	{name: "an attribute", file: "web.xml", head: "<add key=\"NAME\" value=\"", sep: "\n    ", tail: "\"/>\n", then: "\n    "},
	{name: "a git config", file: ".gitconfig", head: "[acme]\n  NAME = ", sep: "\\\n", tail: "\n  log = debug\n", oneLine: true},
	// A shell's.
	{name: "a shell's document", file: "run.sh", head: "export NAME=$(cat <<EOF\n", sep: "\n", tail: "\nEOF\n)\n", then: "\n"},
	{name: "a shell's document in quotes", file: "run.sh", head: "NAME=\"$(cat <<'EOF'\n", sep: "\n", tail: "\nEOF\n)\"\n", then: "\n"},
	{name: "a shell's read", file: "run.sh", head: "read -r -d '' NAME <<'EOF'\n", sep: "\n", tail: "\nEOF\n", then: "\n"},
	{name: "a shell's quotes", file: "run.sh", head: "export NAME='", sep: "\n", tail: "'\nexport LOG=debug\n", then: "\n"},
	{name: "a shell's quotes with a backslash", file: "run.sh", head: "export NAME=\"", sep: "\\\n", tail: "\"\nexport LOG=debug\n"},
	{name: "a Dockerfile", file: "Dockerfile", head: "ENV NAME=\"", sep: "\\\n", tail: "\" \\\n    LOG=debug\n"},
	{name: "PowerShell", file: "run.ps1", head: "$NAME = @\"\n", sep: "\n", tail: "\n\"@\n$log = 'debug'\n", then: "\n"},
	// Code.
	{name: "JavaScript's template", file: "config.js", head: "const NAME = `", sep: "\n", tail: "`\n", then: "\n"},
	{name: "JavaScript's template with an indent", file: "config.js", head: "const NAME = `\n  ", sep: "\n  ", tail: "\n`\n", then: "\n  "},
	{name: "a member in TypeScript", file: "config.ts", head: "export default {\n  NAME: `", sep: "\n", tail: "`,\n  log: 'debug',\n}\n", then: "\n"},
	{name: "strings with a sign between them", file: "config.js", head: "const NAME = '", sep: "' +\n  '", tail: "'\n"},
	{name: "Python", file: "settings.py", head: "NAME = \"\"\"", sep: "\n", tail: "\"\"\"\n", then: "\n"},
	{name: "Python, from the next line on", file: "settings.py", head: "NAME = '''\n", sep: "\n", tail: "\n'''\n", then: "\n"},
	{name: "Python's raw string", file: "settings.py", head: "NAME = r\"\"\"", sep: "\n", tail: "\"\"\"\n", then: "\n"},
	{name: "Python in a call", file: "settings.py", head: "NAME = dedent(\"\"\"\\\n    ", sep: "\n    ", tail: "\"\"\")\n", then: "\n"},
	{name: "Python's strings side by side", file: "settings.py", head: "NAME = (\n    \"", sep: "\"\n    \"", tail: "\"\n)\n"},
	{name: "Python with a backslash", file: "settings.py", head: "NAME = \"", sep: "\\\n", tail: "\"\n"},
	{name: "a variable of Python's environment", file: "settings.py", head: "os.environ[\"NAME\"] = \"\"\"", sep: "\n", tail: "\"\"\"\n", then: "\n"},
	{name: "Go", file: "main.go", head: "const NAME = `", sep: "\n", tail: "`\n", then: "\n"},
	{name: "Go's map", file: "main.go", head: "var env = map[string]string{\n\t\"NAME\": `", sep: "\n", tail: "`,\n}\n", then: "\n"},
	{name: "PHP", file: "config.php", head: "<?php\n$NAME = <<<EOT\n", sep: "\n", tail: "\nEOT;\n", then: "\n"},
	{name: "PHP's strings", file: "config.php", head: "<?php\n$NAME = '", sep: "'\n  . '", tail: "';\n"},
	{name: "Ruby", file: "config.rb", head: "NAME = <<~EOS\n  ", sep: "\n  ", tail: "\nEOS\n", then: "\n"},
	{name: "Java", file: "Config.java", head: "class A {\n  String NAME = \"\"\"\n      ", sep: "\n      ", tail: "\n      \"\"\";\n}\n", then: "\n"},
	{name: "Java's strings", file: "Config.java", head: "class A {\n  String NAME = \"", sep: "\"\n      + \"", tail: "\";\n}\n"},
	{name: "C#", file: "Config.cs", head: "const string NAME = @\"", sep: "\n", tail: "\";\n", then: "\n"},
	{name: "Kotlin", file: "Config.kt", head: "val NAME = \"\"\"\n    ", sep: "\n    ", tail: "\n\"\"\".trimIndent()\n", then: "\n"},
	{name: "Swift", file: "Config.swift", head: "let NAME = \"\"\"\n", sep: "\n", tail: "\n\"\"\"\n", then: "\n"},
	{name: "Rust", file: "config.rs", head: "const NAME: &str = r#\"", sep: "\n", tail: "\"#;\n", then: "\n"},
	{name: "Elixir", file: "config.exs", head: "config :shop, NAME: \"\"\"\n", sep: "\n", tail: "\n\"\"\"\n", then: "\n"},
	{name: "C", file: "config.h", head: "static const char *NAME =\n    \"", sep: "\"\n    \"", tail: "\";\n"},
	// Another text in it.
	{name: "a file in Go's string", file: "main_test.go", head: "const doc = `\nstringData:\n  NAME: |\n    ", sep: "\n    ", tail: "\n  log: debug\n`\n", then: "\n"},
	{name: "a file in Markdown", file: "README.md", head: "Set it:\n\n```yaml\nstringData:\n  NAME: |\n    ", sep: "\n    ", tail: "\n  log: debug\n```\n", then: "\n"},
	{name: "a patch", file: "fix.patch", head: "--- a/secret.yaml\n+++ b/secret.yaml\n@@ -1,2 +1,6 @@\n stringData:\n+  NAME: |\n+    ", sep: "\n+    ", tail: "\n   log: debug\n"},
	// Open: forms of languages that nothing here knows, and one that no sign tells.
	{gap: testkit.Leak, name: "an indent in a file of settings", file: "setup.cfg", head: "[acme]\nNAME = ", sep: "\n    ", tail: "\nlog = debug\n", then: "\n", oneLine: true},
	{gap: testkit.Leak, name: "Lua", file: "config.lua", head: "NAME = [[", sep: "\n", tail: "]]\n", then: "\n"},
	{gap: testkit.Leak, name: "a Makefile", file: "Makefile", head: "define NAME\n", sep: "\n", tail: "\nendef\n", then: "\n"},
}

// lineValues are what stands in them: each word of a password is one that is known
// by its name alone.
func lineValues() map[string][]string {
	return map[string][]string{
		"one random line":    {testkit.Entropy(24, 8101)},
		"two random lines":   {testkit.Entropy(24, 8102), testkit.Entropy(24, 8103)},
		"three random lines": {testkit.Entropy(24, 8104), testkit.Entropy(24, 8105), testkit.Entropy(11, 8106)},
		"wrapped at 64":      {testkit.Entropy(64, 8107), testkit.Entropy(64, 8108), testkit.Entropy(20, 8109)},
		"one line of words":  {"Zeytin" + "Kapi" + "4817"},
		"two lines of words": {"Zeytin" + "Kapi" + "4817", "pencere" + "Yolu" + "2209"},
	}
}

// asMarked is text with a "#" for each marker.
func asMarked(text string) string { return marker.Pattern.ReplaceAllString(text, "#") }

// The user's question was whether a value of several lines in a Kubernetes file is
// hidden as one beside its name is. It was in a few of these forms, and from two lines
// on in none but a block of base64.
func TestValueOverLines(t *testing.T) {
	for _, f := range lineForms {
		t.Run(f.file+" "+f.name, func(t *testing.T) {
			var bad []string
			for _, name := range []string{"ACME_DB_PASSWORD", "ACME_API_KEY", "ACME_DB_CONN_STR", "ACME_DB_CONNECTION_STRING", "ACME_DSN"} {
				for what, lines := range lineValues() {
					if f.oneLine && len(lines) == 1 {
						continue
					}
					random := !strings.Contains(what, "words")
					if !random && !strings.HasSuffix(name, "PASSWORD") && !strings.HasSuffix(name, "KEY") {
						continue // the name of a service, for all that is known (TestConnectionNames)
					}
					e, _ := newEngine(t, Config{})
					res, err := e.RedactFile(f.file, f.text(name, lines...), ProfileDefault, fromFile)
					if err != nil {
						t.Fatal(err)
					}
					// Each line where it was, and all around it.
					want := f.text(name, slices.Repeat([]string{"#"}, len(lines))...)
					if got := asMarked(res.Text); got != want {
						bad = append(bad, fmt.Sprintf("%s, %s: %q, want %q", name, what, got, want))
						continue
					}
					if f.then == "" && f.file == "fix.patch" {
						continue // two values can be mixed there
					}
					// And the value is known as a program reads it.
					whole := strings.Join(lines, f.then)
					if vs := storedValues(e); !slices.Contains(vs, whole) {
						bad = append(bad, fmt.Sprintf("%s, %s: %q is not known, but %q", name, what, whole, vs))
					}
				}
			}
			testkit.Check(t, f.gap, len(bad) == 0, "%d values, the last %s", len(bad), bad[max(0, len(bad)-1):])
		})
	}
}

func storedValues(e *Engine) (vs []string) {
	for _, en := range e.store.Entries() {
		vs = append(vs, en.Value)
	}
	return vs
}

// Elsewhere the value stands as a program has read it: in the output of printenv, in
// a string of JSON, in a request. It is one value there. Of its lines one that is a
// secret by itself is hidden wherever it stands, and a line of words is not.
func TestValueOverLinesElsewhere(t *testing.T) {
	random := []string{testkit.Entropy(24, 8111), testkit.Entropy(24, 8112)}
	words := []string{"correct horse", "battery staple 48"}
	for _, f := range lineForms {
		if f.gap != testkit.Works || f.file == "fix.patch" || f.oneLine {
			continue
		}
		for _, lines := range [][]string{random, words} {
			if f.aWord && len(lines[0]) < 24 {
				continue
			}
			whole := strings.Join(lines, f.then)
			quoted, _ := json.Marshal(whole)
			for _, text := range []string{"it is " + whole + "\n", `{"said": ` + string(quoted) + `}`, "GET /?q=" + url.QueryEscape(whole)} {
				e, _ := newEngine(t, Config{})
				if _, err := e.RedactFile(f.file, f.text("ACME_DB_PASSWORD", lines...), ProfileDefault, fromFile); err != nil {
					t.Fatal(err)
				}
				res, err := e.Redact(text, ProfileDefault, store.Origin{})
				if err != nil {
					t.Fatal(err)
				}
				if marker.Pattern.FindString(res.Text) == "" || strings.Contains(res.Text, lines[0]) || strings.Contains(res.Text, lines[1]) {
					t.Errorf("%s %s: %q in %q", f.file, f.name, lines, res.Text)
				}
				for i, line := range lines {
					text := "it is " + line + ", he said"
					if res, _ := e.Redact(text, ProfileDefault, store.Origin{}); (res.Text == text) != strings.Contains(line, " ") {
						t.Errorf("%s %s: line %d alone: %q", f.file, f.name, i, res.Text)
					}
				}
			}
		}
	}
}

// Of an address or a connection string only the password is hidden, over lines as on
// one: a program has to read the rest, and the proxy needs the host.
func TestAddressOverLines(t *testing.T) {
	random, word := testkit.Entropy(24, 8151), "Zeytin"+"Kapi"+"4817"
	for _, f := range lineForms {
		if f.gap != testkit.Works {
			continue
		}
		for _, name := range []string{"ACME_DB_CONN_STR", "ACME_DB_CONNECTION_STRING", "ACME_DSN", "ACME_DATABASE_URL", "ACME_SETTING"} {
			for _, pw := range []string{random, word} {
				for what, lines := range map[string][]string{
					"a URL":                       {"postgres://shop:PW@db.corp-tools.example:5432/shop?sslmode=require"},
					"two URLs":                    {"postgres://shop:PW@db.corp-tools.example:5432/shop", "postgres://shop:PW@db.corp-tools.example:5432/orders"},
					"libpq's":                     {"host=db.corp-tools.example port=5432 user=app password=PW dbname=shop"},
					"libpq's over lines":          {"host=db.corp-tools.example port=5432", "user=app password=PW", "dbname=shop"},
					"Go's for MySQL":              {"app:PW@tcp(db.corp-tools.example:3306)/shop?parseTime=true"},
					"a string":                    {"Server=db.corp-tools.example,1433;Database=shop;User Id=app;Password=PW;Encrypt=true;"},
					"a string over lines":         {"Server=db.corp-tools.example,1433;Database=shop;", "User Id=app;Password=PW;", "Encrypt=true;"},
					"a string, the password last": {"Server=db.corp-tools.example,1433;Database=shop;User Id=app;", "Password=PW"},
				} {
					if f.oneLine && len(lines) == 1 {
						continue
					}
					e, _ := newEngine(t, Config{})
					text := f.text(name, lines...)
					res, err := e.RedactFile(f.file, strings.ReplaceAll(text, "PW", pw), ProfileDefault, fromFile)
					if err != nil {
						t.Fatal(err)
					}
					if got, want := asMarked(res.Text), strings.ReplaceAll(text, "PW", "#"); got != want {
						t.Errorf("%s %s, %s, %s: %q, want %q", f.file, f.name, name, what, got, want)
					}
				}
			}
		}
	}
}

// A text can end inside a value: the first lines of a file, what has come of an answer.
// What there is of the value is hidden, and what stands below it stays.
func TestValueWithoutItsEnd(t *testing.T) {
	random := []string{testkit.Entropy(24, 8161), testkit.Entropy(24, 8162), testkit.Entropy(24, 8163)}
	words := []string{"correct horse", "battery staple 48", "and a third"}
	for _, f := range lineForms {
		t.Run(f.file+" "+f.name, func(t *testing.T) {
			gap := f.gap
			switch f.name {
			case "a block, the value first", // the name comes later
				"an element", "a named element", "an attribute", // a "<password>" in a text would take all behind it
				"strings with a sign between them", "Python in a call", "Python's strings side by side", "PHP", "PHP's strings", "Java's strings", "Rust", "C": // no code
				gap = testkit.Leak
			}
			var bad []string
			for _, lines := range [][]string{random, words} {
				if (f.aWord || f.oneLine) && len(lines[0]) < 24 {
					continue
				}
				whole := f.text("ACME_DB_PASSWORD", lines...)
				second := strings.Index(whole, lines[1])
				for _, end := range []int{second, second + len(lines[1])/2, second + len(lines[1]) + 1} {
					text := strings.TrimRight(whole[:end], " ")
					e, _ := newEngine(t, Config{})
					res, err := e.RedactFile(f.file, text, ProfileDefault, fromFile)
					if err != nil {
						t.Fatal(err)
					}
					want := strings.Replace(text, lines[0], "#", 1)
					if end > second {
						want = strings.Replace(want, text[second:min(len(text), second+len(lines[1]))], "#", 1)
					}
					// A "\" at the text's end can be the value's, too.
					if got := asMarked(res.Text); strings.TrimRight(got, "\\") != strings.TrimRight(want, "\\") {
						bad = append(bad, fmt.Sprintf("%q, want %q", got, want))
					}
				}
			}
			testkit.Check(t, gap, len(bad) == 0, "%d texts, the last %s", len(bad), bad[max(0, len(bad)-1):])
		})
	}
	pw := testkit.Entropy(24, 8171)
	for _, c := range []struct {
		gap        testkit.Gap
		file, text string
	}{
		{file: "app.yaml", text: "- name: ACME_DB_PASSWORD\n  value: \"PW"},
		{file: "app.yaml", text: "- name: ACME_DB_PASSWORD\n  value: \"PW\n- name: LOG\n  value: debug\n"},
		{file: "secret.yaml", text: "stringData:\n  password: 'PW\n  log: debug\nkind: Secret\n"},
		{file: ".env", text: "ACME_DB_PASSWORD=\"PW\nLOG=debug\nPORT=25\n"},
		{file: "run.sh", text: "export ACME_DB_PASSWORD='PW\nexport LOG=debug\n"},
		{file: "run.sh", text: "ACME_DB_PASSWORD=$(cat <<EOF\nPW\nLOG=debug\n"},
		// Open, as it was: no line tells of the end.
		{gap: testkit.Leak, file: ".env", text: "ACME_DB_PASSWORD=\"PW"},
		{gap: testkit.Leak, file: ".env", text: "ACME_DB_PASSWORD=\"PW\nLOG=\"debug\"\n"},
	} {
		e, _ := newEngine(t, Config{})
		res, _ := e.RedactFile(c.file, strings.ReplaceAll(c.text, "PW", pw), ProfileDefault, fromFile)
		want := strings.ReplaceAll(c.text, "PW", "#")
		testkit.Check(t, c.gap, asMarked(res.Text) == want, "%s: %q, want %q", c.file, asMarked(res.Text), want)
	}
	// No C++, whose "<<" begins no document, and no search for a setting.
	expectReadable(t, []inFile{
		{file: "notes.md", text: "It says\ncout << token << endl;\nand goes on.\n"},
		{file: "notes.md", text: "Look for it:\n\n    grep -rn 'password=\"' src\n\nIt has to find nothing.\n"},
	})
}

// An answer comes in pieces, and a value over lines in several of them. Nothing of it is
// passed on before it is hidden.
func TestValueOverLinesInPieces(t *testing.T) {
	random := []string{testkit.Entropy(24, 8161), testkit.Entropy(24, 8162), testkit.Entropy(24, 8163)}
	words := []string{"correct horse", "battery staple 48", "and a third"}
	for _, f := range lineForms {
		if f.gap != testkit.Works || slices.Contains([]string{"Elixir", "C", "Go's map"}, f.name) {
			continue // code is a text in an answer: a name in a call or behind a type says less there
		}
		var bad []string
		for _, lines := range [][]string{random, words} {
			if (f.aWord || f.oneLine) && len(lines[0]) < 24 {
				continue
			}
			text := "Here it is:\n\n" + f.text("ACME_DB_PASSWORD", lines...) + "\nThat is all.\n"
			e, _ := newEngine(t, Config{})
			all, err := e.Redact(text, ProfileDefault, store.Origin{})
			if err != nil {
				t.Fatal(err)
			}
			for _, size := range []int{1, 17, 64} {
				e, _ := newEngine(t, Config{})
				if got := asMarked(fuzzStreamRun(t, &fuzzWorld{e: e}, slices.Collect(piecesOf(text, size)), ProfileDefault)); got != asMarked(all.Text) {
					bad = append(bad, fmt.Sprintf("in pieces of %d: %q, at once %q", size, got, asMarked(all.Text)))
				}
			}
		}
		gap := testkit.Works
		if f.name == "a block, the value first" || f.name == "an element" {
			gap = testkit.Leak // TestValueWithoutItsEnd
		}
		testkit.Check(t, gap, len(bad) == 0, "%s %s: %d texts, the last %s", f.file, f.name, len(bad), bad[max(0, len(bad)-1):])
	}
}

func piecesOf(text string, size int) iter.Seq[string] {
	return func(yield func(string) bool) {
		for ; text != "" && yield(text[:min(size, len(text))]); text = text[min(size, len(text)):] {
		}
	}
}

// In another language than English the name says the same, and the value is known as it
// is written there.
func TestValueOverLinesInOtherLanguages(t *testing.T) {
	random := testkit.Entropy(24, 8171)
	for _, tc := range []struct{ file, name, text, want, whole string }{
		{"values.yaml", "Turkish", "veritabani:\n  şifre: |\n    kırmızı elma 48\n    " + random + "\n  port: 25\n", "veritabani:\n  şifre: |\n    #\n    #\n  port: 25\n", "kırmızı elma 48\n" + random},
		{"app.yaml", "German", "- name: DB_KENNWORT\n  value: >-\n    die rote Birne 48\n    " + random + "\n- name: LOG\n", "- name: DB_KENNWORT\n  value: >-\n    #\n    #\n- name: LOG\n", "die rote Birne 48 " + random},
		{"config.py", "French", "MOT_DE_PASSE = \"\"\"la pomme verte 48\n" + random + "\"\"\"\n", "MOT_DE_PASSE = \"\"\"#\n#\"\"\"\n", "la pomme verte 48\n" + random},
	} {
		e, _ := newEngine(t, Config{})
		res, err := e.RedactFile(tc.file, tc.text, ProfileDefault, fromFile)
		if err != nil {
			t.Fatal(err)
		}
		if got := asMarked(res.Text); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		} else if vs := storedValues(e); !slices.Contains(vs, tc.whole) {
			t.Errorf("%s: %q is not known, but %q", tc.name, tc.whole, vs)
		}
	}
}

// A file under a secret's name is one still, and a program has to read it: what is
// secret in it has a name there, as in a file of its own. On one line it is hidden as a
// whole. The first is from duo-labs/py_webauthn.
func TestFileUnderASecretsName(t *testing.T) {
	a, b := testkit.Entropy(40, 8181), testkit.Entropy(24, 8182)
	expectReadable(t, []inFile{
		{file: "auth.py", text: "verify(credential=\"\"\"{\n    \"id\": \"ZoIKP1JQvKdrYj1bTUPJ2eTUsbLeFkv\",\n    \"type\": \"public-key\",\n    \"response\": {\n        \"transports\": [\"nfc\"]\n    }\n}\"\"\")\n"},
	})
	for _, tc := range []struct{ file, text, want string }{
		{"values.yaml", "credentials: |\n  [default]\n  aws_access_key_id=" + "AKIA" + "Z7VRSQ5TJN2XMPLX" + "\n  aws_secret_access_key=" + a + "\n", "credentials: |\n  [default]\n  aws_access_key_id=#\n  aws_secret_access_key=#\n"},
		{"values.yaml", "db_secret: |\n  {\n    \"username\": \"shop\",\n    \"password\": \"" + b + "\",\n    \"engine\": \"postgres\"\n  }\n", "db_secret: |\n  {\n    \"username\": \"shop\",\n    \"password\": \"#\",\n    \"engine\": \"postgres\"\n  }\n"},
		{"main.tf", "  secret_string = <<EOT\n{\n  \"username\": \"shop\",\n  \"password\": \"" + b + "\"\n}\nEOT\n", "  secret_string = <<EOT\n{\n  \"username\": \"shop\",\n  \"password\": \"#\"\n}\nEOT\n"},
		{".env", "ACME_CREDENTIALS='{\n  \"type\": \"service_account\",\n  \"secret\": \"" + b + "\"\n}'\n", "ACME_CREDENTIALS='{\n  \"type\": \"service_account\",\n  \"secret\": \"#\"\n}'\n"},
	} {
		e, _ := newEngine(t, Config{})
		p := ProfileDefault
		if tc.file == ".env" {
			p = ProfileSecretHeavy
		}
		res, err := e.RedactFile(tc.file, tc.text, p, fromFile)
		if err != nil {
			t.Fatal(err)
		}
		if got := asMarked(res.Text); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.file, got, tc.want)
		}
	}
	// A key with its armor and a certificate are one value by their form, under any name.
	body := encWrap(testkit.Entropy(400, 8183), 64, "\n")
	for name, v := range map[string]string{
		"tls_private_key": testkit.PrivateKey("RSA", body), "tls.crt": testkit.PEM("BEGIN CERTIFICATE") + "\n" + body + "\n" + testkit.PEM("END CERTIFICATE"),
	} {
		e, _ := newEngine(t, Config{})
		res, _ := e.RedactFile("values.yaml", name+": |\n  "+strings.ReplaceAll(v, "\n", "\n  ")+"\nlog: debug\n", ProfileDefault, fromFile)
		if want := name + ": |\n  #\nlog: debug\n"; asMarked(res.Text) != want {
			t.Errorf("%q, want %q", asMarked(res.Text), want)
		}
	}
	// Open, as in a file of its own: the name in it says nothing.
	e, _ := newEngine(t, Config{})
	res, _ := e.RedactFile("values.yaml", "credentials: |\n  {\n    \"user\": \"shop\",\n    \"blob\": \""+b+"\"\n  }\n", ProfileDefault, fromFile)
	testkit.Check(t, testkit.Leak, !strings.Contains(res.Text, b), "%q", res.Text)
}

// Strings that code puts together have the line breaks that it writes: what is hidden is
// what stands before each, so a key is read line by line. From elunez/eladmin.
func TestLineBreaksThatCodeWrites(t *testing.T) {
	a, b := testkit.Entropy(64, 8191), testkit.Entropy(64, 8192)
	e, _ := newEngine(t, Config{})
	res, err := e.RedactFile("rsa.js", "const privateKey = '"+a+"\\n' +\n  '"+b+"\\n'\n", ProfileDefault, fromFile)
	if want := "const privateKey = '#\\n' +\n  '#\\n'\n"; err != nil || asMarked(res.Text) != want {
		t.Errorf("%q, want %q", res.Text, want)
	}
	if vs := storedValues(e); !slices.Contains(vs, a+"\n"+b) {
		t.Errorf("the whole is not known, but %q", vs)
	}
}

// What isn't hidden on one line isn't on several either: a text about a secret, a
// script, a file, what a template puts in, a certificate's public half.
func TestNoValueOverLines(t *testing.T) {
	expectReadable(t, []inFile{
		{file: "values.yaml", text: "password_help: |\n  Choose a password of twelve signs.\n  It has to have a digit and an upper case letter.\nlog: debug\n"},
		{file: "values.yaml", text: "password: |\n  Choose a password of twelve signs.\n  It has to have a digit and an upper case letter.\nlog: debug\n"},
		{file: "values.yaml", text: "token_description: >-\n  The token that the shop\n  sends to the bank.\nlog: debug\n"},
		{file: "values.yaml", text: "# The password of the shop.\n#\n# password:\n#   see the wiki\npassword:\nlog: debug\n"},
		{file: "values.yaml", text: "secret:\n  name: shop\n  key: password\n"},
		{file: "values.yaml", text: "secrets:\n  - shop-db\n  - shop-mail\n"},
		{file: "values.yaml", text: "password:\n  secretKeyRef:\n    name: shop\n    key: password\n"},
		{file: "values.yaml", text: "password:\n  {{- include \"shop.password\" . | nindent 4 }}\n"},
		{file: "values.yaml", text: "password: |\n  {{ .Values.password }}\n  {{ .Values.salt }}\n"},
		{file: "app.yaml", text: "- name: ACME_DB_PASSWORD\n  value: |\n    {{ .Values.password }}\n- name: LOG\n"},
		{file: "app.yaml", text: "- name: ACME_DB_PASSWORD\n  value:\n    $(DB_PASSWORD)\n- name: LOG\n"},
		{file: "app.yaml", text: "- name: ACME_DB_PASSWORD\n  value: \"\"\n- name: LOG\n"},
		{file: "app.yaml", text: "- name: ACME_DB_PASSWORD\n  valueFrom:\n    secretKeyRef:\n      name: shop\n      key: password\n"},
		{file: ".github/workflows/ci.yml", text: "jobs:\n  test:\n    steps:\n      - name: Check the token\n        run: |\n          npm ci\n          npm run test -- --token \"$TOKEN\"\n      - name: password\n        run: |\n          ./reset-password.sh\n          echo done\n"},
		{file: "configmap.yaml", text: "kind: ConfigMap\ndata:\n  password-policy.conf: |\n    minlen = 12\n    dcredit = -1\n  init-token.sh: |\n    #!/bin/sh\n    set -e\n    vault token lookup\n"},
		{file: "seed.sql", text: "UPDATE users\nSET password =\n  crypt(new_password, gen_salt('bf'))\nWHERE id = 1;\n"},
		{file: "db.py", text: "SECRET_QUERY = \"\"\"\nSELECT id, name\nFROM secrets\nWHERE owner = %s\n\"\"\"\n"},
		{file: "main.tf", text: "variable \"db_password\" {\n  description = <<EOT\nThe password of the shop's database.\nIt comes from the vault.\nEOT\n}\n"},
		{file: "main.tf", text: "  password = <<EOT\n${random_password.db.result}\nEOT\n"},
		{file: "settings.py", text: "PASSWORD = os.environ[\"PASSWORD\"]\n\"\"\"The password of the shop's database,\nfrom its environment.\"\"\"\n"},
		{file: "settings.py", text: "class Login:\n    password: str\n    \"\"\"The password as it was typed,\n    without blanks.\"\"\"\n"},
		{file: "help.js", text: "const passwordHelp = `Choose a password of twelve signs.\nIt has to have a digit.`\n"},
		{file: "help.js", text: "const password = `${prefix}\n${suffix}`\n"},
		{file: "run.sh", text: "export PASSWORD=\"$(cat <<EOF\n$DB_PASSWORD\nEOF\n)\"\n"},
		{file: "run.sh", text: "psql \"$TOKEN\" <<EOF\nselect 1;\nselect 2;\nEOF\n"},
		{file: ".env", text: "PASSWORD=\nLOG=debug\n"},
		{file: "config.toml", text: "password_note = \"\"\"\nAsk Bob for the password.\nHe has it.\n\"\"\"\n"},
		{file: "web.xml", text: "<password>\n  <minLength>12</minLength>\n  <digits>1</digits>\n</password>\n"},
		{file: "a.rb", text: "stub_request(:post, url).with(basic_auth: %w[client rotated])"}, // chatwoot/chatwoot
		{file: "a.ts", text: "const versionedToken = /^([a-z]+)[0-9]+$/.exec(token);"},        // n8n-io/n8n
		// The same.
		{file: "Card.vue", text: "<card\n  @select-credential=\"\n    (_item, authType, credentialId) => emit('select-credential', authType, credentialId)\n  \"\n/>"},
		{file: "Card.vue", text: "<card\n  @select-credential=\"(provider, id) => emit('selectCredential', provider, id)\"\n/>"},
		{file: "Card.vue", text: "<card\n  @toggle-dynamic-credentials=\"\n    isDynamicCredentialsDrawerOpen = !isDynamicCredentialsDrawerOpen\n  \"\n/>"},
		{file: "users.vue", text: "<btn @change-password=\"(target) => (dialogConfirmEdit.activator = target)\" />"}, // gotson/komga
		// Yelp/detect-secrets
		{file: "plugin.py", text: "secret = r'([a-zA-Z0-9_\\-]{44}(?![a-zA-Z0-9_\\-]))'\n"}, {file: "plugin.py", text: "opt_basic_auth = r'(?:[\\w\\-:%]*\\@)?'\n"},
		// A quote that ends one string and begins no other: Stirling-Tools/Stirling-PDF, and what autoconf writes (valkey-io/valkey).
		{file: "test.sh", text: "local api_key=$(docker inspect \"$name\" | grep \"SECURITY_CUSTOMGLOBALAPIKEY=\" | cut -d'=' -f2)\nif [ -n \"$api_key\" ]; then\n"},
		{file: "configure", text: "  { printf \"%s\\n\" \"$as_me:${as_lineno-$LINENO}: error: in \\`$ac_pwd':\" >&5\nprintf \"%s\\n\" \"$as_me: error: in \\`$ac_pwd':\" >&2;}\n  { printf \"%s\\n\" \"$as_me: error\" >&5\n"},
	})
}

// The name of a connection string stands before an address far more often than before
// a secret: a value is one there if it is random, and nothing to connect to.
func TestConnectionNames(t *testing.T) {
	for _, form := range []inFile{
		{file: "app.yaml", text: "- name: NAME\n  value: PW\n"}, {file: "app.yaml", text: "- name: NAME\n  value: \"PW\"\n"}, {file: "values.yaml", text: "NAME: PW\n"},
		{file: ".env", text: "NAME=PW\n"}, {file: "run.sh", text: "export NAME='PW'\n"}, {file: "config.toml", text: "NAME = \"PW\"\n"}, {file: "main.tf", text: "  NAME = \"PW\"\n"},
		{file: "config.json", text: `{"NAME": "PW"}`}, {file: "config.js", text: "const NAME = 'PW'\n"}, {file: "settings.py", text: "NAME = 'PW'\n"},
	} {
		for _, name := range []string{"ACME_DB_CONN_STR", "ACME_DB_CONNECTION_STRING", "ACME_DSN", "acmeConnectionString", "acme-conn-str", "acme.dsn", "AcmeConnString"} {
			e, _ := newEngine(t, Config{})
			text := func(v string) string {
				return strings.NewReplacer("NAME", name, "PW", v).Replace(form.text)
			}
			for _, v := range []string{testkit.Entropy(32, 8121), testkit.Entropy(43, 8122) + "=", fmt.Sprintf("%x", sha256.Sum256([]byte("8123")))[:32]} {
				if res, _ := e.RedactFile(form.file, text(v), ProfileDefault, fromFile); asMarked(res.Text) != text("#") {
					t.Errorf("%s: %q is readable", form.file, res.Text)
				}
			}
			for _, v := range []string{
				"db", "localhost", "postgres", "shop-postgres-primary-0", "db.corp-tools.example:5432",
				"/run/secrets/shop_db_connection_string", "/cloudsql/shop-prod-283914:europe-west4:orders-2f", "shop-prod-283914:europe-west4:orders-2f", "file:./dev.db", "sqlite:///var/lib/shop/data.db",
				"arn:aws:secretsmanager:eu-central-1:123456789012:secret:shop/db-AbCdEf", "java:comp/env/jdbc/ShopDataSource", "java:/jdbc/ShopPostgresDS2", "ConnectionStrings:DefaultConnection", "ShopDbContextConnection2",
				"postgres://db.corp-tools.example:5432/shop?sslmode=require", "Server=db.corp-tools.example,1433;Database=shop;Integrated Security=true", "host=db.corp-tools.example port=5432 dbname=shop sslmode=require",
				"mongodb+srv://cluster0.ab12c.mongodb.example/shop", "https://o447951.ingest.sentry.example/4504120", "tcp(db.corp-tools.example:3306)/shop", "${SHOP_DATABASE_URL}", "shop_production_replica_2024", "oracle/XEPDB1", "DRIVER={PostgreSQL Unicode}",
			} {
				if res, _ := e.RedactFile(form.file, text(v), ProfileDefault, fromFile); res.Text != text(v) {
					t.Errorf("%s: %q is hidden: %q", form.file, text(v), res.Text)
				}
			}
		}
	}
}

// A line of the value that is shown without the others (git blame, grep) is hidden as
// in its file: the file says what it is.
func TestLineOfAValueShownAlone(t *testing.T) {
	random := []string{testkit.Entropy(24, 8131), testkit.Entropy(24, 8132), testkit.Entropy(24, 8133)}
	words := []string{"correct horse", "battery staple 48", "and a third"}
	for _, f := range lineForms {
		if f.gap != testkit.Works || f.file == "fix.patch" {
			continue
		}
		for _, lines := range [][]string{random, words} {
			if (f.aWord || f.oneLine) && len(lines[0]) < 24 {
				continue
			}
			text, at := f.text("ACME_DB_PASSWORD", lines...), 0
			e, _ := newEngine(t, Config{})
			all, err := e.RedactFile(f.file, text, ProfileDefault, fromFile)
			if err != nil {
				t.Fatal(err)
			}
			for n, l := range strings.SplitAfter(text, "\n") {
				s, end := at, at+len(strings.TrimRight(l, "\r\n"))
				at += len(l)
				e, _ := newEngine(t, Config{})
				cuts, err := e.RedactShown(f.file, text, [][2]int{{s, end}}, ProfileDefault, fromFile)
				if got, want := positions(cuts, s, end), positions(all.cuts(0), s, end); err != nil || !slices.Equal(got, want) {
					t.Errorf("%s %s, line %d: %v is hidden, in the file %v: %q %v", f.file, f.name, n+1, got, want, l, err)
				}
			}
		}
	}
}

// In a file of secrets every name counts, and a value in quotes goes on there too. An
// address keeps all but its password.
func TestSettingOverLines(t *testing.T) {
	a, b, word := testkit.Entropy(24, 8141), testkit.Entropy(24, 8142), "Zeytin"+"Kapi"+"4817"
	for _, tc := range []struct{ name, file, text, want string }{
		{"a password", ".env", "DB_PASSWORD=\"" + a + "\n" + b + "\"\nLOG=debug\n", "DB_PASSWORD=\"#\n#\"\nLOG=debug\n"},
		{"in single quotes", ".env", "DB_PASSWORD='" + a + "\n" + b + "'\nLOG=debug\n", "DB_PASSWORD='#\n#'\nLOG=debug\n"},
		{"words", ".env", "DB_PASSWORD=\"correct horse\nbattery staple\"\nLOG=debug\n", "DB_PASSWORD=\"#\n#\"\nLOG=debug\n"},
		{"three lines", ".env", "DB_PASSWORD=\"correct horse\n" + a + "\nbattery staple\"\nLOG=debug\n", "DB_PASSWORD=\"#\n#\n#\"\nLOG=debug\n"},
		{"exported", ".env", "export DB_PASSWORD=\"" + word + "\n" + b + "\"\nexport LOG=debug\n", "export DB_PASSWORD=\"#\n#\"\nexport LOG=debug\n"},
		{"a name that says little", ".env", "ACME_LICENSE=\"" + a + "\n" + b + "\"\nLOG=debug\n", "ACME_LICENSE=\"#\n#\"\nLOG=debug\n"},
		{"a connection string", ".env", "DB=\"Server=db;\nPassword=" + word + ";\nDatabase=shop\"\nLOG=debug\n", "DB=\"Server=db;\nPassword=#;\nDatabase=shop\"\nLOG=debug\n"},
		{"an address", ".env", "DB_URL=\"\npostgres://shop:" + word + "@db.corp-tools.example/shop\n\"\nLOG=debug\n", "DB_URL=\"\npostgres://shop:#@db.corp-tools.example/shop\n\"\nLOG=debug\n"},
		{"words of a token", ".env", "ACME_TOKEN=\"correct horse\nbattery staple\"\nLOG=debug\n", "ACME_TOKEN=\"#\n#\"\nLOG=debug\n"},
		{"a quote that nothing closes", ".env", "ACME_SECRET=\"" + a + "\nDB_PASSWORD=\"@" + word + "\"\nLOG=debug\n", "ACME_SECRET=#\nDB_PASSWORD=\"#\"\nLOG=debug\n"},
		{"a quote that another opens", ".env", "ACME_NAME=\"the shop\nDB_PASSWORD=" + word + "\nACME_EMPTY=\"\"\nLOG=debug\n", "ACME_NAME=\"the shop\nDB_PASSWORD=#\nACME_EMPTY=\"\"\nLOG=debug\n"},
		{"a text", ".env", "GREETING=\"Welcome to the shop\nand good night\"\nLOG=debug\n", "GREETING=\"Welcome to the shop\nand good night\"\nLOG=debug\n"},
		{"a block of YAML", "secrets.yaml", "db:\n  password: |\n    " + a + "\n    " + b + "\n  log: debug\n", "db:\n  password: |\n    #\n    #\n  log: debug\n"},
		{"a block of words", "secrets.yaml", "db:\n  password: >-\n    correct horse\n    battery staple\n  log: debug\n", "db:\n  password: >-\n    #\n    #\n  log: debug\n"},
	} {
		e, _ := newEngine(t, Config{})
		res, err := e.RedactFile(tc.file, tc.text, ProfileSecretHeavy, fromFile)
		if err != nil {
			t.Fatal(err)
		}
		if got := asMarked(res.Text); got != tc.want {
			t.Errorf("%s in %s: %q, want %q", tc.name, tc.file, got, tc.want)
		}
	}
}
