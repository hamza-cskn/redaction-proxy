package detect

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// positions are the cuts that are in text[s:e], without what stands for them.
func positions(cuts []Cut, s, e int) [][2]int {
	var out [][2]int
	for _, c := range cuts {
		if c.Start < e && s < c.End {
			out = append(out, [2]int{max(c.Start, s) - s, min(c.End, e) - s})
		}
	}
	return out
}

// A line that is shown alone hides what it hides in its file: with the language
// known, with the name above it, in a string or a block that began long before.
func TestLineIsReadWithItsFile(t *testing.T) {
	v := func(i int) string { return testkit.Entropy(20, 9400+uint64(i)) }
	far := func(line string) string { return strings.Repeat(line+"\n", 1+(Nearby+500)/len(line)) }
	wrapped := func(s, indent string) string { return indent + encWrap(s, 60, "\n"+indent) + "\n" }
	key := testkit.PrivateKey("RSA", strings.TrimSpace(wrapped(testkit.Entropy(6400, 9410), "")))
	lines := strings.Count(key, "\n") + 1
	// Each line of the key in one of a file, with its number.
	each := func(format string) string {
		var b strings.Builder
		for i, l := range strings.Split(key, "\n") {
			fmt.Fprintf(&b, format+"\n", 10+i%50, l)
		}
		return b.String()
	}
	rows := func(indent string) string { // a value of 200 lines, 6 KB
		var b strings.Builder
		for i := range 200 {
			fmt.Fprintf(&b, "%shorse %s!\n", indent, testkit.Entropy(24, 9440+uint64(i))) // no base64
		}
		return b.String()
	}
	type file struct {
		text   string
		p      Profile
		hidden int // how many of the lines have something hidden
	}
	files := map[string]file{
		"mail.ts":         {far("// the server wants it so") + "const password: string = \"" + v(0) + "\";\nconst port: number = 25;\n" + far("// that is all"), ProfileDefault, 1},
		"Mail.java":       {far("// it's the server's") + "    mail.setPassword(\"" + v(1) + "\");\n    mail.setUser(\"app\");\n", ProfileDefault, 1},
		"login.go":        {"package a\n\nvar conf = `\n" + far("port = 25") + "password = \"" + v(2) + "\"\n" + far("retries = 3") + "`\n\nvar b = []byte(\"" + v(3) + "\")\n", ProfileDefault, 1},
		"doc.py":          {"\"\"\"How to log in.\n\n" + far("Don't share it, it's yours.") + "    login(password=\"" + v(4) + "\")\n\"\"\"\nimport os\n", ProfileDefault, 1},
		"above.js":        {far("// more") + "connect({\n  password:\n    '" + v(5) + "',\n})\n", ProfileDefault, 1},
		"old.pem":         {far("note") + key + "\n" + far("note"), ProfileDefault, 2 + strings.Count(key, "\n") - 1},
		"secret.yaml":     {"apiVersion: v1\nkind: Secret\ndata:\n  tls.key: |\n" + wrapped(b64(key), "    ") + "  mode: YWJj\n", ProfileDefault, strings.Count(wrapped(b64(key), ""), "\n")},
		"deploy.yaml":     {far("# more") + "env:\n  - name: DB_PASSWORD\n    value: " + v(6) + "\n  - name: MODE\n    value: fast\n", ProfileDefault, 1},
		"long.yaml":       {far("# more") + "env:\n  - name: DB_PASSWORD\n    description: |\n" + far("      of the shop") + "    value: " + v(16) + "\n  - name: MODE\n    value: fast\n", ProfileDefault, 1},
		"long.tf":         {"variable \"db_password\" {\n  default = \"" + v(17) + "\"\n  description = <<EOT\n" + far("Of the shop.") + "EOT\n}\n\nset {\n  value = \"" + v(18) + "\"\n  description = <<EOT\n" + far("Of the shop.") + "EOT\n  name = \"db.sifre\"\n}\n", ProfileDefault, 2},
		"conf.json":       {"{\n" + far(`  "note": "it is so",`) + "  \"smtp\": {\n    \"password\":\n      \"" + v(8) + "\",\n    \"port\": 25\n  }\n}\n", ProfileDefault, 1},
		"bom.json":        {"\ufeff{\"smtp\": {\"password\": \"" + v(14) + "\"}, \"port\": 25}\n", ProfileDefault, 1},
		"bom-lines.json":  {"\ufeff{\n" + far(`  "note": "it is so",`) + "  \"password\": \"" + v(15) + "\"\n}\n", ProfileDefault, 1},
		"use.ipynb":       {"{\"cells\": [{\"source\": [\n" + far(`  "a = 1\n",`) + "  \"password = '" + v(9) + "'\\n\"\n]}]}\n", ProfileDefault, 1},
		"dos.ts":          {strings.ReplaceAll(far("// one")+"const password: string = \""+v(10)+"\";\nlet a = 1;\n", "\n", "\r\n"), ProfileDefault, 1},
		".env":            {far("MODE=fast") + "AUTH_ADMIN=" + testkit.Word(9411) + "\nPORT=25\n", ProfileSecretHeavy, 1},
		"none.go":         {"package a\n\n" + far("var password = os.Getenv(\"PASSWORD\")") + "// It's the password: ask Bob.\n", ProfileDefault, 0},
		"key.ipynb":       {notebook(t, far("a = 1")+each("k%d = '%s'"), far("done")), ProfileDefault, lines - 2},
		"printed.ipynb":   {notebook(t, far("a = 1"), far("done")+key+"\n"+far("done")), ProfileDefault, lines - 2},
		"next.ipynb":      {notebook(t, far("a = 1")+"password = \\\n  '"+v(12)+"'\nb = 2\n", "2"), ProfileDefault, 1},
		"next.py":         {far("a = 1") + "password = \\\n  '" + v(13) + "'\nb = 2\n", ProfileDefault, 1},
		"boot.log":        {far("12:00:01 app: started") + each("12:00:%d app: %s") + far("12:01:02 app: up"), ProfileDefault, lines},
		"tail.log":        {each("12:00:%d app: %s")[len("12:00:10 app: -----BEGIN RSA PRIVATE KEY-----\n"):] + far("12:01:02 app: up"), ProfileDefault, lines - 1},
		"list.yaml":       {far("# more") + "lines:\n" + each("  - \"%[2]s\"") + "mode: fast\n", ProfileDefault, lines},
		"keys.sh":         {far("a=1") + each("printf '%%d %%s' %d '%s' | tee -a /tmp/of-the-server >&2") + far("b=1"), ProfileDefault, lines},
		"tail.sh":         {strings.SplitN(each("printf '%%d %%s' %d '%s' | tee -a /tmp/of-the-server >&2"), "\n", 2)[1] + far("b=1"), ProfileDefault, lines - 2},
		"mail.eml":        {far("X-Note: more") + "\n" + wrapped(testkit.Entropy(2*maxFoldedLen, 9414), "") + "\n" + far("the end"), ProfileDefault, (2*maxFoldedLen + 59) / 60}, // too much to be judged
		"minified.min.js": {strings.Repeat("a(1);", 1000) + "b({password:\"" + v(11) + "\"});" + strings.Repeat("c(2);", 1000) + "\nd()\n", ProfileDefault, 1},
		"value.yaml":      {far("# more") + "smtp:\n  password: |\n" + rows("    ") + "  port: 25\n", ProfileDefault, 200},
		"value.env":       {far("# more") + "SMTP_PASSWORD='" + rows("") + "'\nPORT=25\n", ProfileSecretHeavy, 200},
		"value.tf":        {far("# more") + "  smtp_password = <<EOT\n" + rows("") + "EOT\n", ProfileDefault, 200},
		"value.py":        {far("# more") + "SMTP_PASSWORD = \"\"\"" + rows("") + "\"\"\"\nPORT = 25\n", ProfileDefault, 200},
		"settings.ini":    {far("mode = fast") + "password = " + testkit.Word(9412) + "XkTr" + testkit.Word(9413) + "\nport = 25\n", ProfileDefault, 1},
	}
	for _, name := range []string{"mail.ts", "Mail.java", "login.go", "doc.py", "above.js", "deploy.yaml", "conf.json", "next.ipynb", "next.py", "settings.ini"} {
		f := files[name]
		f.text = strings.ReplaceAll(otherLanguages["Turkish"].Replace(f.text), "PASSWORD", "SIFRE")
		files["in Turkish/"+name] = f
	}
	for name, f := range files {
		if name == "old.pem" {
			f.hidden = lines
		}
		t.Run(name, func(t *testing.T) {
			o := store.Origin{Source: store.SourceFile, Ref: name}
			e, _ := newEngine(t, Config{})
			all, err := e.RedactFile(name, f.text, f.p, o)
			if err != nil {
				t.Fatal(err)
			}
			whole, hidden, at := all.cuts(0), 0, 0
			for n, l := range strings.SplitAfter(f.text, "\n") {
				s, end := at, at+len(strings.TrimRight(l, "\r\n"))
				at += len(l)
				want := positions(whole, s, end)
				if len(want) > 0 {
					hidden++
				}
				if n%30 != 0 && (hidden > 2 || len(want) == 0) { // each costs a reading of the file
					continue
				}
				e, _ := newEngine(t, Config{})
				cuts, err := e.RedactShown(name, f.text, [][2]int{{s, end}}, f.p, o)
				if got := positions(cuts, s, end); err != nil || !slices.Equal(got, want) {
					t.Errorf("line %d: %v is hidden, in the file %v: %.90q %v", n+1, got, want, l, err)
				}
			}
			if hidden != f.hidden {
				t.Errorf("%d lines have something hidden, want %d", hidden, f.hidden)
			}
		})
	}
}

// What stands elsewhere in the file is not looked at, and nobody can ask for it:
// the store learns what is in the lines that are shown.
func TestOnlyShownLinesAreLearned(t *testing.T) {
	here, there := testkit.Entropy(20, 9420), testkit.Entropy(20, 9421)
	line := "const password: string = \"" + here + "\";\n"
	text := line + strings.Repeat("// more\n", 600) + strings.Replace(line, here, there, 1)
	e, st := newEngine(t, Config{})
	cuts, err := e.RedactShown("a.ts", text, [][2]int{{0, len(line)}}, ProfileDefault, store.Origin{Source: store.SourceFile})
	if err != nil || len(cuts) != 1 || text[cuts[0].Start:cuts[0].End] != here {
		t.Fatalf("%v, %v", cuts, err)
	}
	if got := st.Entries(); len(got) != 1 || got[0].Value != here {
		t.Errorf("the store has %+v", got)
	}
}

// A line far below uses the value, in a form that says nothing of what it is: the
// file says it where the value has its name.
func TestValueNamedFarAbove(t *testing.T) {
	for _, name := range []string{"password", "sifre", "motDePasse"} {
		value, word := testkit.Entropy(20, 9430), "Sunshine"
		for file, text := range map[string]string{
			"a.ts":   fmt.Sprintf("const %s: string = %q;\nconst passphrase: string = %q;\n%slogin(\"bob\", %q);\nshow(%q);\n", name, value, word, strings.Repeat("// more\n", 600), value, word),
			"a.json": fmt.Sprintf("{%q: %q, \"passphrase\": %q,\n%s\"login(\": [%q, %q]}\n", name, value, word, strings.Repeat("\"more\": 1,\n", 600), value, word),
			"a.tf":   fmt.Sprintf("variable %q {\n  description = %q\n  default = %q\n}\n%slogin(%q, %q)\n", name, strings.Repeat("of the shop ", 60), value, strings.Repeat("# more\n", 600), value, word),
			"b.tf":   fmt.Sprintf("set {\n  name = %q\n  description = %q\n  value = %q\n}\n%slogin(%q, %q)\n", name, strings.Repeat("of the shop ", 300), value, strings.Repeat("# more\n", 600), value, word),
		} {
			at := startOfLine(text, strings.Index(text, "login("))
			e, _ := newEngine(t, Config{})
			res, err := e.RedactShown(file, text, [][2]int{{at, len(text)}}, ProfileDefault, store.Origin{Source: store.SourceFile})
			if err != nil {
				t.Fatal(err)
			}
			// It is known from now on, and hidden where it is known.
			after, err := e.Redact(text[at:], ProfileDefault, store.Origin{Source: store.SourceSandbox})
			if err != nil || strings.Contains(after.Text, value) || !strings.Contains(after.Text, word) {
				t.Errorf("%s, %s: %v: %v: %s", name, file, res, err, after.Text)
			}
		}
	}
}

// Of a file without a name every language is tried, and what is no code in any of
// them stays as it is.
func TestFileWithoutAName(t *testing.T) {
	for i, line := range []string{"const password: string = \"%s\";\n", "    mail.setPassword(\"%s\");\n", "$cfg->setPassword('%s');\n", "var password: String = \"%s\"\n", "password := []byte(\"%s\")\n",
		"const sifre: string = \"%s\";\n", "    posta.setParola(\"%s\");\n"} {
		value := testkit.Entropy(20, 9440+uint64(i))
		text := fmt.Sprintf("a();\n"+line, value)
		e, _ := newEngine(t, Config{})
		all, err := e.RedactUnnamed(text, store.Origin{Source: store.SourceSandbox})
		if err != nil || !slices.ContainsFunc(all, func(cuts []Cut) bool { return len(cuts) == 1 && text[cuts[0].Start:cuts[0].End] == value }) {
			t.Errorf("%q: %v, %v", text, all, err)
		}
	}
	e, _ := newEngine(t, Config{})
	for _, text := range []string{"", "It's the password that nobody (but Bob) knows.\n", "func main() {\n\tpassword := os.Getenv(\"PASSWORD\")\n}\n", "int main() { return login(password); }\n"} {
		if all, err := e.RedactUnnamed(text, store.Origin{Source: store.SourceSandbox}); err != nil || len(slices.Concat(all...)) != 0 {
			t.Errorf("%q: %v, %v", text, all, err)
		}
	}
}
