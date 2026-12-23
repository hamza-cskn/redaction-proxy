package detect

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/marker"
	"redactproxy/internal/testkit"
)

type object = map[string]any

func jsonLines(t *testing.T, v any) string {
	t.Helper()
	b, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	return string(b) + "\n"
}

// notebook returns a Jupyter notebook of one cell with the lines of its code and
// what it printed.
func notebook(t *testing.T, code, printed string) string {
	split := func(s string) []string { return strings.SplitAfter(strings.TrimSuffix(s, "\n"), "\n") }
	return jsonLines(t, object{
		"cells": []any{object{
			"cell_type": "code", "execution_count": 1, "metadata": object{}, "source": split(code),
			"outputs": []any{object{"name": "stdout", "output_type": "stream", "text": split(printed)}},
		}},
		"metadata": object{}, "nbformat": 4, "nbformat_minor": 5,
	})
}

// A private key that a document keeps as a list of its lines: each is a string
// of its own in JSON, and the lines were read one by one, without the BEGIN
// line. In every form its lines are hidden, the document stays one, and the
// strings beside the key stay as they are.
func TestKeyAsAListOfLines(t *testing.T) {
	for _, last := range []int{0, 6, 22, 38} { // letters in the last line
		var key []string
		for seed := range uint64(5) {
			key = append(key, testkit.Entropy(64, seed+40))
		}
		if last > 0 {
			key = append(key, testkit.Entropy(last, 77))
		}
		pem := strings.Split(testkit.PrivateKey("RSA", strings.Join(key, "\n")), "\n")
		each := func(format string) (out []string) {
			for _, l := range pem {
				out = append(out, fmt.Sprintf(format, l))
			}
			return out
		}
		members := func(name string, more object) (out []any) {
			for i, l := range pem {
				o := object{"n": i + 1, name: l}
				for k, v := range more {
					o[k] = v
				}
				out = append(out, o)
			}
			return out
		}
		var rows []any
		var joined []string
		numbered, logs := object{}, []string{}
		for i, l := range pem {
			rows = append(rows, []any{i, l})
			joined = append(joined, l, "\n")
			numbered[fmt.Sprintf("line%02d", i)] = l
			b, _ := json.Marshal(object{"log": l + "\n", "stream": "stdout", "time": fmt.Sprintf("2020-01-01T00:00:%02d.000000000Z", i)})
			logs = append(logs, string(b))
		}
		join := func(by string, lines []string) string {
			return jsonLines(t, object{"UserData": object{"Fn::Base64": object{"Fn::Join": []any{by, lines}}}})
		}
		minified, _ := json.Marshal(object{"private_key": pem, "type": "service"})
		for name, text := range map[string]string{
			"a notebook's cell":                 notebook(t, "key = \"\"\"\\\n"+strings.Join(pem, "\n")+"\"\"\"\nclient.connect(key)\n", "connected"),
			"a notebook's cell, line by line":   notebook(t, "key = (\n"+strings.Join(each(`    "%s\n"`), "\n")+"\n)\nclient.connect(key)\n", "connected"),
			"a notebook's cell, a string each":  notebook(t, "key = \"\\n\".join([\n"+strings.Join(each(`    '%s',`), "\n")+"\n])\n", "connected"),
			"printed by a notebook's cell":      notebook(t, "!cat deploy.pem", strings.Join(pem, "\n")),
			"a list":                            jsonLines(t, object{"private_key": pem, "type": "service"}),
			"a list in one line":                string(minified),
			"a list with line ends":             jsonLines(t, object{"private_key": each("%s\n"), "type": "service"}),
			"a list with Windows' line ends":    jsonLines(t, object{"private_key": each("%s\r\n"), "type": "service"}),
			"an object each":                    jsonLines(t, object{"lines": members("text", nil)}),
			"an event each":                     jsonLines(t, object{"events": members("message", object{"level": "info", "logger": "deploy"})}),
			"a row each":                        jsonLines(t, object{"rows": rows}),
			"a name each":                       jsonLines(t, numbered),
			"Fn::Join with line ends":           join("", each("%s\n")),
			"Fn::Join with line ends between":   join("", joined),
			"Fn::Join by line ends":             join("\n", append([]string{"#!/bin/bash", "cat > /etc/key.pem <<EOF"}, append(pem, "EOF", "chmod 600 /etc/key.pem")...)),
			"a command each":                    jsonLines(t, object{"script": append(each(`echo "%s" >> key.pem`), "chmod 600 key.pem")}),
			"docker's log":                      strings.Join(logs, "\n") + "\n",
			"JSON with comments":                "{\n  // of the service\n  \"private_key\": [\n    \"" + strings.Join(pem, "\",\n    \"") + "\"\n  ]\n}\n",
			"a list in YAML":                    "private_key:\n" + strings.Join(each("  - %s"), "\n") + "\ntype: service\n",
			"a list in YAML, no indent":         "private_key:\n" + strings.Join(each("- %s"), "\n") + "\ntype: service\n",
			"a list in YAML, in quotes":         "private_key:\n" + strings.Join(each("  - %q"), "\n") + "\ntype: service\n",
			"a list in YAML, in single quotes":  "private_key:\n" + strings.Join(each("  - '%s'"), "\n") + "\ntype: service\n",
			"a list in YAML, in brackets":       "private_key: [" + strings.Join(pem, ", ") + "]\ntype: service\n",
			"a list in YAML, both":              "private_key: [\"" + strings.Join(pem, `", "`) + "\"]\ntype: service\n",
			"a list in YAML, both, in lines":    "private_key: [\n" + strings.Join(each("  %q"), ",\n") + "\n]\ntype: service\n",
			"!Join in YAML":                     "Key: !Join\n  - \"\\n\"\n  - " + strings.Join(each("- %s"), "\n    ") + "\n",
			"an object each in YAML":            "lines:\n" + strings.Join(each("  - text: %s\n    n: 1"), "\n") + "\n",
			"an object each in YAML, name last": "lines:\n" + strings.Join(each("  - n: 1\n    text: %q"), "\n") + "\n",
			"a command each in YAML":            "script:\n" + strings.Join(each("  - echo \"%s\" >> key.pem"), "\n") + "\n",
			"a list in TOML":                    "private_key = [\n" + strings.Join(each("  %q"), ",\n") + ",\n]\ntype = \"service\"\n",
		} {
			e, _ := newEngine(t, Config{})
			res, err := e.Redact(text, ProfileDefault, fromFile)
			if err != nil {
				t.Fatal(err)
			}
			testkit.AssertNoLeak(t, res.Text, fmt.Sprintf("%s, %d letters in the last line,", name, last), key...)
			if again, err := e.Redact(res.Text, ProfileDefault, fromFile); err != nil || again.Text != res.Text {
				t.Errorf("%s: redacted again: %s, %v", name, again.Text, err)
			}
			if !JSONDocument(text) {
				continue
			}
			// The strings beside the key are what they were, one by one.
			got, want := decoded(t, res.Text), decoded(t, text)
			if len(got) != len(want) {
				t.Errorf("%s: %d strings, want %d: %s", name, len(got), len(want), res.Text)
				continue
			}
			for i, s := range want {
				if _, ok := testkit.FindLeak(strings.Join(key, "\n"), s); !ok && !strings.Contains(s, key[0]) && !holdsAny(s, key) && got[i] != s {
					t.Errorf("%s: a string beside the key became %q, was %q", name, got[i], s)
				}
			}
		}
	}
}

// The last line of a key may be a word by chance. It is hidden there alone.
func TestLastLineOfAKeyIsHiddenInItsPlace(t *testing.T) {
	pem := func(last string) []string {
		return strings.Split(testkit.PrivateKey("RSA", testkit.Entropy(64, 40)+"\n"+testkit.Entropy(64, 41)+"\n"+last), "\n")
	}
	for _, word := range []string{"deploy", "Server"} {
		list := pem(word)
		for name, text := range map[string]string{
			"a list":         jsonLines(t, object{"private_key": list, "stage": word, "steps": []string{"build", word}}),
			"a command each": "echo \"" + strings.Join(list, "\" >> key.pem\necho \"") + "\" >> key.pem\n./" + word + " now\n",
			"its end":        "echo \"" + strings.Join(list[1:], "\" >> key.pem\necho \"") + "\" >> key.pem\n./" + word + " now\n",
		} {
			res, _ := redactFresh(t, Config{}, text, ProfileDefault)
			if n := strings.Count(res.Text, word); n != strings.Count(text, word)-1 {
				t.Errorf("%s: %q stands %d times in %s", name, word, n, res.Text)
			}
		}
	}
}

func holdsAny(s string, parts []string) bool {
	for _, p := range parts {
		if strings.Contains(s, p) {
			return true
		}
	}
	return false
}

// decoded returns the strings of a document, decoded.
func decoded(t *testing.T, text string) (out []string) {
	t.Helper()
	if !json.Valid([]byte(text)) {
		t.Fatalf("no JSON: %s", text)
	}
	for _, m := range jsonStrings(text) {
		var s string
		if err := json.Unmarshal([]byte(text[m[0]:m[1]]), &s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	return out
}

// A value and its name in two lines are found in a cell as in a file: by the
// cell's language, and in a command that goes on after a backslash. (The other
// forms of a program are tried in a cell by TestBehaviorSourceForms.)
func TestValueOnTheNextLineOfACell(t *testing.T) {
	pw := testkit.Entropy(14, 5)
	inOne := func(code string) string { // as some programs write a cell
		return jsonLines(t, object{"cells": []any{object{"cell_type": "code", "source": code}}, "nbformat": 4})
	}
	code := "password = \\\n    \"" + pw + "\"\nconnect(password)\n"
	mysql := "mysql -h localhost \\\n    -u root -p" + pw + " \\\n    shop\n"
	curl := "curl -sS https://shop.example/api/orders \\\n    -u admin:" + pw + "\n"
	for name, tc := range map[string]struct{ text, want string }{
		"code":                         {notebook(t, code, "done"), code},
		"code in one string":           {inOne(code), code},
		"cells of a long notebook":     {strings.Replace(notebook(t, code, "done"), `"nbformat"`, `"other"`, 1), code},
		"a command":                    {notebook(t, "!"+mysql, "done"), "!" + mysql},
		"a command over two lines":     {notebook(t, "!"+curl, "done"), "!" + curl},
		"a command that was printed":   {notebook(t, "!cat run.sh", curl), curl},
		"a command as a list of lines": {jsonLines(t, object{"script": strings.Split(strings.TrimSuffix(curl, "\n"), "\n")}), strings.ReplaceAll(curl, "\n", "")},
	} {
		res, _ := redactFresh(t, Config{}, tc.text, ProfileDefault)
		testkit.AssertNoLeak(t, res.Text, name, pw)
		shown := marker.Pattern.ReplaceAllString(strings.Join(decoded(t, res.Text), ""), "<value>")
		shown = strings.Replace(shown, "-u <value>", "-u admin:<value>", 1) // with the user, or without
		if want := strings.TrimSuffix(strings.Replace(tc.want, pw, "<value>", 1), "\n"); !strings.Contains(shown, want) {
			t.Errorf("%s: got %q, want %q in it", name, shown, want)
		}
	}
}

// Lists that are no text: names, options, and lines that only look like a key's.
// Read together, a list of words looked like a value that is folded, as the
// names in the source maps of netbox and simplebank.
func TestListsThatHoldNoSecretStay(t *testing.T) {
	names := strings.Fields(`el label title className tabindex role html data attr setAttribute tabIndex textContent hook item settings
		render escape call closeButton appendChild isLocked shouldDelete removeItem refreshOptions inputState plugin userOptions self
		options Object assign text option password token secret apiKey getAuthToken onClick querySelector getElements initForms`)
	bC, eC := testkit.PEM("BEGIN CERTIFICATE"), testkit.PEM("END CERTIFICATE")
	for name, text := range map[string]string{
		"a source map's names":        jsonLines(t, object{"version": 3, "names": slices.Repeat(names, 100)}),
		"lines around a text":         jsonLines(t, object{"messages": []string{"mysql -u root \\\n", "Your orders\nof this week\n", "-planned for Monday\n"}}),
		"the names a schema requires": jsonLines(t, object{"required": []string{"username", "password", "apiKey", "hostname"}}),
		"the words of a list":         jsonLines(t, object{"labels": []string{"Password:", "Username:", "Remember me"}}),
		"a cell that asks":            notebook(t, "from getpass import getpass\npassword = getpass()\ntoken = os.environ[\n    \"API_TOKEN\"\n]\n", "Password: ········"),
		"a table that a cell printed": notebook(t, "df.head()", "   user  password_changed  token_count\n0  ann         2023-01-02          120\n1  bob         2023-02-03          340\n"),
		"the armor's names":           jsonLines(t, object{"starts": []string{bC, "header", "name"}, "ends": []string{eC, "footer", "name"}}),
		"code that takes it off":      notebook(t, "text = text.replace(\n    \""+bC+"\", \"\"\n).replace(\"\\n\", \"\").replace(\n    \""+eC+"\", \"\"\n)\n", "done"),
	} {
		if res, _ := redactFresh(t, Config{}, text, ProfileDefault); res.Text != text {
			t.Errorf("%s: changed to %s", name, res.Text)
		}
	}
}

// What a string's place says of it goes on to hold where it is read again
// together with others: a word is a token behind "Authorization" alone.
func TestLineKeepsWhatItsPlaceSays(t *testing.T) {
	e, _ := newEngine(t, Config{})
	const word = "correct-horse"
	other := testkit.Entropy(20, 8)
	s := "Bearer " + word + "\nnote " + other
	r, err := e.redactBetween(`"Authorization": "`, s, `"`, ProfileDefault, fromFile)
	if err != nil {
		t.Fatal(err)
	}
	testkit.AssertNoLeak(t, r.Text, "the header", word)
	at := strings.Index(s, other)
	r, err = e.redactLine(s, r, []Finding{{Start: at, End: at + len(other), Type: marker.Token, Rule: "list"}}, ProfileDefault, fromFile)
	if err != nil {
		t.Fatal(err)
	}
	testkit.AssertNoLeak(t, r.Text, "the header, read again,", word, other)
}

// A notebook of many cells is read in a time that grows as it does.
func TestTimeOfANotebook(t *testing.T) {
	code := strings.Repeat("df = load(\"orders.csv\")  # of the shop\ndf.groupby(\"month\").sum().plot()\nprint(df.head())\n", 4)
	by := testkit.Growth(400, testkit.MostGrowth, func(n int) func() {
		var cells []any
		for i := range n {
			cells = append(cells, object{"cell_type": "code", "execution_count": i, "metadata": object{}, "outputs": []any{}, "source": strings.SplitAfter(code, "\n")})
		}
		text := jsonLines(t, object{"cells": cells, "nbformat": 4})
		return func() {
			e, _ := newEngine(t, Config{})
			if _, err := e.Redact(text, ProfileDefault, fromFile); err != nil {
				t.Fatal(err)
			}
		}
	})
	if by > testkit.MostGrowth {
		t.Errorf("four times as many cells take %.1f times as long", by)
	}
}

// A line of a notebook that is shown costs the reading of its cell, and not of the
// others: git shows one of each of a thousand versions.
func TestTimeOfALineOfANotebook(t *testing.T) {
	cells := []any{}
	for i := range 100 {
		code := strings.Repeat("df = load(\"orders.csv\")  # of the shop\ndf.groupby(\"month\").sum().plot()\n", 20)
		cells = append(cells, object{"cell_type": "code", "execution_count": i, "metadata": object{}, "outputs": []any{}, "source": strings.SplitAfter(code, "\n")})
	}
	text := jsonLines(t, object{"cells": cells, "nbformat": 4})
	at := startOfLine(text, len(text)/2)
	took := func(shown [][2]int) time.Duration {
		best := time.Hour
		for range 5 {
			e, _ := newEngine(t, Config{})
			start := testkit.Spent()
			if _, err := e.RedactShown("a.ipynb", text, shown, ProfileDefault, fromFile); err != nil {
				t.Fatal(err)
			}
			best = min(best, testkit.Spent()-start)
		}
		return best
	}
	if line, all := took([][2]int{{at, endOfLine(text, at)}}), took([][2]int{{0, len(text)}}); line > all/3 {
		t.Errorf("a line takes %v, the whole %v", line, all)
	}
}

// The files in a source map are texts, not lines of one: they are read once, as
// they were.
func TestTimeOfASourceMap(t *testing.T) {
	css := strings.Repeat(".box { color: #fff; margin: 0 auto }\n.box:hover { color: #eee }\n", 200)
	list, members := []string{}, object{}
	for i := range 20 {
		list = append(list, css)
		members[fmt.Sprintf("file%d.css", i)] = css
	}
	took := func(v any) time.Duration {
		text := jsonLines(t, object{"version": 3, "sourcesContent": v})
		best := time.Hour
		for range 5 {
			e, _ := newEngine(t, Config{})
			start := testkit.Spent()
			if _, err := e.Redact(text, ProfileDefault, fromFile); err != nil {
				t.Fatal(err)
			}
			best = min(best, testkit.Spent()-start)
		}
		return best
	}
	if l, m := took(list), took(members); l > m*3/2 {
		t.Errorf("a list of texts takes %v, the same texts under a name each %v", l, m)
	}
}
