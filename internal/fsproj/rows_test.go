package fsproj

import (
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/testkit"
)

// rowEdits is what a sandbox does to the lines of a table: a name and two rows.
var rowEdits = map[string]func(ls []string) []string{
	"none":               func(ls []string) []string { return ls },
	"the first row goes": func(ls []string) []string { return slices.Delete(ls, 1, 2) },
	"the last row goes":  func(ls []string) []string { return slices.Delete(ls, 2, 3) },
	"another name":       func(ls []string) []string { return slices.Replace(ls, 0, 1, "customer_"+ls[0]) },
	"a row more":         func(ls []string) []string { return slices.Insert(ls, 1, ls[2]) },
	"the other way":      func(ls []string) []string { ls[1], ls[2] = ls[2], ls[1]; return ls },
}

// A table with one column in the sandbox: its name is there and every row, and
// what the sandbox does to a line happens to that line of the real file. The
// table was one stand-in once: a row deleted in the sandbox was the table
// deleted, and its name could not be changed at all.
func TestEditTableOfOneColumn(t *testing.T) {
	account := "0006100519786457841326" // with the check digits of two numbers in Turkey's form
	for name, rows := range map[string][]string{
		"iban":  {"TR33" + account, "TR33" + account},
		"card":  {"5528790000" + "000008", "4111111111" + "111111"},
		"ssn":   {"536-22-" + "8145", "536-22-" + "8145"},
		"phone": {"+90532418" + "2736", "+90532418" + "2737"},
		"token": {testkit.GitHub(1), testkit.GitHub(2)},
		"key":   {testkit.GitHub(3), testkit.GitHub(3)},
	} {
		for edit, do := range rowEdits {
			for _, eol := range []string{"\n", "\r\n"} {
				real := []string{name + eol, rows[0] + eol, rows[1] + eol}
				r := newRig(t, false, map[string]string{"t.csv": strings.Join(real, "")})
				ls := splitLines(r.readProj("t.csv"))
				if len(ls) != 3 || ls[0] != real[0] || marker.Pattern.FindString(ls[1])+eol != ls[1] || marker.Pattern.FindString(ls[2])+eol != ls[2] {
					t.Errorf("%s, %q: the sandbox has %q", name, eol, ls)
					continue
				}
				r.sandboxWrite("t.csv", strings.Join(do(slices.Clone(ls)), ""))
				r.sync()
				if got, want := r.readReal("t.csv"), strings.Join(do(slices.Clone(real)), ""); got != want {
					t.Errorf("%s, %s, %q: the real file is %q, want %q", name, edit, eol, got, want)
				}
			}
		}
	}
}

// The same token on two lines and nothing else, the last without a line end,
// was one value with a line end in it.
func TestEditRowsWithoutAName(t *testing.T) {
	tok := testkit.GitHub(4)
	for _, eol := range []string{"\n", "\r\n"} {
		for name, do := range map[string]func(m string) string{
			"none":              func(m string) string { return m + eol + m },
			"one goes":          func(m string) string { return m },
			"a line between":    func(m string) string { return m + eol + "note" + eol + m },
			"a line end behind": func(m string) string { return m + eol + m + eol },
		} {
			r := newRig(t, false, map[string]string{"t.txt": tok + eol + tok})
			m := r.marker(tok)
			if got := r.readProj("t.txt"); got != m+eol+m {
				t.Fatalf("%q: the sandbox has %q", eol, got)
			}
			r.sandboxWrite("t.txt", do(m))
			r.sync()
			if got := r.readReal("t.txt"); got != do(tok) {
				t.Errorf("%s, %q: the real file is %q", name, eol, got)
			}
		}
	}
}

// A value that is wrapped over lines is one line in the sandbox. What stands
// above and below it can be changed there, and in the real file its lines stay
// as they were wrapped, or go together.
func TestEditAroundAWrappedValue(t *testing.T) {
	tok, sk := testkit.GitHub(5), "sk-ant-api03-"+testkit.Entropy(93, 6)+"AA"
	wrap := func(s string, n int, sep string) string {
		var ls []string
		for ; len(s) > n; s = s[n:] {
			ls = append(ls, s[:n])
		}
		return strings.Join(append(ls, s), sep)
	}
	for name, value := range map[string]string{
		"a token":                  wrap(tok, 26, "\n"),
		"a longer one, 64 columns": wrap(sk, 64, "\n"),
		"CRLF":                     wrap(sk, 64, "\r\n"),
		"indented":                 "  " + wrap(sk, 40, "\n  "),
		"an account number whose last piece reads as a number": "TR3300061005" + "19786457\n" + "841326",
	} {
		eol := "\n"
		if strings.Contains(value, "\r\n") {
			eol = "\r\n"
		}
		for edit, do := range map[string]func(ls []string) []string{
			"none":            func(ls []string) []string { return ls },
			"another name":    func(ls []string) []string { return slices.Replace(ls, 0, 1, "new_"+ls[0]) },
			"a line above":    func(ls []string) []string { return slices.Insert(ls, 1, "text"+eol) },
			"a line below":    func(ls []string) []string { return slices.Insert(ls, 2, "text"+eol) },
			"the value goes":  func(ls []string) []string { return slices.Delete(ls, 1, 2) },
			"the name goes":   func(ls []string) []string { return slices.Delete(ls, 0, 1) },
			"the value twice": func(ls []string) []string { return slices.Insert(ls, 1, ls[1]) },
		} {
			real := []string{"note" + eol, value + eol, "end" + eol}
			r := newRig(t, false, map[string]string{"t.txt": strings.Join(real, "")})
			ls := splitLines(r.readProj("t.txt"))
			if len(ls) != 3 || ls[0] != real[0] || ls[2] != real[2] || marker.Pattern.FindString(ls[1]) != strings.TrimSpace(ls[1]) {
				t.Errorf("%s: the sandbox has %q", name, ls)
				break
			}
			r.sandboxWrite("t.txt", strings.Join(do(slices.Clone(ls)), ""))
			r.sync()
			if got, want := r.readReal("t.txt"), strings.Join(do(slices.Clone(real)), ""); got != want {
				t.Errorf("%s, %s: the real file is %q, want %q", name, edit, got, want)
			}
		}
	}
}

// A value over several lines has a stand-in for each, where the line was. What the
// sandbox changes around one is changed in the real file, and every other byte of it
// stays: the indents, the line ends, the quotes.
func TestEditAroundAValueOverLines(t *testing.T) {
	a, b, c := testkit.Entropy(24, 71), testkit.Entropy(24, 72), "Zeytin"+"Kapi"+"4817"
	for name, f := range map[string]string{
		"a block/app.yaml":          "- name: ACME_DB_PASSWORD\n  value: |\n    §a\n    §b\n    §c\n- name: LOG\n  value: debug\n",
		"a folded block/app.yaml":   "ACME_DB_PASSWORD: >-\n    §a\n\n    §b\n    §c\nlog: debug\n",
		"quotes/app.yaml":           "ACME_DB_PASSWORD: \"§a\\\n    §b\\\n    §c\"\nlog: debug\n",
		"no quotes/app.yaml":        "- name: ACME_DB_PASSWORD\n  value:\n     §a\n     §b  \n     §c\n",
		"a document/main.tf":        "ACME_DB_PASSWORD = <<-EOT\n    §a\n    §b\n\t§c\n  EOT\nlog = 1\n",
		"a .env file/.env":          "ACME_DB_PASSWORD=\"§a\n§b\n§c\"\nLOG=debug\n",
		"a template/config.js":      "const ACME_DB_PASSWORD = `§a\n  §b\n§c`\nconst log = 1\n",
		"strings/config.js":         "const ACME_DB_PASSWORD = '§a' +\n  '§b' +\n  '§c'\nconst log = 1\n",
		"three quotes/settings.py":  "ACME_DB_PASSWORD = \"\"\"\n§a\n§b\n§c\n\"\"\"\nLOG = 1\n",
		"three quotes/config.toml":  "ACME_DB_PASSWORD = \"\"\"\n§a\n§b\n§c\"\"\"\nlog = 1\n",
		"a shell's document/run.sh": "export ACME_DB_PASSWORD=\"$(cat <<'EOF'\n§a\n§b\n§c\nEOF\n)\"\n",
	} {
		for _, eol := range []string{"\n", "\r\n"} {
			_, file, _ := strings.Cut(name, "/")
			real := strings.NewReplacer("§a", a, "§b", b, "§c", c, "\n", eol).Replace(f)
			r := newRig(t, false, map[string]string{file: real})
			shown := r.readProj(file)
			if want := strings.NewReplacer("§a", r.marker(a), "§b", r.marker(b), "§c", r.marker(c), "\n", eol).Replace(f); shown != want {
				t.Errorf("%s, %q: the sandbox has %q, want %q", name, eol, shown, want)
				continue
			}
			edits := map[string]func(s, second string) string{
				"none":             func(s, _ string) string { return s },
				"a line below":     func(s, _ string) string { return s + "# text" + eol },
				"a line above":     func(s, _ string) string { return "# text" + eol + s },
				"the second again": func(s, second string) string { return s + "# " + second + eol },
				"without it":       func(s, second string) string { return strings.Replace(s, second, "x", 1) },
			}
			for edit, do := range edits {
				r := newRig(t, false, map[string]string{file: real})
				r.sandboxWrite(file, do(r.readProj(file), r.marker(b)))
				if got, want := r.readReal(file), do(real, b); got != want {
					t.Errorf("%s, %s, %q: the real file is %q, want %q", name, edit, eol, got, want)
				}
			}
		}
	}
}

// A cluster's password over several lines goes to the cluster alone, each of its lines.
func TestPasswordOverLinesIsBound(t *testing.T) {
	a, b := testkit.Entropy(24, 73), testkit.Entropy(24, 74)
	for name, value := range map[string]string{"a block": "|\n      " + a + "\n      " + b, "folded": ">-\n      " + a + "\n      " + b, "without quotes": a + "\n      " + b} {
		r := newRig(t, false, map[string]string{"kubeconfig": "clusters:\n- cluster:\n    server: https://k8s.example:6443\n  name: c\nusers:\n- name: u\n  user:\n    username: app\n    password: " + value + "\n"})
		for _, line := range []string{a, b} {
			if bs := r.st.Bindings(r.entry(line).ID); len(bs) != 1 || bs[0].Host != "k8s.example" {
				t.Errorf("%s: a line is bound to %+v", name, bs)
			}
		}
	}
}
