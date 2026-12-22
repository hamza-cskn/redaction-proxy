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
