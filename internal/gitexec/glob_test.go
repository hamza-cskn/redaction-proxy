package gitexec

import (
	"os/exec"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

// Of a name with something hidden in it this decides, of the others git: so it
// has to say of each what git says.
func TestGlobIsGits(t *testing.T) {
	root := t.TempDir()
	host := func(args ...string) string {
		out, err := exec.Command("git", append([]string{"-C", root}, args...)...).Output()
		if err != nil {
			t.Fatalf("git %q: %v", args, err)
		}
		return string(out)
	}
	host("init", "-q")
	names := []string{"a", "A", "b.go", "B.GO", "src/a.go", "src/b-c.ts", "src/[id]/page.tsx", "src/i/page.tsx", "märz.txt", "10.pem", "x y", "x-y", "x^y",
		"x]y", "x!y", `x\y`, "x*y", "x\ty", "deep/er/and/deeper.go", "-", "_", "z/A1"}
	id := host("hash-object", "-t", "tree", "/dev/null") // any will do
	for _, n := range names {
		host("update-index", "--add", "--cacheinfo", "100644,"+strings.TrimSpace(id)+","+n)
	}
	for _, p := range []string{"*", "**", "?", "??", "*.go", "*.GO", "src/*", "src/*.go", "src/**/page.tsx", "src/[id]/page.tsx", `src/\[id\]/page.tsx`, "m?rz.txt",
		"m??rz.txt", "[a-c]*", "[!a-c]*", "[^a-c]*", "[c-a]", "x[]]y", "x[!]]y", "x[]-a]y", "x[a-]y", "x[-a]y", "x[ -~]y", `x[\]]y`, `x[\\]y`, `x[a\-z]y`, `x[\a-\z]y`,
		"x[[:space:]]y", "x[[:punct:]]y", "x[^[:punct:]]y", "[[:digit:]]*", "[[:upper:]]", "[[:lower:]]", "[[:alpha:]]", "[[:nothing:]]", "[[:]*", "[[:digit]*", "[[::]]",
		"x[", "x[a", "x[!", "x[[:digit:", `x\`, `x\*y`, `x\\y`, "x*y", "*x*y*", "*/*", "z/[A-Z][0-9]", "z/[a-z][0-9]", "[[:cntrl:][:blank:]]", "x[[:cntrl:][:blank:]]y",
		"[!a]", "[!A]", "[[:xdigit:]]", "[a-a-c]", "[_-]", "[+--]", "*/", "deep*deeper*", "*e*e*e*e*e*.go", "[^]", "[]", "[!]"} {
		for _, fold := range []bool{false, true} {
			g, spec, want := newGlob("", p, fold), p, []string{}
			if fold {
				spec = ":(icase)" + p
			}
			for _, n := range names {
				if g.matches(runes(n), false) != g.matches(runes(n), true) {
					t.Errorf("%q: %q is a name without a hole", p, n)
				}
				if g.matches(runes(n), false) || n == p || strings.HasPrefix(n, p+"/") || fold && strings.EqualFold(n, p) {
					want = append(want, n)
				}
			}
			got := strings.FieldsFunc(host("ls-files", "-z", "--", spec), func(r rune) bool { return r == 0 })
			slices.Sort(got)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Errorf("%q: git takes %q, the glob %q", spec, got, want)
			}
		}
	}
}

func TestGlobOnAHiddenName(t *testing.T) {
	for _, c := range []struct {
		pattern        string
		name           string // # is what is hidden
		surely, likely bool
	}{
		{"certs/*", "certs/#.pem", true, true},
		{"*.pem", "certs/#.pem", true, true},
		{"*", "#", true, true},
		{"certs/*.pem", "certs/#.pem", true, true},
		{"certs/**/*.pem", "certs/a/#.pem", true, true},
		{"certs/1*", "certs/#.pem", false, true},
		{"certs/*1*", "certs/#.pem", false, true},
		{"certs/*9.pem", "certs/#.pem", false, true},
		{"certs/??.pem", "certs/#.pem", false, true},
		{"certs/[0-9]*", "certs/#.pem", false, true},
		{"certs/[!0-9]*", "certs/#.pem", false, true},
		{"*.go", "deploy-#", false, true},
		{"*1*", "certs/#", false, true},
		{"*1*", "certs1/#", true, true},
		{"*#*", "a/#", false, true},
		{"*.go", "certs/#.pem", false, false},
		{"src/*", "certs/#.pem", false, false},
		{"certs/1*.key", "certs/#.pem", false, false},
		{"certs/?pem", "certs/#.pem", false, true},
		{"certs/[", "certs/#.pem", false, false},
		{"*a*b", "#a#", false, true},
		{"*a*", "#a#", true, true},
		{"a?", "a#", false, true},
		{"a?b", "a#c", false, false},
		{"hosts/*/k", "hosts/#", false, false}, // what is hidden is in one part of the name
		{"hosts/*k", "hosts/#", false, true},
		{"hosts/?*[!a]", "hosts/#", false, true},
		{"hosts/[/]", "hosts/#", false, false},
		{"hosts/8?.??", "hosts/#", false, true},
		{"hosts/8?.??", "hosts/#/notes.txt", false, false},
		{"hosts/*/notes.txt", "hosts/#/notes.txt", true, true},
		{"hosts/8*/notes.txt", "hosts/#/notes.txt", false, true},
	} {
		name := runes(c.name)
		for i, r := range name {
			if r == '#' {
				name[i] = hole
			}
		}
		g := newGlob("", c.pattern, false)
		if surely, likely := g.matches(name, false), g.matches(name, true); surely != c.surely || likely != c.likely {
			t.Errorf("%q on %q: surely %v, likely %v, want %v and %v", c.pattern, c.name, surely, likely, c.surely, c.likely)
		}
	}
}

// The pattern is the sandbox's, and the proxy runs it: one with many stars is
// matched in a time that grows with the name, not with the ways to try it.
func TestGlobTakesItsTime(t *testing.T) {
	g := newGlob("", strings.Repeat("a*", 40)+"b", false)
	by := testkit.Growth(64<<10, testkit.MostGrowth, func(size int) func() {
		name := runes(strings.Repeat("a", size))
		return func() {
			if g.matches(name, false) || !g.matches(append(name, 'b'), false) {
				t.Error("matched wrongly")
			}
		}
	})
	if by >= testkit.MostGrowth {
		t.Errorf("four times the name takes %.1f times as long", by)
	}
}
