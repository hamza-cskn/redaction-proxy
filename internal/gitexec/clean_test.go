package gitexec

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

// "git clean -fX dist" is in the build script of faker-js/faker, "clean -fdx" in those of
// rubygems/gemstash, node-saml and django/djangoproject.com. What git ignores and the
// sandbox made goes. The user's ignored files stay on the disk, and those that the sandbox
// has stay there too.
func TestCleanIgnored(t *testing.T) {
	key := "API_TOKEN=" + testkit.GitHub(5) + "\n"
	make := func(t *testing.T) *projected {
		p := newProjected(t, map[string]string{".gitignore": "dist\n*.log\n.env\nkept/*.gen\n", "src/a.ts": "a\n", "kept/b.txt": "b\n"}, func(p *projected) {
			p.write(p.real, "dist/users.js", "user\n") // the sandbox doesn't see it
			p.write(p.real, "dist/.env", key)          // it sees this one
			p.write(p.real, ".env", key)
			p.write(p.real, "kept/users.gen", "user\n")
			p.write(p.real, "forced.log", "tracked\n")
			p.host("add", "-f", "forced.log")
			p.host("commit", "-qm", "a file that git ignores and has")
		})
		for _, f := range []string{"dist/index.js", "dist/types/a.d.ts", "own.log", "src/own.log", "node_modules/x/y.js", "kept/own.gen", "dist/lib/.git/HEAD", "dist/lib/own.c"} {
			p.write(p.proj, f, "own\n")
		}
		p.write(p.proj, "new.txt", "new\n")
		os.Symlink("../src", filepath.Join(p.proj, "dist/link"))
		return p
	}
	files := func(root string) string {
		var out []string
		filepath.WalkDir(root, func(f string, d os.DirEntry, _ error) error {
			if rel, _ := filepath.Rel(root, f); rel == ".git" {
				return filepath.SkipDir
			} else if !d.IsDir() {
				out = append(out, rel)
			}
			return nil
		})
		return strings.Join(out, " ")
	}
	const (
		users = ".env .gitignore dist/.env dist/users.js forced.log kept/b.txt kept/users.gen "
		all   = ".env .gitignore dist/.env dist/index.js dist/lib/.git/HEAD dist/lib/own.c dist/link dist/types/a.d.ts forced.log kept/b.txt kept/own.gen new.txt node_modules/x/y.js own.log src/a.ts src/own.log"
	)
	for _, c := range []struct{ dir, line, out, left string }{
		{"", "clean -fX dist", "Removing dist/\n", ".env .gitignore dist/.env dist/lib/.git/HEAD dist/lib/own.c forced.log kept/b.txt kept/own.gen new.txt node_modules/x/y.js own.log src/a.ts src/own.log"},
		{"", "clean -nX dist", "Would remove dist/\n", all},
		{"", "clean -f -X", "Removing kept/own.gen\nRemoving own.log\nRemoving src/own.log\n", ".env .gitignore dist/.env dist/index.js dist/lib/.git/HEAD dist/lib/own.c dist/link dist/types/a.d.ts forced.log kept/b.txt new.txt node_modules/x/y.js src/a.ts"},
		{"", "clean -xfd -q", "", ".env .gitignore dist/.env dist/lib/.git/HEAD dist/lib/own.c forced.log kept/b.txt src/a.ts"},
		{"src", "clean -fdX", "Removing own.log\n", strings.Replace(all, " src/own.log", "", 1)},
		{"dist", "clean -fX link", "Removing link\n", strings.Replace(all, " dist/link", "", 1)},
		{"dist/link", "clean -fdX", "Removing .\n", strings.Replace(all, " dist/link", "", 1)}, // the link goes, and not the user's folder behind it
	} {
		p := make(t)
		if err := os.MkdirAll(filepath.Join(p.real, "dist/link"), 0o755); c.dir == "dist/link" && err != nil {
			t.Fatal(err)
		}
		r := p.s.git(t, filepath.Join(p.s.cfg.Sandbox, c.dir), strings.Fields(c.line)...)
		if r.Code != 0 || r.Stdout != c.out {
			t.Errorf("%s$ git %s: %+v, want %q", c.dir, c.line, r, c.out)
		}
		if got := files(p.proj); got != c.left {
			t.Errorf("git %s left\n%s\nwant\n%s", c.line, got, c.left)
		}
		want := users + "new.txt src/a.ts"
		if strings.Contains(c.line, "x") {
			want = users + "src/a.ts"
		}
		if got := files(p.real); got != want {
			t.Errorf("git %s left on the user's disk\n%s\nwant\n%s", c.line, got, want)
		}
	}
	p := make(t)
	for _, line := range []string{"clean -X", "clean -dx", "clean -fxX", "clean -fX *.log", "clean -fX ../x", "clean -fX -e own.log"} {
		if r := p.s.git(t, p.s.cfg.Sandbox, strings.Fields(line)...); r.Code == 0 {
			t.Errorf("git %s: %+v", line, r)
		}
	}
	if got := files(p.proj); got != all {
		t.Errorf("a refused command left %s", got)
	}
}
