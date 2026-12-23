package gitexec

import (
	"encoding/base64"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/detect"
	"redactproxy/internal/testkit"
)

// Values over 8 KiB are no entries of the store. Git prints them without what
// says what they are: a diff of a JSON file is no JSON, and the lines of a
// .env file come without its name. They are known by their pieces, as smaller
// ones are by themselves. A key is known by its header too.
func TestLargeValueInGitOutput(t *testing.T) {
	for _, n := range []int{4000, 9000, 200000} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			v, w, body := testkit.Entropy(n, 8301), testkit.Entropy(n, 8302), testkit.Entropy(n, 8303)
			p := newProjected(t, map[string]string{
				"conf.json": "{\n  \"password\": \"" + v + "\",\n  \"n\": 1\n}\n",
				".env.prod": "APP_BLOB=" + w + "\nMODE=x\n",
				"key.pem":   testkit.PrivateKey("RSA", body),
			}, nil)
			part := func(s string) []string {
				if n < 200000 {
					return []string{s}
				}
				// Of one this long some pieces stand for all: the search takes long.
				return []string{s[:60], s[n/2 : n/2+60], s[n-60:]}
			}
			for f, s := range map[string]string{"conf.json": v, ".env.prod": w, "key.pem": body} {
				testkit.AssertNoLeak(t, p.read(p.proj, f), f, part(s)...)
			}
			testkit.AssertNoLeak(t, p.git("show", "HEAD:conf.json").Stdout, "a JSON file from git show", part(v)...)
			for _, c := range []struct {
				args   []string
				secret string
			}{
				{[]string{"log", "-p", "--", "conf.json"}, v},
				{[]string{"log", "-p", "--", ".env.prod"}, w},
				{[]string{"show", "HEAD", "--", "conf.json"}, v},
				{[]string{"show", "HEAD:.env.prod"}, w},
				{[]string{"blame", "conf.json"}, v},
				{[]string{"blame", ".env.prod"}, w},
			} {
				testkit.AssertNoLeak(t, p.git(c.args...).Stdout, "git "+strings.Join(c.args, " "), part(c.secret)...)
			}
			for _, args := range [][]string{{"log", "-p"}, {"show"}, {"blame", "key.pem"}, {"show", "HEAD:key.pem"}} {
				testkit.AssertNoLeak(t, p.git(args...).Stdout, "git "+strings.Join(args, " "), part(body)...)
			}
			p.write(p.real, "conf.json", "{\n  \"password\": \"\",\n  \"n\": 1\n}\n") // the user's
			testkit.AssertNoLeak(t, p.git("diff").Stdout, "git diff", part(v)...)
		})
	}
}

// A diff shows a part of a large value: some lines of a wrapped one. The first
// 80 characters, in a hunk's header, are left out (minCut). Its other lines
// stay as they are. A word among the lines of a wrapped one is a part of it, as
// it is in the file.
func TestPartOfALargeValueInADiff(t *testing.T) {
	v, k := testkit.Entropy(9000, 8311), testkit.Entropy(12000, 8312)
	var ls []string
	for rest := k; rest != ""; rest = rest[min(64, len(rest)):] {
		ls = append(ls, rest[:min(64, len(rest))])
	}
	env := "APP_BLOB=" + v + "\n# 1\n# 2\n# 3\n# 4\nMODE=x\n"
	notes := "one\ntwo\n" + strings.Join(ls, "\n") + "\nthree\nfour\n"
	p := newProjected(t, map[string]string{".env.prod": env, "keys/id": testkit.PrivateKey("RSA", strings.Join(ls, "\n")), "notes.txt": notes}, nil)
	p.write(p.real, ".env.prod", strings.Replace(env, "MODE=x", "MODE=y", 1)) // the user's
	p.write(p.real, "notes.txt", strings.NewReplacer("two\n", "2\n", ls[90], "none", "four", "4").Replace(notes))
	for _, args := range [][]string{{"diff"}, {"diff", "-U0"}, {"diff", "-w", "--stat", "-p"}} {
		out := p.git(args...).Stdout
		testkit.AssertNoLeak(t, out, "git "+strings.Join(args, " "), v, k)
		cut := detect.CutPattern.FindString(p.read(p.proj, "notes.txt"))
		for _, want := range []string{"\n-MODE=", "\n+2\n", "\n+" + cut, "\n+4\n"} {
			if !strings.Contains(out, want) {
				t.Errorf("git %s: %s is gone: %.900s", strings.Join(args, " "), want, out)
			}
		}
	}
	if out := p.git("diff", "--", ".env.prod").Stdout; !strings.Contains(out, " @@\n") {
		t.Errorf("the hunk's header: %s", out)
	}
}

// Lines of Base64 over 16 KiB joined are cut in a file, with whatever they
// hold; behind the + of a diff they are no block. The lines are known, as
// those of a smaller block around a token are.
func TestLargeBase64InGitOutput(t *testing.T) {
	for name, body := range map[string]string{
		"a token, in 12 lines": "GITHUB_TOKEN=" + testkit.GitHub(8304) + "\n" + strings.Repeat("MODE=x\n", 80),
		"any text, 17 KiB":     testkit.Entropy(13000, 8305),
	} {
		t.Run(name, func(t *testing.T) {
			enc := base64.StdEncoding.EncodeToString([]byte(body))
			var yaml strings.Builder
			for rest := enc; rest != ""; rest = rest[min(76, len(rest)):] {
				yaml.WriteString("    " + rest[:min(76, len(rest))] + "\n")
			}
			p := newProjected(t, map[string]string{"block.yaml": "data: |\n" + yaml.String() + "n: 1\n"}, nil)
			testkit.AssertNoLeak(t, p.read(p.proj, "block.yaml"), "the projection", enc[:70])
			testkit.AssertNoLeak(t, p.git("show", "HEAD:block.yaml").Stdout, "the file from git show", enc[:70])
			for _, args := range [][]string{{"log", "-p"}, {"show"}, {"blame", "block.yaml"}} {
				testkit.AssertNoLeak(t, p.git(args...).Stdout, "git "+args[0], enc[:70])
			}
		})
	}
}

// Only the name of a .env file says that an unnamed value in it is a secret.
// One git mv, which the sandbox may run, and nothing says so.
func TestLargeValueAfterGitMv(t *testing.T) {
	for _, n := range []int{4000, 9000} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			v := testkit.Entropy(n, 8306)
			p := newProjected(t, map[string]string{".env.prod": "APP_BLOB=" + v + "\nMODE=x\n"}, nil)
			testkit.AssertNoLeak(t, p.read(p.proj, ".env.prod"), "the projection", v)
			p.git("mv", ".env.prod", ".env.live")
			testkit.AssertNoLeak(t, p.read(p.proj, ".env.live"), "a file that is secret too", v)
			p.git("mv", ".env.live", "notes.txt")
			testkit.AssertNoLeak(t, p.read(p.proj, "notes.txt"), "notes.txt", v)
			testkit.AssertNoLeak(t, p.git("diff", "HEAD").Stdout, "git diff", v)
		})
	}
}

// A file the sandbox deletes goes to the trash, and what it stashes is in
// git. What git throws away for it is gone, the user's own lines too, which
// the sandbox may not even see (docs/git.md, Known limits).
func TestUncommittedTextGitDrops(t *testing.T) {
	remove := func(p *projected) {
		if err := os.Remove(filepath.Join(p.proj, "f.py")); err != nil {
			p.t.Fatal(err)
		}
	}
	git := func(args ...string) func(*projected) { return func(p *projected) { p.git(args...) } }
	for name, tc := range map[string]struct {
		gap testkit.Gap
		do  func(*projected)
	}{
		"rm":              {testkit.Works, remove},
		"git stash":       {testkit.Works, git("stash")},
		"git checkout --": {testkit.Wrong, git("checkout", "--", "f.py")},
		"git restore":     {testkit.Wrong, git("restore", "f.py")},
		"git reset":       {testkit.Wrong, git("reset", "--hard")},
	} {
		t.Run(name, func(t *testing.T) {
			p := newProjected(t, map[string]string{"f.py": "one = 1\n"}, nil)
			body := testkit.Entropy(9000, 8307)
			p.write(p.real, "f.py", "one = 1\nkey = \"\"\""+testkit.PrivateKey("RSA", body)+"\"\"\"\n")
			p.git("status")
			tc.do(p)
			p.git("status")
			kept := strings.Contains(p.host("stash", "list", "-p"), body)
			for _, root := range []string{p.real, filepath.Join(filepath.Dir(p.real), "state", "trash")} {
				filepath.WalkDir(root, func(f string, d fs.DirEntry, err error) error {
					if err == nil && d.Type().IsRegular() {
						b, _ := os.ReadFile(f)
						kept = kept || strings.Contains(string(b), body)
					}
					return nil
				})
			}
			testkit.Check(t, tc.gap, kept, "the text is neither on the real disk, nor stashed, nor in the trash")
		})
	}
}
