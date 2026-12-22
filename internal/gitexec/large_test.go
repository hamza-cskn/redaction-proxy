package gitexec

import (
	"encoding/base64"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

// Values over 8 KiB aren't in the store: they are hidden where the text
// around them says what they are. Git prints them without it: a diff of a
// JSON file is no JSON, and the lines of a .env file come without its name.
// Smaller ones are known from the file and hidden wherever they stand, and a
// key is known by its header. What is open here has a mark (testkit.Check).
func TestLargeValueInGitOutput(t *testing.T) {
	for n, gap := range map[int]testkit.Gap{4000: testkit.Works, 9000: testkit.Leak} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			v, w, body := testkit.Entropy(n, 8301), testkit.Entropy(n, 8302), testkit.Entropy(n, 8303)
			p := newProjected(t, map[string]string{
				"conf.json": "{\n  \"password\": \"" + v + "\",\n  \"n\": 1\n}\n",
				".env.prod": "APP_BLOB=" + w + "\nMODE=x\n",
				"key.pem":   testkit.PrivateKey("RSA", body),
			}, nil)
			for f, s := range map[string]string{"conf.json": v, ".env.prod": w, "key.pem": body} {
				testkit.AssertNoLeak(t, p.read(p.proj, f), f, s)
			}
			testkit.AssertNoLeak(t, p.git("show", "HEAD:conf.json").Stdout, "a JSON file from git show", v)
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
				_, shown := testkit.FindLeak(p.git(c.args...).Stdout, c.secret)
				testkit.Check(t, gap, !shown, "git %s shows the value", strings.Join(c.args, " "))
			}
			for _, args := range [][]string{{"log", "-p"}, {"show"}, {"blame", "key.pem"}, {"show", "HEAD:key.pem"}} {
				testkit.AssertNoLeak(t, p.git(args...).Stdout, "git "+strings.Join(args, " "), body)
			}
			p.write(p.real, "conf.json", "{\n  \"password\": \"\",\n  \"n\": 1\n}\n") // the user's
			_, shown := testkit.FindLeak(p.git("diff").Stdout, v)
			testkit.Check(t, gap, !shown, "git diff shows the value")
		})
	}
}

// Lines of Base64 over 16 KiB joined are cut in a file, with whatever they
// hold; behind the + of a diff they are no block. The same lines around a
// token are hidden in both while they are fewer.
func TestLargeBase64InGitOutput(t *testing.T) {
	for name, tc := range map[string]struct {
		gap  testkit.Gap
		body string
	}{
		"a token, in 12 lines": {testkit.Works, "GITHUB_TOKEN=" + testkit.GitHub(8304) + "\n" + strings.Repeat("MODE=x\n", 80)},
		"any text, 17 KiB":     {testkit.Leak, testkit.Entropy(13000, 8305)},
	} {
		t.Run(name, func(t *testing.T) {
			enc := base64.StdEncoding.EncodeToString([]byte(tc.body))
			var yaml strings.Builder
			for rest := enc; rest != ""; rest = rest[min(76, len(rest)):] {
				yaml.WriteString("    " + rest[:min(76, len(rest))] + "\n")
			}
			p := newProjected(t, map[string]string{"block.yaml": "data: |\n" + yaml.String() + "n: 1\n"}, nil)
			testkit.AssertNoLeak(t, p.read(p.proj, "block.yaml"), "the projection", enc[:70])
			testkit.AssertNoLeak(t, p.git("show", "HEAD:block.yaml").Stdout, "the file from git show", enc[:70])
			for _, args := range [][]string{{"log", "-p"}, {"show"}, {"blame", "block.yaml"}} {
				_, shown := testkit.FindLeak(p.git(args...).Stdout, enc[:70])
				testkit.Check(t, tc.gap, !shown, "git %s shows the block", args[0])
			}
		})
	}
}

// Only the name of a .env file says that an unnamed value in it is a secret.
// One git mv, which the sandbox may run, and a large value is in clear.
func TestLargeValueAfterGitMv(t *testing.T) {
	for n, gap := range map[int]testkit.Gap{4000: testkit.Works, 9000: testkit.Leak} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			v := testkit.Entropy(n, 8306)
			p := newProjected(t, map[string]string{".env.prod": "APP_BLOB=" + v + "\nMODE=x\n"}, nil)
			testkit.AssertNoLeak(t, p.read(p.proj, ".env.prod"), "the projection", v)
			p.git("mv", ".env.prod", ".env.live")
			testkit.AssertNoLeak(t, p.read(p.proj, ".env.live"), "a file that is secret too", v)
			p.git("mv", ".env.live", "notes.txt")
			_, shown := testkit.FindLeak(p.read(p.proj, "notes.txt"), v)
			testkit.Check(t, gap, !shown, "notes.txt shows the value")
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
