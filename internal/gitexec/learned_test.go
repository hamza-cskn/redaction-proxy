package gitexec

import (
	"bytes"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/detect"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// What git shows of a version that is no longer on the disk, the store learns.
// These tests are about what that does to the files of today.

// oldVersion is a repository of today's files, and of one that had text in the
// first commit and is gone.
func oldVersion(t *testing.T, file, text string, today map[string]string) *projected {
	t.Helper()
	tree := maps.Clone(today)
	tree[file] = text
	return newProjected(t, tree, func(p *projected) {
		p.host("rm", "-q", file)
		p.host("commit", "-qm", "gone")
	})
}

// A password of an old commit that is a word is hidden there, and stays a word in
// the files of today. One that nobody writes by chance is hidden in both.
func TestWordOfAnOldVersion(t *testing.T) {
	const typed, yml = "const password: string = \"V\";\n", "db:\n  password: V\n"
	random := testkit.Entropy(20, 9360)
	for name, c := range map[string]struct {
		file, text, value string
		// A file by its hash has no name, and is read as one full of secrets: what is
		// a word in it is one that hides everywhere.
		byHash testkit.Gap
	}{
		"code":             {"src/mail.ts", typed, "sunshine", testkit.Works},
		"a call":           {"Mail.java", "class Mail { void a() { ds.setPassword(\"V\"); } }\n", "TransientService", testkit.Works},
		"a role":           {"config.yml", yml, "Administrator", testkit.Works},
		"a setting":        {"config.yml", yml, "sunshine", testkit.FalsePositive},
		"a version":        {"config.json", "{\n  \"db\": {\n    \"password\": \"V\"\n  }\n}\n", "1.4.2", testkit.FalsePositive},
		"a translation":    {"lang/fr.php", "<?php\nreturn ['password' => 'V'];\n", "Mot de passe", testkit.FalsePositive},
		"a manual":         {"README.md", "# Shop\n\nLog in with password: V\n", "güvercin", testkit.FalsePositive},
		"random, code":     {"src/mail.ts", typed, random, testkit.Works},
		"random, settings": {"config.yml", yml, random, testkit.Works},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			text, notes := strings.Replace(c.text, "V", c.value, 1), "It was "+c.value+" until May.\n"
			p := oldVersion(t, c.file, text, map[string]string{"notes.txt": notes})
			hash := strings.TrimSpace(p.host("rev-parse", "HEAD~1:"+c.file))
			secret := "" // the line that has it
			for l := range strings.Lines(text) {
				if strings.Contains(l, c.value) {
					secret = strings.TrimSpace(l)
				}
			}
			for args, gap := range map[string]testkit.Gap{
				"log -p": testkit.Works, "show HEAD~1:" + c.file: testkit.Works, "blame HEAD~1 -- " + c.file: testkit.Works, "show " + hash: c.byHash,
			} {
				p = p.first()
				if got := p.read(p.proj, "notes.txt"); got != notes {
					t.Fatalf("before git says anything: %q", got)
				}
				if out := p.git(strings.Fields(args)...).Stdout; strings.Contains(out, secret) || !strings.Contains(out, "__redacted_") {
					t.Errorf("git %s: %s", args, out)
				}
				p.git("status") // what it learned goes to the files with the next command
				got := p.read(p.proj, "notes.txt")
				if c.value == random {
					testkit.AssertNoLeak(t, got, "a file after git "+args, random)
					continue
				}
				testkit.Check(t, gap, got == notes, "git %s, and a file says %q", args, got)
			}
		})
	}
}

// A file that is a secret as a whole, by its name (Docker's secrets/db_password.txt),
// and that only an old commit has: git shows it as it is hidden on the disk. By its
// hash alone it has no name, and nothing says what the word in it is.
func TestFileOfAnOldVersionThatIsASecret(t *testing.T) {
	random, chosen := testkit.Entropy(32, 9371), "Zeytin"+"-Kapi-"+"4817"
	for _, file := range []string{"secrets/db_password.txt", "db-password", "ansible/.vault-password"} {
		for _, value := range []string{random, chosen, "sunshine"} {
			t.Run(file+" "+value, func(t *testing.T) {
				t.Parallel()
				notes := "It was " + value + " until May.\n"
				p := oldVersion(t, file, value+"\n", map[string]string{"notes.txt": notes})
				hash := strings.TrimSpace(p.host("rev-parse", "HEAD~1:"+file))
				for args, gap := range map[string]testkit.Gap{
					"log -p": testkit.Works, "show HEAD~1:" + file: testkit.Works, "diff HEAD~1 HEAD": testkit.Works,
					"blame HEAD~1 -- " + file: testkit.Works, "show " + hash: testkit.Leak,
				} {
					p = p.first()
					out := p.git(strings.Fields(args)...).Stdout
					shown := slices.ContainsFunc(strings.Split(out, "\n"), func(l string) bool { return strings.HasSuffix(l, value) })
					testkit.Check(t, gap, !shown && strings.Contains(out, "__redacted_"), "git %s: %s", args, out)
					p.git("status")
					if got := p.read(p.proj, "notes.txt"); value == "sunshine" && got != notes {
						t.Errorf("git %s, and a file says %q", args, got)
					} else if value != "sunshine" && gap == testkit.Works && strings.Contains(got, value) {
						t.Errorf("git %s, and a file still has it: %q", args, got)
					}
				}
			})
		}
	}
}

// A password of an old commit that the code of today has as a name. Where its file
// is there when the session starts, the code stays as it is (Store.Names). What git
// shows is learned later, when the sandbox could have put the value into the code by
// its marker: the code has the stand-in from then on, in the next run too, and
// doesn't build in the sandbox until the user says "fp".
func TestNameOfAnOldVersion(t *testing.T) {
	const name = "s3_bucket"
	with := func(s string) string { return strings.ReplaceAll(s, "V", name) }
	code := map[string]string{"main.ts": with("import { V } from './aws'\n\nupload(V)\n")}
	for file, text := range map[string]string{
		"config.yml":  with("db:\n  password: V\n"),
		"src/mail.ts": with("const password: string = \"V\";\n"), // git showed this one before
	} {
		t.Run(file, func(t *testing.T) {
			t.Parallel()
			tree := maps.Clone(code)
			tree[file] = text
			p := newProjected(t, tree, nil)
			if got := p.read(p.proj, "main.ts"); got != code["main.ts"] || p.read(p.proj, file) == text {
				t.Errorf("both on the disk: the code is %q, %s is %q", got, file, p.read(p.proj, file))
			}
			p = oldVersion(t, file, text, code)
			for _, args := range []string{"log -p", "show HEAD~1:" + file} {
				p = p.first()
				if out := p.git(strings.Fields(args)...).Stdout; strings.Contains(out, strings.TrimSpace(text)) || !strings.Contains(out, "__redacted_") {
					t.Errorf("git %s: %s", args, out)
				}
				p.git("status")
				got := p.read(p.proj, "main.ts")
				testkit.Check(t, testkit.FalsePositive, got == code["main.ts"], "git %s, and the code is %q", args, got)
			}
			got := p.relaunch()
			testkit.Check(t, testkit.FalsePositive, got.read(got.proj, "main.ts") == code["main.ts"], "in the next run it is %q", got.read(got.proj, "main.ts"))
		})
	}
}

// Every value that git shows is kept for good, as one of a file is: some 270 bytes
// each. Nothing sets a limit but the 16 MiB that one command may print. A history
// with the fixtures of tests has thousands that nobody ever used. (A limit above n
// closes this gap without a word: n has to be above it.)
func TestStoreAfterAHistoryOfTestPasswords(t *testing.T) {
	const n = 1500
	var text strings.Builder
	values := make([]string, n)
	for i := range values {
		values[i] = testkit.Entropy(16, uint64(52000+i))
		fmt.Fprintf(&text, "  login(\"user%d\", { password: \"%s\" });\n", i, values[i])
	}
	p := oldVersion(t, "login.test.ts", text.String(), map[string]string{"a.txt": "a\n"})
	before := len(p.st.Entries())
	out := p.git("log", "-p").Stdout
	for _, v := range values {
		if strings.Contains(out, v) {
			t.Fatalf("git log -p shows %q", v)
		}
	}
	kept := len(p.relaunch().st.Entries()) - before
	testkit.Check(t, testkit.Wrong, kept < n, "of %d passwords in a test that is gone, git log -p left %d in the store for good", n, kept)
}

// A word that only an old commit has as a password. Git brings that version back,
// and the sandbox moves the word there by its marker, or it does so before in a file
// of today: the word is hidden at its places, and stays one in all others, whichever
// of the two comes first and whatever git shows afterwards.
func TestWordOfAnOldVersionThatMoves(t *testing.T) {
	const prose, code, last = "We hope for sunshine today", "from weather import sunshine", "last: 1"
	open := []string{prose, code}
	const old = "db:\n  password: sunshine\n" + last + "\n"
	for name, now := range map[string]string{"the old version first": "", "the move first": "compose.yml"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			files := map[string]string{"notes.txt": prose + "\n" + last + "\n", "weather.py": code + "\n"}
			file := "config.yml"
			if now != "" {
				file, files[now] = now, "MYSQL_PASSWORD: sunshine\n"+last+"\n"
			}
			p := oldVersion(t, "config.yml", old, files)
			if now == "" {
				p.git("log", "-p")
				p.git("checkout", "HEAD~1", "--", file)
			}
			mk := p.seen("sunshine", p.read(p.proj, file))
			// Its line goes, and no rule finds the word where it is now.
			moved := "check: ./wait-for-db.sh shop V\n- V\n" + last + "\n"
			p.write(p.proj, file, strings.ReplaceAll(moved, "V", mk))
			p.git("status")
			// Git shows it as a password again, in a version that nobody has any more.
			p.git("show", "HEAD~1:config.yml")
			look := func(when string) {
				t.Helper()
				for f, want := range map[string]string{file: strings.ReplaceAll(moved, "V", "sunshine"), "notes.txt": files["notes.txt"], "weather.py": files["weather.py"]} {
					if real := p.read(p.real, f); real != want {
						t.Errorf("%s, %s on the real disk: %q", when, f, real)
					}
					if got := p.read(p.proj, f); f != file && got != want || f == file && (strings.Contains(got, "sunshine") || p.unmarked(got) != want) {
						t.Errorf("%s, %s in the sandbox: %q", when, f, got)
					}
				}
				if e, ok := p.st.Find("sunshine"); !ok || detect.Matched(e) {
					t.Errorf("%s: %+v", when, e)
				}
			}
			look("moved")
			p.asInFiles("sunshine", open, "diff", "HEAD")
			p.git("add", "-A")
			p.git("commit", "-m", "a check")
			for _, when := range []string{"committed", "in the next run"} {
				look(when)
				for _, args := range [][]string{
					{"show"}, {"show", "HEAD:" + file}, {"show", "HEAD~2:config.yml"}, {"log", "-p"}, {"log", "-p", "-U0"},
					{"diff", "HEAD~1"}, {"diff", "HEAD~2", "HEAD"}, {"blame", file}, {"blame", "notes.txt"},
				} {
					p.asInFiles("sunshine", open, args...)
				}
				p.git("status")
				look(when + ", after git's output")
				p = p.relaunch()
			}
			// The user writes the word, and takes the file with the places away.
			p.write(p.real, "hello.md", "# "+prose+"\n")
			p.host("rm", "-q", file)
			p.host("commit", "-qam", "no check")
			p.git("status")
			if got := p.read(p.proj, "hello.md"); got != "# "+prose+"\n" {
				t.Errorf("a new file of the user's: %q", got)
			}
			p.asInFiles("sunshine", open, "log", "-p")
			p.asInFiles("sunshine", open, "show", "HEAD~1:"+file)
		})
	}
}

// update is relaunch with a later version of the proxy, which has other rules.
func (p *projected) update() *projected {
	p.t.Helper()
	st, err := store.Open(filepath.Join(filepath.Dir(p.real), "state", "store.bin"), bytes.Repeat([]byte{7}, 32), "c1")
	if err != nil {
		p.t.Fatal(err)
	}
	st.SetRules("others")
	if err := st.Flush(); err != nil {
		p.t.Fatal(err)
	}
	return p.relaunch()
}

// After an update the store's values are asked about again (store.SetRules). A word
// that the sandbox moved stays hidden there, by its place, or as a secret file's. One
// that is known everywhere, only because git showed a file by its hash, has no place
// in the store: the next version takes it for the word that it is, there too.
func TestMovedWordAfterAnUpdate(t *testing.T) {
	const moved = "CHECK=./wait-for-db.sh shop V\n"
	for name, c := range map[string]struct {
		file, home string
		byHash     bool
		after      testkit.Gap
	}{
		"a setting":            {"compose.yml", "MYSQL_PASSWORD: V\n", false, testkit.Works},
		"a secret file":        {".env", "MYSQL_PASSWORD=V\n", false, testkit.Works},
		"shown by a file hash": {"compose.yml", "MYSQL_PASSWORD: V\n", true, testkit.Leak},
	} {
		for from, text := range map[string]string{"copied": c.home + moved, "moved": moved} {
			t.Run(name+", "+from, func(t *testing.T) {
				t.Parallel()
				with := func(text, v string) string {
					return strings.NewReplacer(" V\n", " "+v+"\n", "=V\n", "="+v+"\n").Replace(text)
				}
				p := oldVersion(t, "config.yml", "password: sunshine\n", map[string]string{c.file: with(c.home, "sunshine")})
				if c.byHash {
					p.git("show", strings.TrimSpace(p.host("rev-parse", "HEAD~1:config.yml")))
					p.git("status")
				}
				p.write(p.proj, c.file, with(text, p.seen("sunshine", p.read(p.proj, c.file))))
				p.git("status")
				if got := p.read(p.real, c.file); got != with(text, "sunshine") {
					t.Fatalf("on the real disk: %q", got)
				}
				check := func(gap testkit.Gap, when string) {
					t.Helper()
					got := p.read(p.proj, c.file)
					testkit.Check(t, gap, !strings.Contains(got, "sunshine"), "%s: %q", when, got)
				}
				p = p.relaunch()
				check(testkit.Works, "in the next run")
				p = p.update()
				check(c.after, "after an update")
				p = p.relaunch()
				check(c.after, "in the run after it")
			})
		}
	}
}
