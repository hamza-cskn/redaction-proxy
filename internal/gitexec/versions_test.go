package gitexec

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

// takenOut are files with a secret in the code, as V, and what they are without
// it: the commit that every guide asks for. Only who knows the language, the line
// above or the whole document sees that V is one.
var takenOut = []struct{ name, before, after string }{
	{"src/mail.ts", "const password: string = \"V\";\n", "const password: string = process.env.MAIL_PASSWORD!;\n"},
	{"app.js", "const secret = process.env.SESSION_SECRET || \"V\";\n", "const secret = process.env.SESSION_SECRET;\n"},
	{"Mail.java", "class Mail { void a() { ds.setPassword(\"V\"); } }\n", "class Mail { void a() { ds.setPassword(env); } }\n"},
	{"auth.go", "package a\n\nvar jwtSecret = []byte(\"V\")\n", "package a\n\nvar jwtSecret = env(\"JWT\")\n"},
	{"main.rs", "const API_TOKEN: &str = \"V\";\n", "const API_TOKEN: &str = env!(\"API\");\n"},
	{"Mail.kt", "val password: String = \"V\"\n", "val password: String = env\n"},
	{"train.ipynb", "{\n \"cells\": [\n  {\n   \"source\": [\n    \"import os\\n\",\n    \"api_key = \\\"V\\\"\\n\"\n   ]\n  }\n ]\n}\n",
		"{\n \"cells\": [\n  {\n   \"source\": [\n    \"import os\\n\",\n    \"api_key = env\\n\"\n   ]\n  }\n ]\n}\n"},
	{"deploy.sh", "docker login \\\n  --username app \\\n  --password \\\n  V \\\n  registry.shop.com\n", "docker login \\\n  --username app \\\n  --password \\\n  $PW \\\n  registry.shop.com\n"},
	{"beans.xml", "<beans>\n<property name=\"password\">\n  <value>V</value>\n</property>\n</beans>\n", "<beans>\n<property name=\"password\">\n  <value>${pw}</value>\n</property>\n</beans>\n"},
	// Hidden by its form in any text, to compare.
	{"config.py", "API_KEY = \"V\"\n", "API_KEY = env\n"},
}

// first is p as in a first run: with a store that knows nothing.
func (p *projected) first() *projected {
	p.t.Helper()
	state := filepath.Join(filepath.Dir(p.real), "state")
	if err := os.RemoveAll(state); err != nil {
		p.t.Fatal(err)
	}
	if err := os.Mkdir(state, 0o755); err != nil {
		p.t.Fatal(err)
	}
	return p.relaunch()
}

// A secret that was in the code and was taken out before the session began is
// only in the history. The sandbox sees none of it there, whatever it asks git
// for, and from then on the value is known as any other: another file that has
// it still, where nothing says what it is, doesn't show it either.
func TestSecretTakenOutOfTheCode(t *testing.T) {
	for i, file := range takenOut {
		t.Run(file.name, func(t *testing.T) {
			t.Parallel()
			value := testkit.Entropy(20, uint64(9100+i)) // random, as a manager makes them
			with := func(s string) string { return strings.Replace(s, "V", value, 1) }
			p := newProjected(t, map[string]string{file.name: with(file.before)}, nil)
			testkit.AssertNoLeak(t, p.read(p.proj, file.name), "the file itself", value)

			notes := "It was " + value + " until May.\n"
			p = newProjected(t, map[string]string{file.name: with(file.before), "notes.txt": notes}, func(p *projected) {
				p.write(p.real, file.name, file.after)
				p.host("stash")
				p.write(p.real, file.name, file.after)
				p.host("commit", "-aqm", "no secret in the code, "+value)
			})
			commands := []string{"log -p -1", "log -p -U0 -1", "show HEAD~1:F", "blame HEAD~1 -- F", "diff HEAD~1"}
			if i == 0 {
				commands = append(commands, "log -p", "log -p -w --stat --reverse", "log -p --format= -z", "log -p --format=%B%h", "show", "show -U0 --oneline",
					"diff -U0 HEAD~1 HEAD", "diff HEAD HEAD~1", "diff --stat -p HEAD~1", "show HEAD~1:F HEAD HEAD:notes.txt", "show HEAD~1:F HEAD~1:F", "diff HEAD~1:F HEAD:F",
					"blame HEAD~1 F", "blame -s HEAD..HEAD~1 -- F", "blame --porcelain HEAD~1 -- F", "blame --line-porcelain HEAD~1 -- F",
					"stash show -p", "stash list -U3", "show stash@{0}")
			}
			for _, args := range commands {
				p = p.first()
				if got := p.read(p.proj, "notes.txt"); got != notes {
					t.Fatalf("known before git was asked: %q", got)
				}
				args := strings.Fields(strings.ReplaceAll(args, "F", file.name))
				out := p.git(args...).Stdout
				testkit.AssertNoLeak(t, out, fmt.Sprint("git ", args), value)
				if !strings.Contains(testkit.KeyMarked(out, "__redacted_"), "__redacted_") {
					t.Errorf("git %q: %q", args, out)
				}
				testkit.AssertNoLeak(t, p.read(p.proj, "notes.txt"), "another file", value)
			}
			// What only the working tree's version doesn't have.
			p = newProjected(t, map[string]string{file.name: with(file.before)}, func(p *projected) { p.write(p.real, file.name, file.after) })
			out := p.git("diff").Stdout
			testkit.AssertNoLeak(t, out, "git diff", value)
			for _, l := range strings.Split(strings.TrimSpace(file.after), "\n") {
				if !strings.Contains(file.before, l) && !strings.Contains(out, "+"+l+"\n") {
					t.Errorf("git diff doesn't have %q: %s", l, out)
				}
			}
		})
	}
}

// pemOf is a private key that differs with seed, each line behind indent.
func pemOf(seed uint64, indent string) string {
	var ls []string
	for i := range uint64(12) {
		ls = append(ls, testkit.Entropy(64, seed+i))
	}
	return indent + strings.ReplaceAll(testkit.PrivateKey("RSA", strings.Join(ls, "\n")), "\n", "\n"+indent) + "\n"
}

// A private key that was replaced by another one is only in the history. Without
// lines around the changed ones nothing says there what these are: the BEGIN
// above them didn't change. With them the line is in both versions, and stands
// for two keys.
func TestReplacedKeyInHistory(t *testing.T) {
	for _, file := range []struct {
		name string
		text func(uint64) string
	}{
		{"config.yml", func(s uint64) string { return "tls:\n  key: |\n" + pemOf(s, "    ") + "  port: 1\n" }},
		{"docs/setup.md", func(s uint64) string { return "# Setup\n\n```\n" + pemOf(s, "") + "```\n" }},
		{"test/fixtures.py", func(s uint64) string { return "KEY = \"\"\"\n" + pemOf(s, "") + "\"\"\"\n" }},
	} {
		var old, now []string
		for i := range uint64(12) {
			old, now = append(old, testkit.Entropy(64, 100+i)), append(now, testkit.Entropy(64, 200+i))
		}
		p := newProjected(t, map[string]string{file.name: file.text(100)}, func(p *projected) {
			p.write(p.real, file.name, file.text(200))
			p.host("commit", "-aqm", "rotated")
		})
		for _, args := range []string{"log -p -U0 -1", "show -U0", "show -U1", "diff -U0 HEAD~1 HEAD", "log -p -1", "log -p", "blame HEAD~1 -- " + file.name,
			"blame --porcelain HEAD~1 -- " + file.name, "show HEAD~1:" + file.name} {
			p = p.first()
			out := p.git(strings.Fields(args)...).Stdout
			testkit.AssertNoLeak(t, out, "git "+args+" of "+file.name, slices.Concat(old, now)...)
			markers := map[string]bool{}
			for _, m := range regexp.MustCompile(`(?m)^[-+ ]?.*(__redacted_\w+?__)`).FindAllStringSubmatch(out, -1) {
				markers[m[1]] = true
			}
			want := 2 // the old key, and the new one
			if strings.Contains(args, file.name) {
				want = 1
			}
			if len(markers) != want {
				t.Errorf("git %s has %d keys: %s", args, len(markers), out)
			}
			// That it is another key now is what the commit says.
			if want == 2 && !regexp.MustCompile(`(?m)^-.*__redacted_\w+\n(?:\+.*\n)*?\+.*__redacted_`).MatchString(out) {
				t.Errorf("git %s doesn't say what changed: %s", args, out)
			}
			if n := strings.Count(out, "\n"); strings.HasPrefix(args, "blame -") && n < 3*14 || strings.HasPrefix(args, "blame H") && n != strings.Count(file.text(100), "\n") {
				t.Errorf("git %s has %d lines", args, n)
			}
		}
	}
}

// What makes a value a secret can stand above the hunk, and git names one of the
// lines from there behind the hunk's place: that line has a value too.
func TestNameAboveTheHunk(t *testing.T) {
	filler := strings.Repeat("  // the mail server wants it\n", 6)
	random, word := testkit.Entropy(20, 9200), testkit.Word(9201)
	for _, file := range []struct{ name, before, after, value string }{
		{"auth.ts", "connect({\n  user: 'app',\n  password:\n    \"V\",\n" + filler + "});\n", "", random},
		{"auth.ts", "connect({\n  user: 'app',\n  password:\n    \"V\",\n" + filler + "});\n", "", word},
		{"deploy.sh", "docker login \\\n  --username app \\\n  --password \\\n  V \\\n  registry.shop.com\n", "", random},
		// The place of the hunk: the last line above it that begins with a letter.
		{"mail.ts", "const password: string = \"V\";\n" + filler + "  // port 1\n", "const password: string = \"V\";\n" + filler + "  // port 2\n", random},
		{"mail.ts", "const password: string = \"V\";\n" + filler + "  // port 1\n", "const password: string = \"V\";\n" + filler + "  // port 2\n", word},
		{"Keys.kt", "val apiToken: String = \"V\"\n" + filler + "  // port 1\n", "val apiToken: String = \"V\"\n" + filler + "  // port 2\n", random},
	} {
		value := file.value
		before, after := strings.Replace(file.before, "V", value, 1), strings.Replace(file.after, "V", value, 1)
		if after == "" {
			after = strings.Replace(before, value, "$PW", 1)
		}
		p := newProjected(t, map[string]string{file.name: before}, nil)
		testkit.AssertNoLeak(t, p.read(p.proj, file.name), "the file "+file.name, value)
		p = newProjected(t, map[string]string{file.name: before}, func(p *projected) {
			p.write(p.real, file.name, after)
			p.host("commit", "-aqm", "changed")
			p.host("rm", "-q", file.name)
			p.host("commit", "-qm", "gone")
		})
		for _, args := range []string{"show -U0 HEAD~1", "log -p -1 HEAD~1", "diff -U1 HEAD~2 HEAD~1"} {
			p = p.first()
			out := p.git(strings.Fields(args)...).Stdout
			testkit.AssertNoLeak(t, out, "git "+args+" of "+file.name, value)
			if !strings.Contains(testkit.KeyMarked(out, "__redacted_"), "__redacted_") {
				t.Errorf("git %s of %s: %s", args, file.name, out)
			}
		}
	}
}

// inTurkish is s in Windows-1254, as old editors in Turkey write it.
func inTurkish(s string) string {
	return strings.NewReplacer("ş", "\xfe", "ı", "\xfd", "ğ", "\xf0", "ü", "\xfc", "ö", "\xf6", "ç", "\xe7", "Ş", "\xde", "İ", "\xdd", "Ğ", "\xd0").Replace(s)
}

// A project from 2010 is in Windows-1254, its files and what was said about
// them. The projection reads that, and so does git's output: it comes in UTF-8,
// with every file and what is hidden in each.
func TestTurkishTextInHistory(t *testing.T) {
	pw := testkit.Entropy(20, 9300)
	java := func(pw string) string {
		return inTurkish("// Bağlantı ayarları\nclass Baglanti {\n  // şifre burada değişir\n  void ac() { ds.setPassword(\"" + pw + "\"); }\n}\n")
	}
	p := newProjected(t, map[string]string{"src/Baglanti.java": java(pw), "a.txt": "bir\n", "ürün.txt": "çay\n"}, func(p *projected) {
		p.write(p.real, "src/Baglanti.java", java("${sifre}"))
		p.write(p.real, "a.txt", "iki\n")
		p.write(p.real, "ürün.txt", "çay ve şeker\n")
		p.host("commit", "-qam", "MESSAGE")
		// Git makes UTF-8 of a message by now. It didn't always.
		p.write(p.real, "../commit", strings.Replace(p.host("cat-file", "commit", "HEAD"), "MESSAGE", inTurkish("Şifre koddan çıkarıldı\n\nArtık ortamdan geliyor."), 1))
		p.host("reset", "-q", "--soft", strings.TrimSpace(p.host("hash-object", "-t", "commit", "-w", "--no-filters", "../commit")))
		p.write(p.real, "src/Baglanti.java", java("${sifre}")+inTurkish("// güncel\n"))
	})
	old, now := "ds.setPassword(\"__redacted_password_", "ds.setPassword(\"${sifre}\")"
	for args, want := range map[string][]string{
		"diff HEAD~1":                       {"-  void ac() { " + old, "+  void ac() { " + now, "\n   // şifre burada değişir\n", "\n+// güncel\n", "\n+iki\n", "+çay ve şeker\n"},
		"diff":                              {"\n   // şifre burada değişir\n", now, "\n+// güncel\n"},
		"show":                              {"\n    Şifre koddan çıkarıldı\n", "\n    Artık ortamdan geliyor.\n", old, now, "\n+iki\n"},
		"log -p -U0":                        {"\n    Şifre koddan çıkarıldı\n", "@@ -4 +4 @@ class Baglanti {\n", "\n+// Bağlantı ayarları\n", old, now},
		"log --format=%s%n%b":               {"Şifre koddan çıkarıldı\nArtık ortamdan geliyor.\n"},
		"show HEAD~1:src/Baglanti.java":     {"// Bağlantı ayarları\nclass Baglanti {\n", old},
		"blame HEAD~1 -- src/Baglanti.java": {" 1) // Bağlantı ayarları\n", " 3)   // şifre burada değişir\n", old},
		"blame src/Baglanti.java":           {" 1) // Bağlantı ayarları\n", now, " 6) // güncel\n"},
	} {
		p = p.first()
		r := p.git(strings.Fields(args)...)
		testkit.AssertNoLeak(t, r.Stdout+r.Stderr, "git "+args, pw)
		for _, w := range want {
			if !strings.Contains(r.Stdout, w) {
				t.Errorf("git %s has no %q: %s", args, w, r.Stdout)
			}
		}
		if says := r.Stderr == "redactproxy: shown in UTF-8, on disk in Windows-1254: src/Baglanti.java\n"; says == strings.HasPrefix(args, "log --format") {
			t.Errorf("git %s: %q", args, r.Stderr)
		}
	}
}

// Programs on Windows begin a JSON file with a byte order mark, as Visual Studio does
// an appsettings.json. Git's output had none of its lines: the reader failed at the
// mark.
func TestJSONWithAByteOrderMark(t *testing.T) {
	random := testkit.Entropy(24, 9380)
	for name, text := range map[string]string{
		"in lines":    "\ufeff{\n  \"Db\": {\n    \"Password\": \"V\"\n  },\n  \"Port\": 5432\n}\n",
		"in one line": "\ufeff{\"Db\": {\"Password\": \"V\"}, \"Port\": 5432}\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := oldVersion(t, "appsettings.json", strings.Replace(text, "V", random, 1), map[string]string{"a.txt": "a\n"})
			for _, args := range []string{"log -p", "show HEAD~1", "show HEAD~1:appsettings.json", "diff HEAD~1 HEAD", "blame HEAD~1 -- appsettings.json"} {
				p = p.first()
				if r := p.git(strings.Fields(args)...); r.Code != 0 || strings.Contains(r.Stdout, random) || !strings.Contains(r.Stdout, `"Password": "__redacted_`) || !strings.Contains(r.Stdout, `"Port": 5432`) {
					t.Errorf("git %s: %d, %s\n%s", args, r.Code, r.Stderr, r.Stdout)
				}
			}
		})
	}
}

// A script in UTF-16 to which a shell on Linux added a line is no text in one
// encoding, and what that line says can't be hidden in it. The projection
// withholds the file, and git's output only what is in that.
func TestMixedTextIsLeftOut(t *testing.T) {
	pw := testkit.Entropy(24, 9310)
	for _, secret := range []bool{true, false} {
		line := "$password = '" + pw + "'\n"
		if !secret {
			line = "$verbose = 'on the console'\n"
		}
		script := inUTF16("\ufeff" + strings.Repeat("Write-Host 'the build goes on'\r\n", 20))
		p := newProjected(t, map[string]string{".gitattributes": "*.ps1 diff\n", "a.txt": "one\n", "build.ps1": script, "z.txt": "one\n"}, func(p *projected) {
			for _, f := range []string{"a.txt", "z.txt"} {
				p.write(p.real, f, "two\n")
			}
			p.write(p.real, "build.ps1", script+line)
			p.host("commit", "-aqm", "said more")
		})
		for _, args := range []string{"show", "diff HEAD~1", "log -p"} {
			p = p.first()
			r := p.git(strings.Fields(args)...)
			testkit.AssertNoLeak(t, r.Stdout+r.Stderr, "git "+args, pw)
			said := "\nredactproxy: these lines are not shown, the file is a text in more than one encoding, with a value in it that can't be hidden\n"
			if strings.Count(r.Stdout, "\n+two\n") != 2 || strings.Contains(r.Stdout, said) != secret {
				t.Errorf("with a secret: %v, git %s: %s", secret, args, r.Stdout)
			}
		}
		for _, args := range []string{"show HEAD:build.ps1", "blame build.ps1"} {
			p = p.first()
			r := p.s.git(t, p.proj, strings.Fields(args)...)
			testkit.AssertNoLeak(t, r.Stdout+r.Stderr, "git "+args, pw)
			if secret && (r.Code != refused || r.Stdout != "" || !strings.Contains(r.Stderr, "fatal: build.ps1 is a text in more than one encoding")) ||
				!secret && (r.Code != 0 || strings.Count(r.Stdout, "Write-Host 'the build goes on'") != 20) {
				t.Errorf("with a secret: %v, git %s: %+v", secret, args, r)
			}
		}
	}
}

// Files with no secret in them come as git prints them, to the last byte: with
// the ends of lines, names and changes that a patch can have. Only the time that
// blame gives a line without a commit is another one, a second later.
func TestPatchesWithoutSecrets(t *testing.T) {
	now := regexp.MustCompile(`(\(Not Committed Yet) [0-9-]+ [0-9:]+`)
	code := func(n string) string {
		return "package main\n\nimport \"os\"\n\n// Limit is how many come at once.\nconst Limit = " + n + "\n\nfunc main() {\n\tpassword := os.Getenv(\"PASSWORD\")\n\n\trun(password, Limit)\n}\n"
	}
	p := newProjected(t, map[string]string{"main.go": code("10"), "a file.txt": "one\ntwo", "şeker.txt": "tatlı\n", "dos.txt": "one\r\ntwo\r\n", "gone.txt": "one\n",
		"old/name.ts": "export const a = 1\nexport const b = 2\nexport const c = 3\n", "data.json": "{\n  \"token\": \"none\",\n  \"n\": 1\n}\n", "zero.dat": "a\x00b\n", "run.sh": "ls\n"}, func(p *projected) {
		p.host("switch", "-qc", "side")
		p.write(p.real, "main.go", strings.Replace(code("10"), "run(password, Limit)", "run(password)", 1))
		p.host("commit", "-aqm", "side")
		p.host("switch", "-q", "main")
		p.write(p.real, "main.go", code("20"))
		p.write(p.real, "a file.txt", "one\nthree\n")
		p.write(p.real, "şeker.txt", "çok tatlı\n\n")
		p.write(p.real, "dos.txt", "one\r\n2\r\n")
		p.write(p.real, "data.json", "{\n  \"token\": \"none\",\n  \"n\": 2\n}\n")
		p.write(p.real, "zero.dat", "a\x00c\n")
		p.write(p.real, "patch.diff", "diff --git a/main.go b/main.go\nindex 1a2b3c4..5d6e7f8 100644\n--- a/main.go\n+++ b/main.go\n@@ -1,2 +1,2 @@\n-one\n+two\n")
		p.host("rm", "-q", "gone.txt")
		p.host("mv", "old/name.ts", "name.ts")
		p.host("update-index", "--chmod=+x", "run.sh")
		if err := os.Symlink("main.go", filepath.Join(p.real, "link")); err != nil {
			t.Fatal(err)
		}
		p.host("add", "-A")
		p.host("commit", "-qm", "many\n\ndiff --git a/main.go b/main.go\n@@ -1,100 +1,100 @@\n line")
		p.host("merge", "-q", "--no-ff", "-m", "merged", "side")
		p.write(p.real, "main.go", code("30"))
	})
	for _, args := range []string{"log -p", "log -p -U0", "log -p -w -b --stat --no-renames", "log -p -z", "log -p --format=%B%h -U1", "log -p --first-parent", "show", "show HEAD~1", "show HEAD~1 -U100",
		"diff", "diff HEAD~1", "diff --stat -p HEAD~2", "blame main.go", "blame HEAD~1 -- main.go", "blame --porcelain HEAD~1 dos.txt", "show HEAD:main.go", "show HEAD:dos.txt HEAD:patch.diff", "show HEAD:./şeker.txt"} {
		got, want := p.git(strings.Fields(args)...), p.host(strings.Fields(args)...)
		if got.Stdout, want = now.ReplaceAllString(got.Stdout, "$1"), now.ReplaceAllString(want, "$1"); got.Stdout == want && got.Stderr == "" {
			continue
		}
		i := 0
		for i < min(len(got.Stdout), len(want)) && got.Stdout[i] == want[i] {
			i++
		}
		t.Errorf("git %s: %.200q %q\ngit itself: %.200q", args, got.Stdout[max(0, i-60):], got.Stderr, want[max(0, i-60):])
	}
}

// A merge's patch has the lines of all its parents, and a conflict's has what is
// on the disk as well, each with a sign for every one of them.
func TestSecretInAMerge(t *testing.T) {
	ours, theirs := testkit.Entropy(20, 9320), testkit.Entropy(20, 9321)
	mail := func(pw string) string {
		return "export const port: number = 25;\n" + "const password: string = " + pw + ";\nexport const tls: boolean = true;\n"
	}
	p := newProjected(t, map[string]string{"mail.ts": mail("env.PW"), "a.txt": "a\n"}, func(p *projected) {
		p.host("switch", "-qc", "side")
		p.write(p.real, "mail.ts", mail(`"`+theirs+`"`))
		p.host("commit", "-aqm", "side")
		p.host("switch", "-q", "main")
		p.write(p.real, "mail.ts", mail(`"`+ours+`"`))
		p.host("commit", "-aqm", "main")
		p.host("merge", "-q", "-s", "ours", "--no-commit", "side")
		p.write(p.real, "mail.ts", mail("env.MAIL"))
		p.host("commit", "-aqm", "merged")
	})
	for _, args := range []string{"show", "show -U0", "log -p -1 --first-parent", "log -p", "diff HEAD~1", "diff side"} {
		p = p.first()
		out := p.git(strings.Fields(args)...).Stdout
		testkit.AssertNoLeak(t, out, "git "+args, ours, theirs)
		if n := strings.Count(out, `string = "__redacted_`); n == 0 || strings.HasPrefix(args, "show") && (n != 2 || !strings.Contains(out, "++const password: string = env.MAIL")) {
			t.Errorf("git %s: %s", args, out)
		}
	}

	p = newProjected(t, map[string]string{"mail.ts": mail("env.PW"), "a.txt": "a\n"}, func(p *projected) {
		p.host("switch", "-qc", "side")
		p.write(p.real, "mail.ts", mail(`"`+theirs+`"`))
		p.host("commit", "-aqm", "side")
		p.host("switch", "-q", "main")
		p.write(p.real, "mail.ts", mail(`"`+ours+`"`))
		p.host("commit", "-aqm", "main")
	})
	if r := p.s.git(t, p.proj, "merge", "side"); r.Code != 1 {
		t.Fatalf("merge: %+v", r)
	}
	for _, args := range []string{"diff", "diff -U0", "diff HEAD", "blame mail.ts"} {
		p = p.first()
		out := p.git(strings.Fields(args)...).Stdout
		testkit.AssertNoLeak(t, out, "git "+args+" in a conflict", ours, theirs)
		if !strings.Contains(out, "=======\n") || !strings.Contains(out, `string = "__redacted_`) {
			t.Errorf("git %s in a conflict: %s", args, out)
		}
	}
}

// A renamed file has a name on each side, and each side is read by its own. A
// file whose name nobody knows, a blob by its hash, is read in every language.
func TestSecretUnderAnotherName(t *testing.T) {
	value := testkit.Entropy(20, 9330)
	code := func(pw string) string {
		return "import { connect } from './smtp'\n\nconst password: string = " + pw + ";\n\nexport const mail = connect({ password })\n"
	}
	p := newProjected(t, map[string]string{"src/mail.ts": code(`"` + value + `"`)}, func(p *projected) {
		if err := os.Mkdir(filepath.Join(p.real, "docs"), 0o755); err != nil {
			t.Fatal(err)
		}
		p.host("mv", "src/mail.ts", "docs/mail.txt")
		p.write(p.real, "docs/mail.txt", code("env.PW"))
		p.host("commit", "-aqm", "it is in the documentation now")
		p.host("tag", "blob", "HEAD~1:src/mail.ts")
		p.host("tag", "-a", "-m", "the old one", "noted", "HEAD~1:src/mail.ts")
	})
	id := strings.TrimSpace(p.host("rev-parse", "HEAD~1:src/mail.ts"))
	now := strings.TrimSpace(p.host("rev-parse", "HEAD:docs/mail.txt"))
	for _, args := range []string{"show", "show --no-renames", "log -p", "log -p --follow -- docs/mail.txt", "diff HEAD~1 -M", "diff HEAD~1:src/mail.ts HEAD:docs/mail.txt",
		"show " + id, "show " + id[:8], "show HEAD " + id, "show blob", "show noted", "diff " + id + " " + now, "diff " + now + " " + id, "diff -U0 " + id[:9] + " " + now[:9], "diff blob docs/mail.txt"} {
		p = p.first()
		out := p.git(strings.Fields(args)...).Stdout
		testkit.AssertNoLeak(t, out, "git "+args, value)
		if !strings.Contains(out, "__redacted_") || !strings.Contains(out, `string = "__redacted_`) {
			t.Errorf("git %s: %s", args, out)
		}
	}
}

// What a file has of a value is hidden where it stands, also where only another
// place of the file says that it is one, and in every line of the output that
// has it, before that and behind it. A password that is a word is one where it is
// found, and a word elsewhere: as in the files.
func TestValueInOtherLines(t *testing.T) {
	value := testkit.Entropy(20, 9340)
	filler := strings.Repeat("// the server wants it so\n", 200)
	code := func(call string) string {
		return "const password: string = \"" + value + "\";\n" + filler + call + "\n" + filler + "const word: string = \"sunshine\";\nconst passphrase: string = \"sunshine\";\n"
	}
	p := newProjected(t, map[string]string{"mail.ts": code("open()"), "a.txt": "Who has it:\n"}, func(p *projected) {
		p.write(p.real, "mail.ts", code("login(\"bob\", \""+value+"\")"))
		p.write(p.real, "a.txt", "Who has it:\n"+value+"\n")
		p.host("commit", "-aqm", "one line, far below: "+value)
		p.host("rm", "-q", "mail.ts", "a.txt")
		p.host("commit", "-qm", "gone")
	})
	for _, args := range []string{"show HEAD~1", "log -p -U0 -1 HEAD~1", "diff HEAD~2 HEAD~1"} {
		p = p.first()
		out := p.git(strings.Fields(args)...).Stdout
		testkit.AssertNoLeak(t, out, "git "+args, value)
		if !strings.Contains(out, "\n-open()\n+login(\"bob\", \"__redacted_password_") || !strings.Contains(out, "\n+__redacted_password_") {
			t.Errorf("git %s: %s", args, out)
		}
	}
	p = p.first()
	out := p.git("log", "-p").Stdout
	testkit.AssertNoLeak(t, out, "git log -p", value)
	if !strings.Contains(out, "-const word: string = \"sunshine\";\n-const passphrase: string = \"__redacted_") {
		t.Errorf("git log -p, a word: %.300s", out[strings.LastIndex(out, "const word")-10:])
	}
}

// What stands around a patch is not what says which file its lines are from: a
// message and a format can hold a patch too, and a file can be one.
func TestMadeUpPatch(t *testing.T) {
	value := testkit.Entropy(20, 9350)
	line := "const password: string = \"" + value + "\";\n"
	p := newProjected(t, map[string]string{"mail.ts": line + "// one\n", "zero.ts": "// none\n"}, nil)
	ids := strings.TrimSpace(p.host("rev-parse", "--short", "HEAD:mail.ts"))
	head := "diff --git a/zero.txt b/zero.txt\nindex " + ids + ".." + ids + " 100644\n--- a/zero.txt\n+++ b/zero.txt\n@@ -1,90 +1,90 @@\n"
	p = newProjected(t, map[string]string{"mail.ts": line + "// one\n"}, func(p *projected) {
		p.write(p.real, "mail.ts", "// one\n")
		p.write(p.real, "fix.patch", head+" // one\n")
		p.host("add", "-A")
		p.host("commit", "-qm", "gone\n\n"+head)
	})
	for _, args := range [][]string{{"log", "-p"}, {"log", "-p", "-1", "--format=%B"}, {"log", "-p", "--format=%n" + strings.ReplaceAll(head, "\n", "%n") + " // one"},
		{"log", "-p", "--format=%n" + strings.ReplaceAll(head, "\n", "%n") + "-"}, {"show", "HEAD:fix.patch", "HEAD"}, {"show", "HEAD:fix.patch", "HEAD~1:mail.ts"}} {
		p = p.first()
		out := p.git(args...).Stdout
		testkit.AssertNoLeak(t, out, fmt.Sprintf("git %q", args), value)
		if !strings.Contains(out, "string = \"__redacted_") {
			t.Errorf("git %q: %s", args, out)
		}
	}
}

// Whoever wrote a line can have its number in the name, as blame prints it.
func TestBlameOfAnOddName(t *testing.T) {
	value := testkit.Entropy(20, 9355)
	p := newProjected(t, map[string]string{"mail.ts": "const password: string = \"" + value + "\";\nopen();\n"}, func(p *projected) {
		p.host("commit", "-q", "--amend", "--no-edit", "--author", "Bob 1) 2) <bob@example.com>")
		p.write(p.real, "mail.ts", "open();\n")
		p.host("commit", "-aqm", "no secret in the code")
	})
	for _, args := range []string{"blame HEAD~1 -- mail.ts", "blame -e HEAD~1 -- mail.ts", "blame -s HEAD~1 -- mail.ts", "blame --porcelain HEAD~1 -- mail.ts"} {
		p = p.first()
		out := p.git(strings.Fields(args)...).Stdout
		testkit.AssertNoLeak(t, out, "git "+args, value)
		if !strings.Contains(out, "const password: string = \"__redacted_password_") || !strings.Contains(out, "open();\n") || args == "blame HEAD~1 -- mail.ts" && strings.Count(out, "(Bob 1) 2) ") != 2 {
			t.Errorf("git %s: %s", args, out)
		}
	}
}

// Git compares a file on the disk without the line breaks that the user's git writes
// there, and with the hash that it writes: the lines are found in the file all the
// same.
func TestFileOnTheDiskAsTheUsersGitWritesIt(t *testing.T) {
	for i, c := range []struct{ config, attributes, line string }{
		{"core.autocrlf=true", "", "1,\r\n"}, {"core.autocrlf=input", "", "1,\n"}, {"core.eol=crlf", "*.js text=auto\n", "1,\r\n"},
		{"core.eol=lf", "*.js text eol=crlf\n", "1,\r\n"}, {"core.eol=lf", "*.js ident\n", "$Id: "},
	} {
		value := testkit.Entropy(20, 9360+uint64(i))
		code := fmt.Sprintf("connect({\n  // $Id$\n  password:\n    \"%s\",\n  port: 1,\n});\n", value)
		p := newProjected(t, map[string]string{"mail.js": code, ".gitattributes": c.attributes}, func(p *projected) {
			key, to, _ := strings.Cut(c.config, "=")
			p.host("config", key, to)
			os.Remove(filepath.Join(p.real, "mail.js"))
			p.host("checkout", "--", "mail.js")
			had := p.read(p.real, "mail.js")
			if !strings.Contains(had, c.line) {
				t.Fatalf("%s %s: git wrote %q", c.config, c.attributes, had)
			}
			p.write(p.real, "mail.js", strings.Replace(had, "port: 1", "port: 2", 1))
		})
		for _, args := range []string{"diff", "diff -U0", "blame mail.js", "diff HEAD"} {
			out := p.git(strings.Fields(args)...).Stdout
			testkit.AssertNoLeak(t, out, c.config+" "+c.attributes+args, value)
			if strings.Contains(out, "not shown") || !strings.Contains(out, "port: 2,") {
				t.Errorf("%s %s git %s: %s", c.config, c.attributes, args, out)
			}
		}
	}
}

// In a directory a path stands for the file there, and a repository inside the
// workspace has its own names: the rules for a file are for that one.
func TestHistoryInADirectory(t *testing.T) {
	for i, dir := range []string{".", "lib/inner"} {
		value, word := testkit.Entropy(20, uint64(9370+i)), testkit.Word(uint64(9372+i))
		p := newProjectedIn(t, dir, map[string]string{"src/mail.ts": "const password: string = \"" + value + "\";\n", "src/.env.prod": "AUTH_ADMIN=" + word + "\n"}, func(p *projected) {
			p.write(p.real, "src/mail.ts", "const password: string = env.PW;\n")
			p.write(p.real, "src/.env.prod", "AUTH_ADMIN=\n")
			p.host("commit", "-aqm", "no secret in the code")
		})
		for _, args := range []string{"show HEAD~1:./mail.ts HEAD~1:./.env.prod", "show HEAD~1:src/mail.ts HEAD~1:src/.env.prod", "blame HEAD~1 -- mail.ts", "blame HEAD~1 .env.prod", "diff HEAD~1 -- .",
			"log -p -- mail.ts", "log -p -U0 .env.prod", "-C .. show"} {
			if dir == "." {
				p = p.first()
			}
			r := p.s.git(t, filepath.Join(p.proj, "src"), strings.Fields(args)...)
			testkit.AssertNoLeak(t, r.Stdout, "git "+args+" in "+dir, value, word)
			if r.Code != 0 || !strings.Contains(r.Stdout, "__redacted_") {
				t.Errorf("git %s in %s: %+v", args, dir, r)
			}
		}
	}
}

// A long output is read in pieces, one for each file of a commit. What the last
// one teaches is hidden in the first one too.
func TestLongHistory(t *testing.T) {
	value := testkit.Entropy(20, 9380)
	filler := strings.Repeat("Nothing is said in this line of the notes, as in so many.\n", 400)
	p := newProjected(t, map[string]string{"mail.ts": "const password: string = \"" + value + "\";\n"}, func(p *projected) {
		for i := range 6 {
			p.write(p.real, "mail.ts", "// "+fmt.Sprint(i)+"\n")
			p.write(p.real, "notes.txt", fmt.Sprintf("%d\n%s", i, filler[i:]))
			p.write(p.real, fmt.Sprintf("notes%d.txt", i), filler)
			p.host("add", "-A")
			p.host("commit", "-qm", fmt.Sprintf("notes %d\n\nIt was %s then.", i, value))
		}
	})
	out := p.git("log", "-p").Stdout
	if len(out) < 2*maxPiece {
		t.Fatalf("the output has %d bytes", len(out))
	}
	testkit.AssertNoLeak(t, out, "git log -p", value)
	want := p.host("log", "-p")
	marked := regexp.MustCompile(`__redacted_\w+?__`).FindString(out)
	if strings.ReplaceAll(out, marked, value) != want {
		t.Errorf("more than the value is gone")
	}
}

// Git's output has a limit, whatever the way is on which it comes from git.
func TestOutputHasALimit(t *testing.T) {
	line := "Nothing is said in this line.\n"
	p := newProjected(t, map[string]string{"big.txt": strings.Repeat(line, maxOutput/len(line)+1), "a.txt": "a\n"}, func(p *projected) {
		p.host("rm", "-q", "big.txt")
		p.host("commit", "-qm", "gone")
	})
	if r := p.s.git(t, p.proj, "show", "HEAD~1:big.txt"); r.Code != refused || r.Stdout != "" || !strings.Contains(r.Stderr, "the output is larger than 16 MiB") {
		t.Errorf("%d bytes, %d %.200q", len(r.Stdout), r.Code, r.Stderr)
	}
	if r := p.git("show", "HEAD~1:a.txt"); r.Stdout != "a\n" {
		t.Errorf("%+v", r)
	}
}

// The project's settings, and the options of a command, print a patch in other
// ways: without the blank of an empty line, with colors, with names that begin
// where the command runs, with a NUL behind each commit.
func TestPatchesInOtherForms(t *testing.T) {
	value, word := testkit.Entropy(20, 9390), testkit.Word(9391)
	code := func(pw string) string {
		return "import { connect } from './smtp'\n\nconst password: string = " + pw + ";\n\nexport const mail = connect({ password })\n"
	}
	p := newProjected(t, map[string]string{"src/mail.ts": code(`"` + value + `"`), ".env": "AUTH_ADMIN=" + word + "\n\nMODE=a\n"}, func(p *projected) {
		for _, set := range []string{"color.diff=always", "color.ui=always", "diff.relative=true", "diff.suppressBlankEmpty=true", "diff.noprefix=true", "diff.mnemonicPrefix=true", "diff.interHunkContext=9",
			"diff.context=0", "diff.colorMoved=zebra", "diff.wordRegex=.", "diff.submodule=diff", "diff.renames=copies", "log.diffMerges=separate", "log.abbrevCommit=true", "log.decorate=full",
			"core.quotePath=false", "core.abbrev=5", "blame.showEmail=true", "blame.date=raw", "format.pretty=oneline", "stash.showPatch=true", "stash.showStat=true", "diff.dirstat=files"} {
			key, to, _ := strings.Cut(set, "=")
			p.host("config", key, to)
		}
		p.host("switch", "-qc", "side")
		p.write(p.real, "other.txt", "a\n")
		p.host("add", "-A")
		p.host("commit", "-qm", "side")
		p.host("switch", "-q", "main")
		p.write(p.real, "src/mail.ts", code("env.PW"))
		p.write(p.real, ".env", "AUTH_ADMIN=\n\nMODE=b\n")
		p.host("commit", "-aqm", "moved")
		p.host("merge", "-q", "--no-ff", "-m", "merged", "side")
		p.write(p.real, "src/mail.ts", code(`"`+value+`"`))
		p.write(p.real, ".env", "AUTH_ADMIN="+word+"\n\nMODE=c\n")
		p.host("stash", "push", "-q")
	})
	for _, args := range []string{"log -p", "log -p -z", "log -p -z --format=", "log -p -z --format=%s", "log -p --format=", "log -p --stat --numstat", "log -p --oneline --graph",
		"diff HEAD~2", "diff HEAD~1^", "diff -z HEAD~1~1", "diff -U1 HEAD~2 -- src .env", "show HEAD~1", "show -z HEAD~1", "show HEAD^2^ HEAD", "stash show -p", "stash show", "stash show -U0", "stash list -U3", "stash list -U0",
		"blame HEAD~2 src/mail.ts", "blame -s HEAD~2 -- .env"} {
		p = p.first()
		r := p.s.git(t, p.proj, strings.Fields(args)...)
		testkit.AssertNoLeak(t, r.Stdout, "git "+args, value, word)
		if r.Stderr != "" || strings.Contains(r.Stdout, "\x1b") {
			t.Errorf("git %s: %.300q %s", args, r.Stdout, r.Stderr)
		}
		if n := strings.Count(r.Stdout, "__redacted_"); n < 2 && !strings.HasPrefix(args, "blame") {
			t.Errorf("git %s has %d markers: %s", args, n, r.Stdout)
		}
	}
}
