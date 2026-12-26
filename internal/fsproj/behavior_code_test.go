package fsproj

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/alarm"
	"redactproxy/internal/detect"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// Names in the code (Store.Names) and values hidden in place (stayHidden):
// what the proxy shows that is a secret, and what it hides that is none.

// A password that only a guess finds, that reads as a name, and that the code
// has as one. Nothing tells which of the two another text means.
func TestBehaviorPasswordThatIsAName(t *testing.T) {
	value := "Blue" + "Harbor2024"
	const text = "It was VALUE before.\n"
	for _, c := range []struct {
		what, code, found string
		gap               testkit.Gap
	}{
		{"a name in the code", "x = VALUE\n", "password: VALUE\n", testkit.Leak},
		{"a string in the code", "x = \"VALUE\"\n", "password: VALUE\n", testkit.Works},
		{"in a URL as well", "x = VALUE\n", "password: VALUE\nurl: postgres://app:VALUE@db.example.com/x\n", testkit.Works},
		// Only its key's name speaks for the password in a URL's query.
		{"in a JDBC URL", "x = VALUE\n", "url: jdbc:mysql://db.example.com/x?user=app&password=VALUE\n", testkit.Leak},
	} {
		t.Run(c.what, func(t *testing.T) {
			with := func(s string) string { return strings.ReplaceAll(s, "VALUE", value) }
			r := newRig(t, false, map[string]string{"config.yml": with(c.found), "a.py": with(c.code), "notes.txt": with(text)})
			if got := r.readProj("config.yml"); strings.Contains(got, value) {
				t.Errorf("where it was found: %q", got)
			}
			got := r.readProj("notes.txt")
			testkit.Check(t, c.gap, !strings.Contains(got, value), "a file: %q", got)
			for _, o := range []store.Origin{fromGit, {Source: store.SourceResponse, Ref: "a response"}} {
				res, err := r.eng.Redact(with(text), detect.ProfileDefault, o)
				if err != nil {
					t.Fatal(err)
				}
				testkit.Check(t, c.gap, !strings.Contains(res.Text, value), "%s: %q", o.Ref, res.Text)
			}
			r.sandboxWrite("b.txt", with(text))
			testkit.Check(t, c.gap, len(r.bus.Recent(0)) != 0, "the sandbox writes it, and nobody is told")
		})
	}
}

// The sandbox writes code, and git shows it that code without a file's name:
// a guess takes a name in it for a host's, and then the code has the stand-in
// too. It stays one in the next run, because the sandbox could have written
// the value there with a marker it was given.
func TestBehaviorCodeOfTheSession(t *testing.T) {
	const code = "now = clock.local\n"
	r := newRig(t, false, map[string]string{"b.py": "import clock\n"})
	r.sandboxWrite("a.py", code)
	got := r.learns(fromGit, "+"+code)
	testkit.Check(t, testkit.FalsePositive, got == "+"+code, "git shows %q", got)
	for _, when := range []string{"in the same run", "in the next one"} {
		got = r.readProj("a.py")
		testkit.Check(t, testkit.FalsePositive, got == code, "%s: %q", when, got)
		r.relaunch(nil)
	}
	// Code that was there before the sandbox ran stays as it is.
	r = newRig(t, false, map[string]string{"a.py": code})
	if got := r.learns(fromGit, "+"+code); got != "+"+code || r.readProj("a.py") != code {
		t.Errorf("git shows %q, the file is %q", got, r.readProj("a.py"))
	}
}

// The sandbox takes a name of the code's from a text into code, where it
// belongs. That can't be told from a secret taken there, so it is hidden there,
// until the user says "fp", but not in the project's other code.
func TestBehaviorNameTakenIntoCode(t *testing.T) {
	const code = "loc = time.Local\n" // miniflux/v2
	for _, c := range []struct {
		what, file, text string
		take             func(r *rig)
	}{
		{"copied", "README.md", "It is in UTC, not in time.Local.\n",
			func(r *rig) { r.sandboxWrite("b.py", "y = "+r.shownAs("README.md")+"\n") }},
		{"renamed", "b.py.txt", "loc = time.Local\n", func(r *rig) {
			if err := os.Rename(filepath.Join(r.proj, "b.py.txt"), filepath.Join(r.proj, "b.py")); err != nil {
				r.t.Fatal(err)
			}
			r.sync()
		}},
		{"out of a comment", "b.py", "x = 1\n\"\"\"\nloc = time.Local\n\"\"\"\n",
			func(r *rig) { r.sandboxWrite("b.py", strings.ReplaceAll(r.readProj("b.py"), "\"\"\"\n", "")) }},
	} {
		t.Run(c.what, func(t *testing.T) {
			r := newRig(t, false, map[string]string{"a.py": code, c.file: c.text})
			if got := r.readProj("a.py"); got != code {
				t.Fatalf("before: %q", got)
			}
			c.take(r)
			es := r.bus.Recent(0)
			if len(es) != 1 || es[0].OfMarker {
				t.Fatalf("events: %+v", es)
			}
			r.sandboxWrite("c.py", code)
			r.relaunch(nil)
			for _, f := range []string{"a.py", "c.py"} {
				if got := r.readProj(f); got != code {
					t.Errorf("%s: %q", f, got)
				}
			}
			if n := len(r.bus.Recent(0)); n != 1 {
				t.Errorf("%d events", n)
			}
			got := r.readProj("b.py")
			testkit.Check(t, testkit.FalsePositive, strings.Contains(got, "time.Local"), "b.py: %q", got)
			if err := r.st.Exempt(es[0].MarkerID); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				r.sync()
				if got := r.readProj("b.py"); got != r.readReal("b.py") {
					t.Errorf("after fp: %q", got)
				}
				r.relaunch(nil)
			}
		})
	}
}

// A value of one to three characters is matched nowhere but where a rule finds
// it. As a word it would be all over the project: a rule takes "on" for a
// password in valkey-io/valkey, which has that word 6,760 times. So its marker
// is not put back where the value would show, and the user is told.
func TestBehaviorShortValueMoved(t *testing.T) {
	for _, value := range []string{"p1", "pw1", "p" + "w12"} {
		const url = "url: postgres://app:%s@db.example.com/x\n"
		home := fmt.Sprintf(url, value)
		r := newRig(t, false, map[string]string{"config.yml": home})
		mk := r.shownAs("config.yml")
		stays := func(note string) { // the marker, in the last line
			t.Helper()
			if got := r.readReal("config.yml"); got != home+note {
				t.Errorf("on the real disk: %q", got)
			}
		}
		r.sandboxWrite("config.yml", r.readProj("config.yml")+"note: "+mk+"\n")
		es := r.bus.Recent(0)
		if len(value) < 4 {
			stays("note: " + mk + "\n")
			if len(es) != 1 || es[0].Severity != alarm.Notice || !es[0].OfMarker {
				t.Errorf("events: %+v", es)
			}
		} else { // a word of its own is matched
			stays("note: " + value + "\n")
			if len(es) != 0 {
				t.Errorf("events: %+v", es)
			}
		}
		for range 2 {
			if got := r.readProj("config.yml"); got != fmt.Sprintf(url, mk)+"note: "+mk+"\n" {
				t.Errorf("the sandbox sees %q", got)
			}
			r.relaunch(nil)
		}
		// Where a rule finds it, it is put back.
		r.sandboxWrite("config.yml", r.readProj("config.yml")+fmt.Sprintf(url, mk))
		if got := r.readReal("config.yml"); !strings.HasSuffix(got, "\n"+home) {
			t.Errorf("on the real disk: %q", got)
		}
	}
}

// On the user's own line such a value would show once the sandbox changes what
// stands around it: the lines above say that this is a login. Nothing hides it
// then, so the change is not taken, and the sandbox gets the file again.
func TestBehaviorShortValueLeftAlone(t *testing.T) {
	const text = "machine db.example.com\nlogin app\npassword pw1\n"
	r := newRig(t, false, map[string]string{"notes.txt": text})
	r.p.quiet = 0
	seen := r.readProj("notes.txt")
	r.sandboxWrite("notes.txt", seen+"more\n")
	if got := r.readReal("notes.txt"); got != text+"more\n" {
		t.Errorf("on the real disk: %q", got)
	}
	changed := strings.Replace(seen, "machine", "server", 1) + "more\n"
	r.sandboxWrite("notes.txt", changed)
	if got := r.setAside("notes.txt"); len(got) != 1 || got[0] != changed {
		t.Errorf("set aside: %q", got)
	}
	for range 2 {
		if real, got := r.readReal("notes.txt"), r.readProj("notes.txt"); real != text+"more\n" || got != seen+"more\n" {
			t.Errorf("on the real disk: %q, the sandbox sees %q", real, got)
		}
		r.relaunch(nil)
	}
}

// By another name the rules for code read the file, and find no password there.
// What the sandbox renames has its marker then. What git renamed is on the real
// disk already, and a value of one to three characters shows.
func TestBehaviorShortValueInARenamedFile(t *testing.T) {
	for by, gap := range map[string]testkit.Gap{"the sandbox": testkit.Works, "git": testkit.Leak} {
		r := newRig(t, false, map[string]string{"redis.conf": "requirepass pw1\n"})
		if got := r.readProj("redis.conf"); strings.Contains(got, "pw1") {
			t.Fatalf("not hidden before: %q", got)
		}
		dir := r.proj
		if by == "git" {
			dir = r.real
		}
		if err := os.Rename(filepath.Join(dir, "redis.conf"), filepath.Join(dir, "redis.go")); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			r.sync()
			got := r.readProj("redis.go")
			testkit.Check(t, gap, got != "" && !strings.Contains(got, "pw1"), "renamed by %s: %q", by, got)
			r.relaunch(nil)
		}
	}
}

// Git can bring a line into a file with another name than the one the line
// was found in: the sandbox takes the password out of config.yml, renames
// the file, and reverts the first commit. Nothing was written back. What the
// user does the same way is the user's own file, and stays as readable as any.
func TestBehaviorGitBringsALineIntoCode(t *testing.T) {
	word, random := "sun"+"shine", testkit.Entropy(16, 9311)
	for _, by := range []string{"the sandbox", "the user"} {
		r := newRig(t, false, map[string]string{"config.yml": "a: 1\npassword: " + word + "\ndb_password: " + random + "\n"})
		r.sandboxWrite("config.yml", "a: 1\n")
		r.move(r.real, "config.yml", "config.go")
		r.sync()
		revert := func() GitsWork {
			r.writeReal("config.go", "a: 1\npassword: "+word+"\ndb_password: "+random+"\n")
			return GitsWork{}
		}
		if by == "the sandbox" {
			if err := r.p.WhileGit(context.Background(), revert); err != nil {
				t.Fatal(err)
			}
		} else {
			revert()
		}
		for range 2 {
			r.sync()
			got := r.readProj("config.go")
			if strings.Contains(got, random) {
				t.Errorf("%s, a random password: %q", by, got)
			}
			if strings.Contains(got, word) != (by == "the user") {
				t.Errorf("%s, a password that is a word: %q", by, got)
			}
			r.relaunch(nil)
		}
	}
}

// A file with a conflict in it isn't read as code: brackets don't pair. A name
// that a guess takes for a password there is a marker until the conflict is
// solved. The sandbox that solves it by hand writes that marker into code, and
// the name is hidden in all of the code from then on.
func TestBehaviorConflictSolvedByHand(t *testing.T) {
	side := func(n string) string { return "\tif ok" + n + " {\n\t\topt.password = generated\n" } // nats-io/nats-server
	const head, end = "package a\n\nfunc a(generated string) {\n", "\t}\n}\n"
	r := newRig(t, false, map[string]string{"a.go": head + side("1") + end, "b.go": "package a\n\nvar generated = 1\n"})
	if real, got := r.readReal("a.go"), r.readProj("a.go"); real != got {
		t.Fatalf("before: %q", got)
	}
	r.writeReal("a.go", head+"<<<<<<< HEAD\n"+side("1")+"=======\n"+side("2")+">>>>>>> side\n"+end)
	r.sync()
	sees := r.readProj("a.go")
	_, sees, _ = strings.Cut(sees, "=======\n")
	r.sandboxWrite("a.go", head+strings.Replace(sees, ">>>>>>> side\n", "", 1))
	r.sync()
	if got, want := r.readReal("a.go"), head+side("2")+end; got != want {
		t.Errorf("the file has %q, not %q", got, want)
	}
	got := r.readProj("a.go") + r.readProj("b.go")
	testkit.Check(t, testkit.FalsePositive, strings.Count(got, "generated") == 3, "after a conflict: %q", got)
}

// What says that a word is a secret can stand on another line, and git
// doesn't always show that line (diff -U0, blame -L, grep).
func TestBehaviorGitShowsHalfAPair(t *testing.T) {
	word, random := "sun"+"shine", testkit.Entropy(16, 9312)
	r := newRig(t, false, map[string]string{"pod.yml": "env:\n  - name: DB_PASSWORD\n    value: " + word + "\n" +
		"  - name: API_TOKEN\n    value: " + random + "\n"})
	if got := r.readProj("pod.yml"); strings.Contains(got, word) || strings.Contains(got, random) {
		t.Errorf("the file: %q", got)
	}
	if got := r.learns(fromGit, "+    value: "+random+"\n"); strings.Contains(got, random) {
		t.Errorf("a random token: %q", got)
	}
	got := r.learns(fromGit, "+    value: "+word+"\n")
	testkit.Check(t, testkit.Leak, !strings.Contains(got, word), "a password that is a word: %q", got)
	// Whose line it is, a secret file's, gitexec reads in the diff
	// (TestDoorsOfSecretFiles), and has it read by the rules for these.
	r = newRig(t, false, map[string]string{".env": "AUTH_SALT=" + word + "\n"})
	if got := r.readProj(".env"); strings.Contains(got, word) {
		t.Errorf(".env: %q", got)
	}
	if res, err := r.eng.Redact(r.readReal(".env"), detect.ProfileSecretHeavy, fromGit); err != nil || strings.Contains(res.Text, word) {
		t.Errorf("a secret file's line: %q %v", res.Text, err)
	}
	// A password that is its user's name was another such line. It is a
	// default credential in a secret file too now, so both show it.
	const byDefault = "DATABASE_URL=postgres://postgres:postgres@db:5432/app\n" // plausible/analytics
	r = newRig(t, false, map[string]string{".env": byDefault})
	if file, git := r.readProj(".env"), r.learns(fromGit, "+"+byDefault); file != byDefault || git != "+"+byDefault {
		t.Errorf("a default credential: the file %q, git %q", file, git)
	}
}

// A marker that isn't put back in names keeps the file in the sandbox: a name
// is no place where a rule finds a value again.
func TestBehaviorMarkerInFileNameStaysInTheSandbox(t *testing.T) {
	r := newRig(t, false, map[string]string{"a.go": "// In UTC, not in time.Local.\nx = time.Local\n"}) // miniflux/v2
	r.sandboxWrite("of-"+r.shownAs("a.go")+"-1.txt", "hello\n")
	fs, err := os.ReadDir(r.real)
	if err != nil {
		t.Fatal(err)
	}
	arrived := slices.ContainsFunc(fs, func(f os.DirEntry) bool { return f.Name() == "of-time.Local-1.txt" })
	testkit.Check(t, testkit.Wrong, arrived, "the file isn't in the workspace: %v", fs)
	if es := r.bus.Recent(0); len(es) != 1 || !strings.Contains(es[0].Kind, "file name") {
		t.Errorf("events: %+v", es)
	}
}
