package fsproj

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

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
// belongs. That can't be told from a secret taken there, so all code that has
// the name gets its stand-in, until the user says "fp".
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
			got := r.readProj("a.py")
			testkit.Check(t, testkit.FalsePositive, got == code, "a.py: %q", got)
			r.sandboxWrite("c.py", code)
			testkit.Check(t, testkit.FalsePositive, len(r.bus.Recent(0)) == 1, "the sandbox writes the name, and the console says so")
			if err := r.st.Exempt(es[0].MarkerID); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				r.sync()
				if got := r.readProj("a.py"); got != code {
					t.Errorf("after fp: %q", got)
				}
				r.relaunch(nil)
			}
		})
	}
}

// A value of one to three characters is matched nowhere but where a rule finds
// it, so its marker shows it at another place. As a word it would be all over
// the project: a rule takes "on" for a password in valkey-io/valkey, which has
// that word 6,760 times.
func TestBehaviorShortValueMoved(t *testing.T) {
	for _, c := range []struct {
		value string
		gap   testkit.Gap
	}{{"pw1", testkit.Leak}, {"p" + "w12", testkit.Works}} {
		r := newRig(t, false, map[string]string{"config.yml": "url: postgres://app:" + c.value + "@db.example.com/x\n"})
		r.sandboxWrite("config.yml", r.readProj("config.yml")+"note: "+r.shownAs("config.yml")+"\n")
		r.relaunch(nil)
		got := r.readProj("config.yml")
		testkit.Check(t, c.gap, !strings.Contains(got, "note: "+c.value), "config.yml: %q", got)
	}
}

// Git can bring a line into a file with another name than the one the line
// was found in: the sandbox takes the password out of config.yml, renames
// the file, and reverts the first commit. Nothing was written back.
func TestBehaviorGitBringsALineIntoCode(t *testing.T) {
	word, random := "sun"+"shine", testkit.Entropy(16, 9311)
	r := newRig(t, false, map[string]string{"config.yml": "a: 1\npassword: " + word + "\ndb_password: " + random + "\n"})
	r.sandboxWrite("config.yml", "a: 1\n")
	if err := os.Rename(filepath.Join(r.real, "config.yml"), filepath.Join(r.real, "config.go")); err != nil {
		t.Fatal(err)
	}
	r.sync()
	r.writeReal("config.go", "a: 1\npassword: "+word+"\ndb_password: "+random+"\n")
	r.sync()
	got := r.readProj("config.go")
	if strings.Contains(got, random) {
		t.Errorf("a random password: %q", got)
	}
	testkit.Check(t, testkit.Leak, !strings.Contains(got, word), "a password that is a word: %q", got)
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
	// Nor does git's output say that the line is a secret file's.
	r = newRig(t, false, map[string]string{".env": "AUTH_SALT=" + word + "\n"})
	if got := r.readProj(".env"); strings.Contains(got, word) {
		t.Errorf(".env: %q", got)
	}
	got = r.learns(fromGit, "+"+r.readReal(".env"))
	testkit.Check(t, testkit.Leak, !strings.Contains(got, word), "a secret file's line: %q", got)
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
