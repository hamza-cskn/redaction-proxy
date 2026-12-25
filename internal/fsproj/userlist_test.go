package fsproj

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

// PgBouncer's users and their passwords are in userlist.txt, in any folder,
// or in the file its settings name. No other file of quoted words is one.
func TestPgBouncerUserListProjected(t *testing.T) {
	pw := func(i uint64) string { return testkit.Entropy(12, 1710+i) }
	line := func(i uint64) string { return `"app" "` + pw(i) + `"` + "\n" }
	files := map[string]string{
		"userlist.txt":                       line(0),
		"docker/pgbouncer/userlist.txt":      ";" + line(1) + line(2),
		"etc/pgbouncer.ini":                  "[databases]\napp = host=db.example.com\n\n[pgbouncer]\nauth_type = md5\nauth_file = /etc/pgbouncer/users.txt\n",
		"etc/users.txt":                      line(3),
		"deploy/pgbouncer-prod.ini":          "[pgbouncer]\n;auth_file = old.txt\nauth_file=lists/prod\n",
		"deploy/lists/prod":                  line(4),
		"deploy/old.txt":                     "\"left\" \"right\"\n",
		"words/users.txt":                    "\"left\" \"right\"\n",
		"etc/pgbouncer-notes.txt":            "auth_file = words.txt\n",
		"etc/words.txt":                      "\"left\" \"right\"\n",
		"missing/pgbouncer.ini":              "[pgbouncer]\nauth_file = ../../../../etc/passwd\n",
		"docker/pgbouncer/userlist.txt.dist": "\"user\" \"your password\"\n",
		"mac/PgBouncer.ini":                  "[pgbouncer]\nauth_file = /etc/pgbouncer/Users.txt\n",
		"mac/users.TXT":                      line(5), // which its disk finds by that name
	}
	for name, git := range map[string]bool{"git": true, "no git": false} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, git, files)
			for f, text := range files {
				got := r.readProj(f)
				for i := range uint64(6) {
					testkit.AssertNoLeak(t, got, f, pw(i))
				}
				if !strings.Contains(text, `"app"`) && got != text {
					t.Errorf("%s changed to %q", f, got)
				}
				if strings.Contains(text, `"app"`) && !strings.HasPrefix(strings.TrimPrefix(got, ";"), `"app" "__redacted_password_`) {
					t.Errorf("%s: %q", f, got)
				}
			}
		})
	}
}

// A list that the settings name only during the session is hidden from then
// on. It stays hidden when the sandbox takes the setting away again.
func TestPgBouncerUserListNamedLater(t *testing.T) {
	pw, later := testkit.Entropy(12, 1716), testkit.Entropy(12, 1717)
	const with, without = "[pgbouncer]\nauth_file = users.txt\n", "[pgbouncer]\n"
	r := newRig(t, true, map[string]string{"etc/pgbouncer.ini": without, "etc/users.txt": `"app" "` + pw + `"` + "\n"})
	r.writeReal("etc/pgbouncer.ini", with)
	r.sync()
	testkit.AssertNoLeak(t, r.readProj("etc/users.txt"), "the list named later", pw)

	r.sandboxWrite("etc/pgbouncer.ini", without)
	if got := r.readReal("etc/pgbouncer.ini"); got != without {
		t.Fatalf("the sandbox's change did not arrive: %q", got)
	}
	r.writeReal("etc/users.txt", `"app" "`+later+`"`+"\n")
	r.sync()
	testkit.AssertNoLeak(t, r.readProj("etc/users.txt"), "the list no longer named", pw, later)
}

// The next run doesn't know the list any more. A word in it, that only the
// list's name had hidden, stays hidden all the same, and one that comes later.
func TestPgBouncerUserListNoLongerNamed(t *testing.T) {
	word, later := testkit.Word(1), "change"+"me"
	line := func(w string) string { return `"app" "` + w + `"` + "\n" }
	for what, change := range map[string]func(ini string){
		"another setting": func(ini string) { os.WriteFile(ini, []byte("[pgbouncer]\nauth_file = other.txt\n"), 0o644) },
		"no settings":     func(ini string) { os.Remove(ini) },
		"another name":    func(ini string) { os.Rename(ini, ini+".old") },
	} {
		t.Run(what, func(t *testing.T) {
			r := newRig(t, false, map[string]string{"etc/pgbouncer.ini": "[pgbouncer]\nauth_file = users.txt\n", "etc/users.txt": line(word)})
			change(filepath.Join(r.proj, "etc/pgbouncer.ini"))
			r.sync()
			r.sync()
			r.writeReal("etc/users.txt", line(word)+line(later))
			r.sync()
			for range 2 {
				testkit.AssertNoLeak(t, r.readProj("etc/users.txt"), "the list", word, later)
				r.relaunch(nil)
			}
		})
	}
}

// What the sandbox moves in such a list stays hidden there, as in any secret
// file, so it is matched nowhere else: a word that is an ordinary password
// would be a marker in every file (stayHidden).
func TestPasswordMovedInUserList(t *testing.T) {
	const word = "change" + "me"
	r := newRig(t, false, map[string]string{"etc/pgbouncer.ini": "[pgbouncer]\nauth_file = users.txt\n",
		"etc/users.txt": `"app" "` + word + `"` + "\n", "README.md": "Set it to " + word + " first.\n"})
	mk := r.shownAs("etc/users.txt")
	r.sandboxWrite("etc/users.txt", `"app" "`+mk+`"`+"\n"+`"report" "`+mk+`"`+"\n")
	if got := r.readReal("etc/users.txt"); got != `"app" "`+word+`"`+"\n"+`"report" "`+word+`"`+"\n" {
		t.Fatalf("on the real disk: %q", got)
	}
	for range 2 {
		if es := r.bus.Recent(0); len(es) != 0 || r.entry(word).Everywhere != 0 {
			t.Errorf("events: %+v; %+v", es, r.entry(word))
		}
		if got := r.readProj("README.md"); !strings.Contains(got, word) {
			t.Errorf("the word elsewhere: %q", got)
		}
		testkit.AssertNoLeak(t, r.readProj("etc/users.txt"), "the list", word)
		r.relaunch(nil)
	}
}
