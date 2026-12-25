package fsproj

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// reset does what the launcher does (launch.Reset): the state and the sandbox go,
// and the next one has a store with what only the old one knew.
func (r *rig) reset() {
	r.t.Helper()
	r.p.Close()
	for _, d := range []string{r.cfg.State, r.proj} {
		if err := os.RemoveAll(d); err != nil {
			r.t.Fatal(err)
		}
		if err := os.MkdirAll(d, 0o755); err != nil {
			r.t.Fatal(err)
		}
	}
	file := filepath.Join(r.cfg.State, "store.bin")
	next, err := store.Open(file, r.key, "reset")
	if err != nil {
		r.t.Fatal(err)
	}
	next.Carry(r.st)
	if err := next.Flush(); err != nil {
		r.t.Fatal(err)
	}
	if r.st, err = store.Open(file, r.key, "rp-next"); err != nil {
		r.t.Fatal(err)
	}
	r.eng = detect.New(r.st, detect.Config{})
	r.cfg.Store, r.cfg.Engine = r.st, r.eng
	if r.p, err = New(r.cfg); err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(r.p.Close)
	if err := r.p.Initial(context.Background()); err != nil {
		r.t.Fatal(err)
	}
}

// Of a value that the sandbox moved to where no rule finds it, only the store
// knew it there. It was in clear for the next sandbox after `redactproxy reset`,
// which the docs advise when the store can't be opened.
func TestMovedValueAfterAReset(t *testing.T) {
	const compose = "services:\n  app:\n    image: shop\n    environment:\n      MYSQL_PASSWORD: V\n"
	const args = "services:\n  app:\n    image: shop\n    command: [\"./start.sh\", \"db\", \"shop\", \"V\"]\n"
	random := testkit.Entropy(24, 77)
	for _, c := range []struct {
		name, value string
		steps       []string
	}{
		{"a random password goes to a command's arguments", random, []string{args}},
		{"it is there twice at first", random, []string{strings.TrimSuffix(args, "\n") + "\n" + strings.TrimPrefix(compose, "services:\n  app:\n    image: shop\n"), args}},
		{"a value that is too large for a marker", testkit.Entropy(12000, 5), []string{args}},
		{"a PIN is named in a comment as well", strconv.Itoa(4800 + 29), []string{compose + "    # login: shop / V\n"}},
		{"a plain word stands in a healthcheck", "admin", []string{compose + "    healthcheck:\n      test: [\"CMD\", \"curl\", \"-u\", \"shop:V\", \"http://localhost\"]\n"}},
		{"and only there", "admin", []string{"services:\n  app:\n    image: shop\n    healthcheck:\n      test: [\"CMD\", \"curl\", \"-u\", \"shop:V\", \"http://localhost\"]\n"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			files := map[string]string{"compose.yml": strings.Replace(compose, "V", c.value, 1), "urls.py": "from django.contrib import admin\n"}
			r := newRig(t, false, files)
			_, mk, _ := strings.Cut(r.readProj("compose.yml"), "MYSQL_PASSWORD: ")
			mk = strings.TrimSuffix(mk, "\n")
			for _, s := range c.steps {
				r.sandboxWrite("compose.yml", strings.ReplaceAll(s, "V", mk))
				r.sync()
			}
			want := strings.ReplaceAll(c.steps[len(c.steps)-1], "V", c.value)
			for i, says := range []string{"a reset", "another reset"} {
				r.reset()
				if got := r.readProj("compose.yml"); strings.Contains(got, c.value) || !strings.Contains(got, mk) {
					t.Fatalf("shown after %s:\n%s", says, got)
				}
				if got := r.readProj("urls.py"); got != files["urls.py"] {
					t.Errorf("after %s another file says %q", says, got)
				}
				// The new sandbox has the marker, and can use it as the first one did.
				line := "# try " + strconv.Itoa(i) + " with V\n"
				r.sandboxWrite("compose.yml", r.readProj("compose.yml")+strings.ReplaceAll(line, "V", mk))
				r.sync()
				if want += strings.ReplaceAll(line, "V", c.value); r.readReal("compose.yml") != want {
					t.Fatalf("after %s the user's file is\n%s", says, r.readReal("compose.yml"))
				}
			}
		})
	}
}

// The next update asks today's rules about them, as about any value that only
// earlier ones found (store.SetRules): a password stays hidden.
func TestMovedValueAfterAResetAndAnUpdate(t *testing.T) {
	random := testkit.Entropy(24, 80)
	r := newRig(t, false, map[string]string{
		"compose.yml": "services:\n  app:\n    environment:\n      MYSQL_PASSWORD: " + random + "\n",
		"a.go":        "package a\n\nvar kind = cf_auth_type\n",
	})
	// Rules from before took this one for a secret by mistake.
	if _, err := r.st.Register("cf_auth_type", marker.Token, store.Origin{Source: store.SourceFile, Ref: "README.md", Rule: "assignment"}); err != nil {
		t.Fatal(err)
	}
	r.relaunch(nil)
	r.sandboxWrite("compose.yml", "services:\n  app:\n    command: [\"./start.sh\", \"shop\", \""+r.marker(random)+"\"]\n")
	r.sandboxWrite("a.go", r.readProj("a.go")+"\nvar other = "+r.marker("cf_auth_type")+"\n")
	r.sync()
	r.reset()
	for _, when := range []string{"a reset", "a reset and an update"} {
		if got := r.readProj("compose.yml"); strings.Contains(got, random) {
			t.Errorf("shown after %s:\n%s", when, got)
		}
		// Nobody can tell a mistake from a password, once the sandbox wrote it anew.
		got := r.readProj("a.go")
		testkit.Check(t, testkit.FalsePositive, strings.Contains(got, "= cf_auth_type\n"), "a mistake that the sandbox wrote into a new line, after %s:\n%s", when, got)
		r.relaunch(func(st *store.Store) { st.SetRules("others") })
	}
}

// What the sandbox didn't put there isn't kept: the rules find it again, or it
// is the user's own, as in any project that is new.
func TestResetForgetsTheRest(t *testing.T) {
	random, other := testkit.Entropy(24, 78), testkit.Entropy(24, 79)
	r := newRig(t, false, map[string]string{
		"config.yml": "password: " + random + "\nport: 5432\n",
		"other.yml":  "password: " + other + "\n",
		// The user's own: no rule finds it here, and another file gives it away.
		"notes.txt": "ask for " + random + " if it doesn't start\n",
	})
	r.sandboxWrite("config.yml", strings.Replace(r.readProj("config.yml"), "5432", "5433", 1))
	r.sandboxWrite("notes.txt", r.readProj("notes.txt")+"or look into config.yml\n")
	r.sync()
	if n := r.st.Carried(); n != 0 {
		t.Errorf("%d values were moved by edits next to them", n)
	}
	// It goes where a rule finds it too.
	r.sandboxWrite("other.yml", "db:\n  password: \""+r.marker(other)+"\"\n")
	r.sync()
	if n := r.st.Carried(); n != 0 {
		t.Errorf("%d values were moved where a rule finds them", n)
	}
	// Left open: the user's own copy is hidden as long as another file gives it
	// away, and the sandbox can take that line out.
	r.sandboxWrite("config.yml", "port: 5433\n")
	r.sync()
	r.reset()
	testkit.Check(t, testkit.Leak, !strings.Contains(r.readProj("notes.txt"), random), "a copy of the user's, after the sandbox took the password out of its place")
}
