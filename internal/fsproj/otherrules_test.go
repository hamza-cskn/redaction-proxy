package fsproj

import (
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/alarm"
	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// took is a value that rules other than these took for a secret.
type took struct {
	value string
	t     marker.Type
	o     store.Origin
}

// updated starts anew, as after an update: with the store of a program whose
// rules took these values for secrets.
func (r *rig) updated(values ...took) {
	r.t.Helper()
	r.st.SetRules("others")
	for _, v := range values {
		if v.o.Rule == "" && v.o.Ref == "" {
			v.o = store.Origin{Source: store.SourceFile, Ref: "README.md", Rule: "assignment"}
		}
		if _, err := r.st.Register(v.value, v.t, v.o); err != nil {
			r.t.Fatal(err)
		}
	}
	r.relaunch(nil)
}

// The store of a user who updates holds what the rules before took for a secret
// by mistake. From the first start on the sandbox reads it as it is, where the
// rules of today leave it alone. What they find stays hidden, everywhere, and
// so does what the user declared.
func TestUpdateMendsWhatRulesHidByMistake(t *testing.T) {
	pass, gone, token := testkit.Entropy(16, 1), testkit.Entropy(16, 2), testkit.GitHub(3)
	files := map[string]string{
		"README.md":    "Set `password: cf_auth_type` before you start.\n", // esphome
		"a.go":         "auth = cf_auth_type\n// all characters count\n",
		"config.yml":   "db:\n  password: " + pass + "\n",
		"notes.txt":    "it was " + pass + " all along\n",
		"declared.txt": "ask Kestrel for it\n",
		"token.txt":    "half of it, " + token[:24] + ", and no more\n",
		"gone.txt":     "it was " + gone + " before\n",
	}
	r := newRig(t, false, files)
	r.updated(
		took{value: "cf_auth_type", t: marker.Token},
		took{value: "characters", t: marker.Token}, // hooks.slack.com/services/some/random/characters
		took{value: pass, t: marker.Password},
		took{value: token, t: marker.Token, o: store.Origin{Source: store.SourceResponse, Ref: "api.example"}},
		took{value: "Kestrel", t: marker.Declared, o: store.Origin{Source: store.SourceFile, Ref: "declared"}},
		took{value: gone, t: marker.Password},
	)
	if got := r.readProj("a.go"); got != files["a.go"] {
		t.Errorf("the code as the sandbox sees it:\n%s", got)
	}
	for f, v := range map[string]string{"config.yml": pass, "notes.txt": pass, "declared.txt": "Kestrel", "token.txt": token[:24]} {
		if got := r.readProj(f); strings.Contains(got, v) {
			t.Errorf("%s shows %q", f, v)
		}
	}
	// What it costs: only its place said that this is a password, and no file
	// has that place any more. Before the update it was hidden here.
	testkit.Check(t, testkit.Leak, !strings.Contains(r.readProj("gone.txt"), gone), "a password whose place is gone: %q", r.readProj("gone.txt"))

	// The next start changes nothing.
	r.relaunch(nil)
	if got := r.readProj("a.go"); got != files["a.go"] {
		t.Errorf("a start later:\n%s", got)
	}
	if got := r.readProj("notes.txt"); strings.Contains(got, pass) {
		t.Errorf("a start later: %q", got)
	}
}

// The agent's session is older than the update, and has markers in it that no
// file has any more. It writes them, and they go on standing for their values,
// where they did before, and nowhere else.
func TestMarkerFromBeforeTheUpdate(t *testing.T) {
	gone := testkit.Entropy(16, 4)
	files := map[string]string{
		"a.go":              "auth = cf_auth_type\n// all characters count\n",
		"b.go":              "// ten characters at least\n",
		"package.json":      "{\"dependencies\": {\"bridge\": \"npm:bridge@6.0.3-bridge.19.tsgo\"}}\n", // t3code
		"lib.time/zone.txt": "UTC\n",
		"other.go":          "package other\n",
	}
	r := newRig(t, false, files)
	r.updated(
		took{value: "characters", t: marker.Token},
		took{value: "bridge@6.0.3-bridge.19.tsgo", t: marker.Email},
		took{value: "lib.time", t: marker.Hostname},
		took{value: gone, t: marker.Password},
	)
	for f, want := range files {
		if got := r.readProj(f); got != want {
			t.Fatalf("%s: %q, want it as it is", f, got)
		}
	}
	word, version, lib, pw := r.marker("characters"), r.marker("bridge@6.0.3-bridge.19.tsgo"), r.marker("lib.time"), r.marker(gone)

	// In the file that shows the value, twice, and in another line.
	r.sandboxWrite("a.go", "auth = cf_auth_type\n// all "+word+" count\n// some "+word+" more\n")
	want := "auth = cf_auth_type\n// all characters count\n// some characters more\n"
	if got := r.readReal("a.go"); got != want {
		t.Errorf("a.go:\n%q\nwant\n%q", got, want)
	}
	// What says who or where somebody is, in any file of a workspace that has
	// it, and in a name.
	r.sandboxWrite("README.md", "Install "+version+".\n")
	if got := r.readReal("README.md"); got != "Install bridge@6.0.3-bridge.19.tsgo.\n" {
		t.Errorf("README.md: %q", got)
	}
	r.sandboxWrite(lib+"/day.txt", "24h\n")
	if got := r.readReal("lib.time/day.txt"); got != "24h\n" {
		t.Errorf("lib.time/day.txt: %q", got)
	}
	if evs := r.bus.Recent(0); len(evs) != 0 {
		t.Errorf("the user was told: %+v", evs)
	}
	// It is no secret for that: no file begins to hide it.
	r.relaunch(nil)
	for f, want := range map[string]string{"a.go": want, "b.go": files["b.go"], "package.json": files["package.json"]} {
		if got := r.readProj(f); got != want {
			t.Errorf("%s after a start: %q", f, got)
		}
	}

	// Counter-test: in a file that doesn't have the value a credential's
	// marker stays one, and the user is told. That holds for a word as well:
	// nothing here says that it is none.
	for f, mk := range map[string]string{"other.go": pw, "b.go": pw, "new.txt": word} {
		r.sandboxWrite(f, "it is "+mk+"\n")
		if got := r.readReal(f); got != "it is "+mk+"\n" {
			t.Errorf("%s: %q", f, got)
		}
	}
	if evs := r.events(alarm.Notice); len(evs) != 3 {
		t.Errorf("%d notices, want 3: %+v", len(evs), evs)
	}
}

// A secret file takes every marker, one from before the update too. The value
// was hidden until then, and the sandbox reads it nowhere: so it stays hidden,
// whatever these rules say of the place the sandbox puts it in.
func TestMarkerFromBeforeTheUpdateInASecretFile(t *testing.T) {
	gone := testkit.Entropy(16, 5)
	r := newRig(t, false, map[string]string{".env": "PORT=80\n", "a.go": "// all characters count\n"})
	r.updated(took{value: gone, t: marker.Password}, took{value: "characters", t: marker.Token})
	pw, word := r.marker(gone), r.marker("characters")
	r.sandboxWrite(".env", "PORT=80\n# "+pw+"\n# "+word+"\n")
	if got, want := r.readReal(".env"), "PORT=80\n# "+gone+"\n# characters\n"; got != want {
		t.Fatalf(".env: %q, want %q", got, want)
	}
	r.sandboxWrite("b.txt", "look\n")
	if got := r.readProj(".env"); strings.Contains(got, gone) {
		t.Errorf(".env shows the password: %q", got)
	}
	r.relaunch(nil)
	if got := r.readProj(".env"); strings.Contains(got, gone) {
		t.Errorf(".env shows the password after a start: %q", got)
	}
	// Counter-test: what the sandbox reads anyway is not hidden for that.
	if got := r.readProj("a.go"); got != "// all characters count\n" {
		t.Errorf("a.go: %q", got)
	}
}

// The stand-in of an address is as much its marker as the marker is.
func TestStandinFromBeforeTheUpdate(t *testing.T) {
	r := newRig(t, false, map[string]string{"icon.svg": "<svg><path d=\"M1 2 10.4.0.7 3\"/></svg>\n"})
	r.updated(took{value: "10.4.0.7", t: marker.IP})
	if got := r.readProj("icon.svg"); !strings.Contains(got, "10.4.0.7") {
		t.Fatalf("icon.svg: %q", got)
	}
	id := marker.FindAll(r.marker("10.4.0.7"))[0].ID
	alias, ok := standin.For(r.st, id, marker.IP, "10.4.0.7", nil)
	if !ok || alias == "10.4.0.7" {
		t.Fatalf("stand-in %q, %v", alias, ok)
	}
	r.sandboxWrite("icon.svg", "<svg><path d=\"M1 2 "+alias+" 4\"/></svg>\n")
	if got := r.readReal("icon.svg"); got != "<svg><path d=\"M1 2 10.4.0.7 4\"/></svg>\n" {
		t.Errorf("icon.svg: %q", got)
	}
	// Where it is an address, these rules find it.
	r.writeReal("hosts.txt", "ping 10.4.0.7 first\n")
	r.sync()
	if got := r.readProj("hosts.txt"); strings.Contains(got, "10.4.0.7") {
		t.Errorf("hosts.txt: %q", got)
	}
}

// What nothing here finds is bound to no host by a file that was read anew: a
// credential is bound for the marker that stands in the file.
func TestStaleValueIsNotBound(t *testing.T) {
	r := newRig(t, false, map[string]string{"app.txt": "x\n"})
	r.updated(took{value: "kitten", t: marker.Token})
	BindCredentials(r.st, r.eng, filepath.Join("mnt", ".netrc"), "machine git.example login me password kitten\n")
	id := marker.FindAll(r.marker("kitten"))[0].ID
	if e, _ := r.st.Lookup(id); e.Stale && len(r.st.Bindings(id)) > 0 {
		t.Errorf("bound: %+v", r.st.Bindings(id))
	}
}
