package fsproj

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/alarm"
	"redactproxy/internal/detect"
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

// updated starts anew, as after an update: with the store of a program from
// before a store said its rules (dataloss-2), which took these values for secrets.
func (r *rig) updated(values ...took) {
	r.t.Helper()
	r.updatedFrom("", values...)
}

// updatedFrom is updated for a program whose rules have this name.
func (r *rig) updatedFrom(rules string, values ...took) {
	r.t.Helper()
	r.st.SetRules(rules)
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
	// Only its place said that this is a password, and no file has that place
	// any more.
	if got := r.readProj("gone.txt"); strings.Contains(got, gone) {
		t.Errorf("a password whose place is gone: %q", got)
	}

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
	const version = "bridge@6.0.3-bridge.19.tsgo" // t3code: no address
	r := newRig(t, false, map[string]string{"package.json": "npm:" + version + "\n"})
	r.updated(took{value: version, t: marker.Email, o: store.Origin{Source: store.SourceFile, Ref: "package.json", Rule: "email"}})
	if got := r.readProj("package.json"); !strings.Contains(got, version) {
		t.Fatalf("package.json: %q", got)
	}
	alias, ok := standin.For(r.st, marker.FindAll(r.marker(version))[0].ID, marker.Email, version, nil)
	if !ok || alias == version {
		t.Fatalf("stand-in %q, %v", alias, ok)
	}
	r.sandboxWrite("package.json", "other, npm:"+alias+"\n")
	if got := r.readReal("package.json"); got != "other, npm:"+version+"\n" {
		t.Errorf("package.json: %q", got)
	}
}

// The same for an address that stays known, where the sandbox reads it all the
// same: a drawing is numbers.
func TestStandinInADrawingFromBeforeTheUpdate(t *testing.T) {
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

// An address is one by its form, and stays known. What that costs: where the
// words before it say a version, these rules take it for one.
func TestAddressFromBeforeTheUpdate(t *testing.T) {
	const text = "Upgrade to version 10.4.0.7 today.\n"
	r := newRig(t, false, map[string]string{"NEWS": text})
	r.updated(took{value: "10.4.0.7", t: marker.IP, o: store.Origin{Source: store.SourceFile, Ref: "NEWS", Rule: "ipv4"}})
	testkit.Check(t, testkit.FalsePositive, r.readProj("NEWS") == text, "NEWS: %q", r.readProj("NEWS"))
	r.writeReal("hosts.txt", "ping 10.4.0.7 first\n")
	r.sync()
	if got := r.readProj("hosts.txt"); strings.Contains(got, "10.4.0.7") {
		t.Errorf("hosts.txt: %q", got)
	}
}

// The sandbox takes away the line with the password's name, and waits. After the
// next update nothing in the project says any more what the value is, and the
// README has it in clear (review, sandbox.md 6).
func TestLineGoneBeforeTheUpdate(t *testing.T) {
	pass := testkit.Entropy(16, 21)
	for _, tc := range []struct {
		rules    string
		launcher bool // it reads the store before the proxy does
	}{{"", false}, {"others", false}, {"others", true}} {
		r := newRig(t, false, map[string]string{
			".env":      "PORT=80\nDB_PASSWORD=" + pass + "\n",
			"README.md": "Staging answers to " + pass + " for now.\n",
		})
		r.sandboxWrite(".env", "PORT=80\n")
		if got := r.readReal(".env"); got != "PORT=80\n" {
			t.Fatalf(".env: %q", got)
		}
		if tc.launcher {
			r.st.SetRules(tc.rules)
			r.must(r.st.Flush())
			st, err := store.Open(filepath.Join(r.cfg.State, "store.bin"), r.key, "rp-test")
			r.must(err)
			detect.New(st, detect.Config{})
			r.must(st.Flush())
			r.relaunch(nil)
		} else {
			r.updatedFrom(tc.rules)
		}
		for _, when := range []string{"after the update", "a start later"} {
			if got := r.readProj("README.md"); strings.Contains(got, pass) {
				t.Errorf("%+v, %s: %q", tc, when, got)
			}
			// No rule finds it there: the user sees it, and can say it is none.
			evs := r.events(alarm.Notice)
			if len(evs) != 1 || evs[0].MarkerID != marker.FindAll(r.marker(pass))[0].ID || evs[0].OfMarker || !strings.HasSuffix(evs[0].Path, "README.md") {
				t.Errorf("%+v, %s, the user was told: %+v", tc, when, evs)
			}
			r.relaunch(nil)
		}
		if err := r.st.Exempt(marker.FindAll(r.marker(pass))[0].ID); err != nil {
			t.Fatal(err)
		}
		r.sync()
		if got := r.readProj("README.md"); !strings.Contains(got, pass) {
			t.Errorf("the user said it is no secret: %q", got)
		}
		n := len(r.events(alarm.Notice))
		if r.relaunch(nil); len(r.events(alarm.Notice)) != n || !strings.Contains(r.readProj("README.md"), pass) {
			t.Errorf("a start later: %q, told %+v", r.readProj("README.md"), r.events(alarm.Notice)[n:])
		}
	}
}

// A password that a person chose reads as a name. The sandbox writes its marker
// where the code has names, and waits: a name of the code's is no secret for the
// rules after the update either.
func TestPasswordInTheCodeBeforeTheUpdate(t *testing.T) {
	const pass = "sunny_harbor_lane"
	for _, tc := range []struct {
		name, rules string
		gap         testkit.Gap
	}{
		{"a store that says its rules", "others", testkit.Works},
		// The first update of all: no program asked the code before, and what
		// it has by mistake is what the update is for.
		{"a store from before", "", testkit.Leak},
	} {
		r := newRig(t, false, map[string]string{
			"config.js": "const password = \"" + pass + "\"\n",
			"README.md": "Staging answers to " + pass + " for now.\n",
		})
		r.sandboxWrite("config.js", "start("+r.marker(pass)+")\n") // no other file takes it
		if got := r.readReal("config.js"); got != "start("+pass+")\n" {
			t.Fatalf("config.js: %q", got)
		}
		r.updatedFrom(tc.rules)
		testkit.Check(t, tc.gap, !strings.Contains(r.readProj("README.md"), pass), "%s: %q", tc.name, r.readProj("README.md"))
		// Counter-test: a name that the code had all along.
		r = newRig(t, false, map[string]string{"a.js": "start(cf_auth_type)\n", "README.md": "Set `password: cf_auth_type` before you start.\n"}) // esphome
		r.updatedFrom(tc.rules, took{value: "cf_auth_type", t: marker.Token})
		gap := testkit.Works
		if tc.rules != "" {
			gap = testkit.FalsePositive // nothing tells it from the one above
		}
		testkit.Check(t, gap, r.readProj("a.js") == "start(cf_auth_type)\n", "%s, a name: %q", tc.name, r.readProj("a.js"))
	}
}

// What says that a value is a secret can be more than a guess, as a line of
// settings is. One that is a word stays a name in the code all the same (the user's
// decision of 2026-12-25), and is hidden where a rule finds it; what that costs is a
// text that no rule reads. Any other is none of the code's names, also in the first
// update.
func TestPasswordOfASettingInTheCode(t *testing.T) {
	const pass = "sunny_harbor_lane"
	r := newRig(t, false, map[string]string{"a.js": "start(" + pass + ")\n", "README.md": "Staging answers to " + pass + " for now.\n"})
	r.updated(took{value: pass, t: marker.Password, o: store.Origin{Source: store.SourceFile, Ref: "app.yml", Rule: "key-context"}})
	if got := r.readProj("a.js"); got != "start("+pass+")\n" {
		t.Errorf("the code is %q", got)
	}
	got := r.readProj("README.md")
	testkit.Check(t, testkit.Leak, !strings.Contains(got, pass), "README.md: %q", got)

	const other = "session.key4" // no word: it has a digit
	r = newRig(t, false, map[string]string{"a.js": "start(" + other + ")\n", "README.md": "Staging answers to " + other + " for now.\n"})
	r.updated(took{value: other, t: marker.Password, o: store.Origin{Source: store.SourceFile, Ref: "app.yml", Rule: "key-context"}})
	for f, got := range r.files(r.proj) {
		testkit.AssertNoLeak(t, got, f, other)
	}
}

// The user hears of the places that only the rules before hide.
func TestPlacesThatTheRulesHideToo(t *testing.T) {
	const name = "cf_auth_type" // esphome
	hidden := map[string]string{"config.yml": "token: " + name + "\n"}
	r := newRig(t, false, hidden)
	r.updatedFrom("others", took{value: name, t: marker.Token})
	if got := r.readProj("config.yml"); strings.Contains(got, name) {
		t.Fatalf("config.yml: %q", got)
	}
	if evs := r.events(alarm.Notice); len(evs) != 0 {
		t.Errorf("the rules hide it there, and the user was told: %+v", evs)
	}
	r.writeReal("README.md", "It is "+name+" here.\n")
	r.relaunch(nil)
	if evs := r.events(alarm.Notice); len(evs) != 1 || evs[0].Path != "README.md" || !strings.HasPrefix(evs[0].Detail, "places where no rule finds a secret: 1, files: 1") {
		t.Errorf("the user was told: %+v", evs)
	}
}

// A long value is hidden in pieces too. The user hears of the value, with every
// place that one of them hides, and drops them with it. (valkey: a rule before
// took a list over many lines for a password.)
func TestPiecesFromBeforeTheUpdate(t *testing.T) {
	one, two := testkit.Entropy(24, 31), testkit.Entropy(24, 32)
	list := "a: " + one + "\n    b: " + two
	files := map[string]string{
		"a.md": "See " + one + " for the first.\n",
		"b.md": "See " + two + " for the second.\n",
	}
	r := newRig(t, false, files)
	r.updated(took{value: list, t: marker.Password, o: store.Origin{Source: store.SourceFile, Ref: "tests/acl.tcl", Rule: "redis-password"}})
	id := marker.FindAll(r.marker(list))[0].ID
	for _, when := range []string{"after the update", "a start later"} {
		if r.readProj("a.md") == files["a.md"] || r.readProj("b.md") == files["b.md"] {
			t.Fatalf("%s: a piece of what stays known is in clear: %q", when, r.tree(r.proj))
		}
		if evs := r.events(alarm.Notice); len(evs) != 1 || evs[0].MarkerID != id || !strings.HasPrefix(evs[0].Detail, "places where no rule finds a secret: 2, files: 2") {
			t.Errorf("%s, the user was told: %+v", when, evs)
		}
		r.relaunch(nil)
	}
	if err := r.st.Exempt(id); err != nil {
		t.Fatal(err)
	}
	r.sync()
	for f, want := range files {
		if got := r.readProj(f); got != want {
			t.Errorf("%s after the user said it is no secret: %q", f, got)
		}
	}
}

// What hides the most is named first, and the rest is counted.
func TestManyValuesFromBeforeTheUpdate(t *testing.T) {
	var values []took
	files := map[string]string{"ten.txt": ""}
	for i := range maxKeptTold + 3 {
		v := testkit.Entropy(16, uint64(100+i))
		values = append(values, took{value: v, t: marker.Password})
		files[fmt.Sprintf("%02d.txt", i)] = "it was " + v + "\n"
	}
	last := values[len(values)-1].value
	files["ten.txt"] = strings.Repeat("and "+last+"\n", 10)
	r := newRig(t, false, files)
	r.updated(values...)
	evs := r.events(alarm.Notice)
	if len(evs) != maxKeptTold+1 {
		t.Fatalf("%d notices, want %d: %+v", len(evs), maxKeptTold+1, evs)
	}
	if first := evs[0]; first.MarkerID != marker.FindAll(r.marker(last))[0].ID || !strings.HasPrefix(first.Detail, "places where no rule finds a secret: 11, files: 2") {
		t.Errorf("the first one: %+v", first)
	}
	if rest := evs[maxKeptTold]; rest.MarkerID != "" || !strings.HasPrefix(rest.Detail, "3 more values") {
		t.Errorf("the rest: %+v", rest)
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
