package fsproj

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/alarm"
	"redactproxy/internal/detect"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// shownAs is what the sandbox has in file for the one value hidden there.
func (r *rig) shownAs(file string) string {
	r.t.Helper()
	text := r.readProj(file)
	ms := standin.FindAll(r.st, text)
	if len(ms) != 1 {
		r.t.Fatalf("%s as the sandbox sees it: %q", file, text)
	}
	return text[ms[0].Start:ms[0].End]
}

// entry is the store's entry for value.
func (r *rig) entry(value string) store.Entry {
	r.t.Helper()
	e, ok := r.st.Find(value)
	if !ok {
		r.t.Fatalf("%q is not registered", value)
	}
	return e
}

// inClear returns where the sandbox sees value: the files, and what git
// shows of the text line.
func (r *rig) inClear(value, line string) []string {
	r.t.Helper()
	var out []string
	err := filepath.WalkDir(r.proj, func(f string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if b, _ := os.ReadFile(f); strings.Contains(strings.ToLower(filepath.Base(f)+"\n"+string(b)), strings.ToLower(value)) {
				out = append(out, filepath.Base(f)+": "+string(b))
			}
		}
		return err
	})
	if err != nil {
		r.t.Fatal(err)
	}
	if res, err := r.eng.Redact("+"+line+"\n", detect.ProfileDefault, fromGit); err != nil {
		r.t.Fatal(err)
	} else if strings.Contains(res.Text, value) {
		out = append(out, "git: "+res.Text)
	}
	return out
}

// Some values are hidden only where a rule finds them: a plain word, one of
// the list, a short number, four characters that touch others, a name in
// the code. The sandbox has the marker, and can write it where no rule finds
// the value, or take away what the rule went by. The real file gets the
// value, and from then on it is hidden everywhere, in the next run too.
func TestMovedValueStaysHidden(t *testing.T) {
	short := "x7" + "Kq"
	yml := map[string]string{"config.yml": "password: sunshine\n"}
	name := map[string]string{"config.yml": "password: cf_auth_type\n", "a.go": "x = cf_auth_type\n"}
	host := map[string]string{"a.go": "// In UTC, not in time.Local.\nx = time.Local\n"}
	add := func(text string) func(old, mk string) string {
		return func(old, mk string) string { return old + strings.ReplaceAll(text, "MARKER", mk) }
	}
	swap := func(from, to string) func(old, mk string) string {
		return func(old, mk string) string { return strings.Replace(old, from, to, 1) }
	}
	for _, c := range []struct {
		what, value string
		files       map[string]string
		from, to    string // the file with the marker, and the one the sandbox writes
		write       func(old, mk string) string
		line        string // what the real file has then
	}{
		{"on another line", "sunshine", yml, "config.yml", "config.yml", add("note: MARKER\n"), "note: sunshine"},
		{"a word of the list", "postgres", map[string]string{"config.yml": "password: postgres\n"}, "config.yml", "config.yml",
			add("image: MARKER:15\n"), "image: postgres:15"},
		{"a short number", "48213", map[string]string{"config.yml": "password: 48213\n"}, "config.yml", "config.yml",
			add("port: MARKER\n"), "port: 48213"},
		{"a name under a token's key", "admin.auth.components", map[string]string{"config.yml": "api_token: \"admin.auth.components\"\n"},
			"config.yml", "config.yml", add("note: MARKER\n"), "note: admin.auth.components"},
		{"between letters", short, map[string]string{"config.yml": "password: " + short + "\n"}, "config.yml", "config.yml",
			add("note: aMARKERb\n"), "note: a" + short + "b"},
		{"another key", "sunshine", yml, "config.yml", "config.yml", swap("password", "note"), "note: sunshine"},
		{"another key, a line above", "sunshine", map[string]string{"pod.yml": "env:\n  - name: DB_PASSWORD\n    value: sunshine\n"},
			"pod.yml", "pod.yml", swap("DB_PASSWORD", "NOTE"), "    value: sunshine"},
		{"another key in JSON", "sunshine", map[string]string{"a.json": "{\"password\": \"sunshine\", \"n\": 1}\n"},
			"a.json", "a.json", swap("password", "note"), `{"note": "sunshine", "n": 1}`},
		{"a key itself in JSON", "sunshine", map[string]string{"a.json": "{\"password\": \"sunshine\"}\n"},
			"a.json", "a.json", func(old, mk string) string { return `{"password": "` + mk + `", "` + mk + "\": 1}\n" }, `"sunshine": 1`},
		{"in code, without its quotes", "sunshine", map[string]string{"a.go": "x := T{\"password\": \"sunshine\"}\n"}, "a.go", "a.go",
			add("y = MARKER\n"), "y = sunshine"},
		{"in code, behind the key", "sunshine", map[string]string{"a.go": "x := T{\"password\": \"sunshine\"}\n"}, "a.go", "a.go",
			add("z(password: MARKER)\n"), "z(password: sunshine)"},

		{"a name in the code, on another line", "cf_auth_type", name, "config.yml", "config.yml", add("note: MARKER\n"), "note: cf_auth_type"},
		{"a name in the code, another key", "cf_auth_type", name, "config.yml", "config.yml", swap("password", "note"), "note: cf_auth_type"},
		{"a name in the code, between letters", "cf_auth_type", name, "config.yml", "config.yml", add("note: aMARKERb\n"), "note: acf_auth_typeb"},
		{"a host's name, in code", "time.Local", host, "a.go", "a.go", add("y = MARKER\n"), "y = time.Local"},
		{"a host's name, in a new file", "time.Local", host, "a.go", "b.go", add("y = MARKER\n"), "y = time.Local"},
		{"a host's name, in capitals", "time.Local", host, "a.go", "b.go",
			func(_, mk string) string { return "y = " + strings.ToUpper(mk) + "\n" }, "y = time.Local"},
	} {
		t.Run(c.what, func(t *testing.T) {
			r := newRig(t, false, c.files)
			mk, id := r.shownAs(c.from), r.entry(c.value).ID
			old := ""
			if c.from == c.to {
				old = r.readProj(c.to)
			}
			r.sandboxWrite(c.to, c.write(old, mk))
			if got := r.readReal(c.to); !strings.Contains(got, c.line) {
				t.Fatalf("on the real disk: %q", got)
			}
			if es := r.bus.Recent(0); len(es) != 1 || es[0].Severity != alarm.Notice || es[0].MarkerID != id || es[0].OfMarker || es[0].Path != c.to {
				t.Errorf("events: %+v", es)
			}
			for _, when := range []string{"in the same run", "in the next one", "in the one after"} {
				r.sync()
				if got := r.inClear(c.value, c.line); got != nil {
					t.Errorf("%s the sandbox sees it: %q", when, got)
				}
				r.relaunch(nil)
			}
		})
	}
}

// An address is none in a drawing, where the sandbox can write its stand-in
// or its marker: from such a write on it is hidden in drawings too, however
// the file says that it has one. The real file has the address. So it is with
// a drawing that comes from git's output, where an address is always hidden.
func TestAddressMovedIntoADrawing(t *testing.T) {
	const v = "23.94.71.18"
	for _, c := range []struct{ name, file, write, line string }{
		{"a path", "a.svg", `<path d="M1 2.STANDIN.5z"/>`, `<path d="M1 2.` + v + `.5z"/>`},
		{"a path, by the marker", "a.svg", `<path d="M1 2 MARKERz"/>`, `<path d="M1 2 ` + v + `z"/>`},
		{"nothing but the address", "a.html", `<b d="MSTANDIN"></b>`, `<b d="M` + v + `"></b>`},
		{"points", "a.html", `<polygon points="STANDIN 1,2"/>`, `<polygon points="` + v + ` 1,2"/>`},
		{"beside the address in a text", "a.html", "<b>STANDIN</b>\n<path d=\"M1 STANDIN\"/>", `<path d="M1 ` + v + `"/>`},
		{"JSON", "a.json", `{"a": "<path d=\"M1 STANDIN\"/>"}`, `{"a": "<path d=\"M1 ` + v + `\"/>"}`},
		{"JSON, its quotes as other escapes", "a.json", `{"a": "<path d=\u0022M1 MARKER\u0022/>"}`, `{"a": "<path d=\u0022M1 ` + v + `\u0022/>"}`},
		{"JSON in JSON", "a.json", `{"a": "{\"b\": \"\\u0064='M1 STANDIN'\"}"}`, `{"a": "{\"b\": \"\\u0064='M1 ` + v + `'\"}"}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			icon := `<path d="M3 4.` + v + `.5z"/>` + "\n"
			r := newRig(t, false, map[string]string{"hosts.txt": "at " + v + "\n", "icon.svg": icon})
			if got := r.readProj("icon.svg"); got != icon {
				t.Fatalf("the icon, as the sandbox sees it: %q", got)
			}
			put := strings.NewReplacer("STANDIN", r.shownAs("hosts.txt"), "MARKER", r.entry(v).Marker())
			r.sandboxWrite(c.file, put.Replace(c.write)+"\n")
			if got := r.readReal(c.file); !strings.Contains(got, c.line) {
				t.Fatalf("on the real disk: %q", got)
			}
			if es := r.bus.Recent(0); len(es) != 1 || es[0].Severity != alarm.Notice || es[0].MarkerID != r.entry(v).ID || es[0].Path != c.file {
				t.Errorf("events: %+v", es)
			}
			for _, when := range []string{"in the same run", "in the next one", "in the one after"} {
				r.sync()
				if got := r.inClear(v, c.line); got != nil {
					t.Errorf("%s the sandbox sees it: %q", when, got)
				}
				r.relaunch(nil)
			}
			r.sandboxWrite("icon.svg", strings.Replace(r.readProj("icon.svg"), "/>", " />", 1))
			if got, want := r.readReal("icon.svg"), strings.Replace(icon, "/>", " />", 1); got != want {
				t.Errorf("the icon on the real disk: %q, want %q", got, want)
			}
		})
	}
}

// Next to its other places an address stays as it is hidden: nothing changes
// for the drawings of the project, and nobody is told.
func TestAddressBesideADrawing(t *testing.T) {
	const v = "23.94.71.18"
	icon := `<path d="M3 4.` + v + `.5z"/>` + "\n"
	r := newRig(t, false, map[string]string{"hosts.txt": "at " + v + "\n", "icon.svg": icon, "a.json": `{"a": "<path d=\"M1 2z\"/>"}`})
	mk := r.shownAs("hosts.txt")
	r.sandboxWrite("icon.svg", "<b>"+mk+".443</b>\n"+icon)
	r.sandboxWrite("a.json", `{"a": "<path d=\"M1 2z\"/>", "b": "`+mk+`"}`)
	for range 2 {
		if got, want := r.readReal("icon.svg")+r.readReal("a.json"), "<b>"+v+".443</b>\n"+icon+`{"a": "<path d=\"M1 2z\"/>", "b": "`+v+`"}`; got != want {
			t.Errorf("on the real disk: %q", got)
		}
		if got, want := r.readProj("icon.svg"), "<b>"+mk+".443</b>\n"+icon; got != want {
			t.Errorf("the sandbox sees %q, want %q", got, want)
		}
		if es := r.bus.Recent(0); len(es) != 0 || r.entry(v).Everywhere != 0 {
			t.Errorf("events: %+v; %+v", es, r.entry(v))
		}
		r.relaunch(nil)
	}
}

// A line that the sandbox changes is looked at alone. Where the tag of points
// began on a line before, they are not known for a drawing, and the user is told
// of an address in clear. The real file has the numbers all the same.
func TestPointsOnALineOfTheirOwn(t *testing.T) {
	icon := "<polygon\n\tpoints=\"1 23.94.71.18\"\n/>\n"
	r := newRig(t, false, map[string]string{"hosts.txt": "at 23.94.71.18\n", "icon.svg": icon})
	if got := r.readProj("icon.svg"); got != icon {
		t.Fatalf("the sandbox sees %q", got)
	}
	r.sandboxWrite("icon.svg", strings.Replace(icon, `"1 `, `"2 `, 1))
	if got := r.readReal("icon.svg"); got != strings.Replace(icon, `"1 `, `"2 `, 1) {
		t.Errorf("on the real disk: %q", got)
	}
	testkit.Check(t, testkit.FalsePositive, len(r.bus.Recent(0)) == 0, "events: %+v", r.bus.Recent(0))
}

// What the sandbox writes with a drawing in it goes to the real disk as it is,
// whether an address with the same digits is known before or becomes known
// after it.
func TestDrawingTheSandboxWrites(t *testing.T) {
	const v = "23.94.71.18"
	r := newRig(t, false, map[string]string{"a.txt": "a\n"})
	icon := `<path d="M3 4.` + v + `.5z"/>` + "\n"
	r.sandboxWrite("before.svg", icon)
	r.writeReal("hosts.txt", "at "+v+"\n")
	r.sync()
	r.entry(v)
	r.sandboxWrite("after.svg", icon)
	binary := "\x00\x01" + icon + "\xff"
	r.sandboxWrite("app.wasm", binary)
	if got := r.readReal("before.svg") + r.readReal("after.svg") + r.readReal("app.wasm"); got != icon+icon+binary {
		t.Errorf("on the real disk: %q", got)
	}
	if got := r.readProj("before.svg") + r.readProj("after.svg"); got != icon+icon {
		t.Errorf("the sandbox sees %q", got)
	}
	if es := r.bus.Recent(0); len(es) != 0 {
		t.Errorf("events: %+v", es)
	}
	// Bytes that are no text are not looked at so closely (detect.ScanKnown):
	// from the next run on the sandbox doesn't have the file.
	r.relaunch(nil)
	testkit.Check(t, testkit.FalsePositive, r.p.Withheld["app.wasm"] == "", "app.wasm: %s", r.p.Withheld["app.wasm"])
}

// Under a key that says version an address is shown (detect's versions), also
// when it is the sandbox that wrote its stand-in there.
func TestAddressMovedToAVersion(t *testing.T) {
	r := newRig(t, false, map[string]string{"hosts.txt": "at 23.94.71.18\n"})
	r.sandboxWrite("a.yml", "version: "+r.shownAs("hosts.txt")+"\n")
	r.relaunch(nil)
	got := r.readProj("a.yml")
	testkit.Check(t, testkit.Leak, !strings.Contains(got, "23.94.71.18"), "%q", got)
}

// A rule finds the value where the sandbox put it: nothing changes for the
// word anywhere else, and nobody is told.
func TestValueMovedWithItsKeyStaysInPlace(t *testing.T) {
	for _, c := range []struct {
		what, value, file, text string
		write                   func(old string) string
	}{
		{"indented", "sunshine", "config.yml", "password: sunshine\n", func(old string) string { return "db:\n  " + old }},
		{"twice", "sunshine", "config.yml", "password: sunshine\n", func(old string) string { return old + "db_" + old }},
		{"a line next to it", "postgres", "config.yml", "password: postgres\n", func(old string) string { return "port: 5432\n" + old + "a: 1\n" }},
		{"a pair", "sunshine", "pod.yml", "  - name: DB_PASSWORD\n    value: sunshine\n", func(old string) string { return "env:\n" + strings.ReplaceAll(old, "  - ", "    - ") }},
		{"JSON", "48213", "a.json", "{\"password\": \"48213\"}\n", func(old string) string { return "{\"a\": 1,\n\"db\":" + old + "}" }},
		{"a string in code", "sunshine", "a.go", "x := T{\"password\": \"sunshine\"}\n", func(old string) string { return old + "y" + old[1:] }},
		{"a comment", "time.Local", "a.go", "// In UTC, not in time.Local.\nx = time.Local\n", func(old string) string { return "\n" + old }},
		{"taken out", "sunshine", "config.yml", "password: sunshine\n", func(string) string { return "a: 1\n" }},
	} {
		t.Run(c.what, func(t *testing.T) {
			other := "y = " + c.value + "\n"
			r := newRig(t, false, map[string]string{c.file: c.text, "z.go": other})
			r.sandboxWrite(c.file, c.write(r.readProj(c.file)))
			for range 2 {
				r.learns(fromGit, "")
				if got := r.readProj(c.file); strings.Contains(strings.ReplaceAll(got, "x = "+c.value, ""), c.value) {
					t.Errorf("the sandbox sees it: %q", got)
				}
				if got := r.readProj("z.go"); got != other {
					t.Errorf("elsewhere: %q", got)
				}
				if es := r.bus.Recent(0); len(es) != 0 {
					t.Errorf("events: %+v", es)
				}
				r.relaunch(nil)
			}
		})
	}
}

// A longer value that holds the value, known only since the file was
// projected, hides it where its marker stands: nothing was moved. So it was
// in authelia/authelia's validator/access_control.go.
func TestLongerValueHoldsIt(t *testing.T) {
	short := "x7" + "Kq"
	longer := testkit.Entropy(9, 9351) + "-" + short + "-" + testkit.Entropy(9, 9352)
	r := newRig(t, false, map[string]string{"a.yml": "password: " + short + "\n", "c.yml": "password: " + longer + "\n",
		"b.txt": "It is " + longer + " now.\npassword: " + short + "\n", "d.txt": "It is " + longer + " now.\n"})
	if got := r.readProj("b.txt") + r.readProj("d.txt"); strings.Contains(got, short) {
		t.Fatalf("b.txt as the sandbox sees it: %q", got)
	}
	r.sandboxWrite("b.txt", r.readProj("b.txt")+"a: 1\n")
	if es := r.bus.Recent(0); len(es) != 0 || r.entry(short).Everywhere != 0 {
		t.Errorf("events: %+v; %+v", es, r.entry(short))
	}
	// Its marker next to the longer one's is one more that has to be hidden.
	r.sandboxWrite("b.txt", r.readProj("b.txt")+"n: a"+r.shownAs("a.yml")+"b\n")
	if got := r.readReal("b.txt"); !strings.Contains(got, longer) || !strings.Contains(got, "n: a"+short+"b\n") {
		t.Fatalf("b.txt on the real disk: %q", got)
	}
	r.relaunch(nil)
	if got := r.inClear(short, "n: a"+short+"b"); got != nil {
		t.Errorf("the sandbox sees it: %q", got)
	}
	// A file with the longer one alone doesn't hold this one, at whatever
	// launch: its marker stays there as the sandbox wrote it.
	old := r.readReal("d.txt")
	r.sandboxWrite("d.txt", r.readProj("d.txt")+"n: "+r.shownAs("a.yml")+"\n")
	if got := r.readReal("d.txt"); got != old+"n: "+r.shownAs("a.yml")+"\n" {
		t.Errorf("d.txt on the real disk: %q", got)
	}
}

// What the proxy doesn't read as a marker, and a credential's marker in a
// file without the value, stay as the sandbox wrote them.
func TestMarkerThatStaysText(t *testing.T) {
	for _, c := range []struct {
		what, to string
		write    func(old, mk string) string
	}{
		{"base64", "config.yml", func(old, mk string) string {
			return old + "note: " + base64.StdEncoding.EncodeToString([]byte(mk)) + "\n"
		}},
		{"capitals", "config.yml", func(old, mk string) string { return old + "note: " + strings.ToUpper(mk) + "\n" }},
		{"a new file", "b.go", func(_, mk string) string { return "y = " + mk + "\n" }},
	} {
		r := newRig(t, false, map[string]string{"config.yml": "password: sunshine\n"})
		r.sandboxWrite(c.to, c.write(r.readProj("config.yml"), r.shownAs("config.yml")))
		for range 2 {
			if got := r.readReal(c.to); strings.Count(got, "sunshine") != strings.Count(got, "password: sunshine") {
				t.Errorf("%s: on the real disk: %q", c.what, got)
			}
			if got := r.inClear("sunshine", ""); got != nil {
				t.Errorf("%s: the sandbox sees it: %q", c.what, got)
			}
			if detect.Matched(r.entry("sunshine")) {
				t.Errorf("%s: matched everywhere", c.what)
			}
			r.relaunch(nil)
		}
	}
}

// A file under another name is read by other rules: what is a password in
// config.yml is code in config.go. The sandbox can rename a file itself, or
// have git do it, which gives the real file the name.
func TestRenamedFileStaysHidden(t *testing.T) {
	for _, value := range []string{"sunshine", "postgres", "48213", "cf_auth_type"} {
		for _, by := range []string{"git", "the sandbox"} {
			r := newRig(t, false, map[string]string{"config.yml": "password: " + value + "\n", "a.go": "x = cf_auth_type\n"})
			from, to := "config.yml", "b/config.go"
			dir := r.proj
			if by == "git" {
				dir = r.real
			}
			if err := os.MkdirAll(filepath.Join(dir, "b"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(filepath.Join(dir, from), filepath.Join(dir, to)); err != nil {
				t.Fatal(err)
			}
			for _, when := range []string{"in the same run", "in the next one"} {
				r.sync()
				if got := r.readProj(to); !strings.HasPrefix(got, "password: ") || strings.Contains(got, value) {
					t.Errorf("%s renamed by %s, %s: %q", value, by, when, got)
				}
				r.relaunch(nil)
			}
		}
	}
}

// A name of the code's in a file's name: the sandbox doesn't see there what
// its marker stands for.
func TestMarkerInFileName(t *testing.T) {
	r := newRig(t, false, map[string]string{"a.go": "// In UTC, not in time.Local.\nx = time.Local\n"})
	name := "of-" + r.shownAs("a.go") + "-1.txt"
	r.sandboxWrite(name, "hello\n")
	for range 2 {
		fs, err := os.ReadDir(r.proj)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range fs {
			if strings.Contains(f.Name(), "time.Local") {
				t.Errorf("the sandbox sees the file %q", f.Name())
			}
		}
		r.relaunch(nil)
	}
}

// With a digit before it an address can read as one that is no secret, and
// such a one stays as it is in a file of the project's. Where the sandbox puts
// the digit before the marker, or a size behind it, it would see the address:
// it is hidden there and everywhere else from then on, and a file's name with
// it stays in the sandbox.
func TestAddressPutIntoAnOpenOne(t *testing.T) {
	for addr, c := range map[string][2]string{
		"98.51.100.7": {"1", ""},  // an example's: 198.51.100.7
		"27.34.12.9":  {"1", ""},  // the machine's own
		"24.5.6.7":    {"2", ""},  // multicast
		"64.0.0.0":    {"", "/2"}, // a quarter of the Internet
	} {
		open := c[0] + addr + c[1]
		t.Run(open, func(t *testing.T) {
			r := newRig(t, false, map[string]string{"hosts.txt": "host: " + addr + "\n", "docs.md": "See " + open + ".\n"})
			if got := r.readProj("docs.md"); got != "See "+open+".\n" {
				t.Errorf("the project's own file: %q", got)
			}
			seen, mk := strings.TrimSpace(strings.TrimPrefix(r.readProj("hosts.txt"), "host: ")), r.entry(addr).Marker()
			r.sandboxWrite("old-"+seen+".txt", "x\n")
			if _, err := os.Stat(filepath.Join(r.real, "old-"+addr+".txt")); err != nil {
				t.Errorf("a file with the address in its name: %v", err)
			}
			if c[1] == "" { // no size: a name has no slash
				r.sandboxWrite("new-"+c[0]+mk+".txt", "x\n")
				if _, err := os.Lstat(filepath.Join(r.real, "new-"+open+".txt")); err != nil {
					t.Errorf("a file with the open address in its name: %v", err)
				}
			}
			r.sandboxWrite("a.txt", "x: "+c[0]+mk+c[1]+"\n")
			if got := r.readReal("a.txt"); got != "x: "+open+"\n" {
				t.Fatalf("on the real disk: %q", got)
			}
			for range 2 {
				if got := r.readProj("a.txt"); strings.Contains(got, addr) {
					t.Errorf("the sandbox sees %q", got)
				}
				if in, _ := filepath.Glob(filepath.Join(r.proj, "*"+addr+"*")); len(in) > 0 {
					t.Errorf("the sandbox sees the files %q", in)
				}
				r.relaunch(nil)
			}
		})
	}
}

// An address is put back in a file's name, also inside a longer number and
// where a name looks like a drawing, and is hidden there again.
func TestAddressInFileName(t *testing.T) {
	const v = "10.4.8.15"
	r := newRig(t, false, map[string]string{"hosts/" + v + ".yml": "host: " + v + "\n"})
	names := func(root string) []string {
		fs, err := os.ReadDir(filepath.Join(root, "hosts"))
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, f := range fs {
			out = append(out, f.Name())
		}
		return out
	}
	seen, mk := names(r.proj)[0], r.entry(v).Marker()
	if seen == v+".yml" {
		t.Fatalf("the sandbox sees %q", seen)
	}
	standin := strings.TrimSuffix(seen, ".yml")
	for _, f := range []string{"old-" + seen, "3." + standin + ".443.log", mk + "2.yml", `d="M` + standin + `"`} {
		r.sandboxWrite("hosts/"+f, "a\n")
	}
	if got, want := names(r.real), []string{v + ".yml", v + "2.yml", "3." + v + ".443.log", `d="M` + v + `"`, "old-" + v + ".yml"}; !slices.Equal(got, want) {
		t.Errorf("on the real disk: %q, want %q", got, want)
	}
	for range 2 {
		for _, n := range names(r.proj) {
			if strings.Contains(n, v) {
				t.Errorf("the sandbox sees the file %q", n)
			}
		}
		r.relaunch(nil)
	}
}

// A word that was moved is hidden as a word. The sandbox copies a test's
// password to another test, and "latest" and "testify" stay readable. One that
// it puts between two letters after that is hidden there as well.
func TestMovedWordLeavesLongerWords(t *testing.T) {
	r := newRig(t, false, map[string]string{"config.yml": "password: test\n", "readme.txt": "The latest test, with testify.\n"})
	mk := r.shownAs("config.yml")
	r.sandboxWrite("config.yml", r.readProj("config.yml")+"note: "+mk+"\n")
	for range 2 {
		if got, want := r.readProj("readme.txt"), "The latest "+mk+", with testify.\n"; got != want {
			t.Errorf("readme.txt as the sandbox sees it: %q, want %q", got, want)
		}
		r.relaunch(nil)
	}
	r.sandboxWrite("config.yml", r.readProj("config.yml")+"id: a"+mk+"b\n")
	if got := r.readReal("config.yml"); !strings.Contains(got, "id: atestb\n") {
		t.Fatalf("on the real disk: %q", got)
	}
	for range 2 {
		if got := r.readProj("config.yml"); strings.Contains(got, "test") {
			t.Errorf("config.yml as the sandbox sees it: %q", got)
		}
		r.relaunch(nil)
	}
}

// The user says the value is no secret: it is in clear where it stands, and
// stays so.
func TestMovedValueExempted(t *testing.T) {
	r := newRig(t, false, map[string]string{"config.yml": "password: postgres\n", "readme.txt": "postgres 15\n"})
	r.sandboxWrite("config.yml", r.readProj("config.yml")+"image: "+r.shownAs("config.yml")+"\n")
	if got := r.readProj("readme.txt"); strings.Contains(got, "postgres") {
		t.Fatalf("readme.txt as the sandbox sees it: %q", got)
	}
	if err := r.st.Exempt(r.bus.Recent(0)[0].MarkerID); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		r.sync()
		for _, f := range []string{"config.yml", "readme.txt"} {
			if got := r.readProj(f); got != r.readReal(f) {
				t.Errorf("%s as the sandbox sees it: %q", f, got)
			}
		}
		r.relaunch(nil)
	}
}

// showing tells which values are hidden less often than their marker was put
// in. With so many that each can't be looked for in each other, one inside a
// longer one that is hidden counts as showing: too much is hidden then, never
// too little.
func TestShowing(t *testing.T) {
	for name, c := range map[string]struct {
		hidden, put, want string
		many              string // what thousands of moved values change
	}{
		"as often":                       {"aa bb", "bb aa", "", ""},
		"more often":                     {"aa aa bb", "aa bb", "", ""},
		"once less":                      {"aa bb", "aa aa bb", "aa", "aa"},
		"nowhere":                        {"", "aa bb", "aa bb", "aa bb"},
		"in a longer one":                {"xaax bb", "aa bb", "", "aa"},
		"twice in a longer one":          {"aa-aa", "aa aa", "", "aa"},
		"in a longer one, and elsewhere": {"xaax", "aa aa", "aa", "aa"},
		"in a longer one that shows":     {"", "xaax", "aa xaax", "xaax"},
		"beside a longer one that is hidden as often": {"xaax", "xaax aa", "aa", "aa"},
	} {
		entries := map[string]store.Entry{}
		for _, v := range []string{"aa", "bb", "xaax"} {
			entries[v] = store.Entry{ID: v, Value: v}
		}
		check := func(hidden, put []string, want string) {
			t.Helper()
			ids := slices.DeleteFunc(showing(entries, hidden, put), func(id string) bool { return strings.HasPrefix(id, "moved") })
			slices.Sort(ids)
			if got := strings.Join(ids, " "); got != want {
				t.Errorf("%s, with %d values put in: %q show, want %q", name, len(put), got, want)
			}
		}
		check(strings.Fields(c.hidden), strings.Fields(c.put), c.want)
		var moved []string
		for i := range 1000 {
			v := fmt.Sprintf("moved%04d", i)
			moved = append(moved, v)
			entries[v] = store.Entry{ID: v, Value: v}
		}
		check(strings.Fields(c.hidden), append(moved, strings.Fields(c.put)...), c.many)
	}
}
