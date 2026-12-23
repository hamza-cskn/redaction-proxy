package fsproj

import (
	"context"
	"encoding/base64"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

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
// shows of a line of file.
func (r *rig) inClear(value, file, line string) []string {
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
	if got := r.gitShows(file, line); strings.Contains(got, value) {
		out = append(out, "git: "+got)
	}
	return out
}

// Some values are hidden only where a rule finds them: a plain word, one of
// the list, a short number, four characters that touch others, a name in
// the code. The sandbox has the marker, and can write it where no rule finds
// the value, or take away what the rule went by. The real file gets the
// value, and from then on it is hidden there, in the next run too.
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
			r.stays("moved", r.sees())
			if got := r.gitShows(c.to, c.line); strings.Contains(got, c.value) {
				t.Errorf("git shows %q", got)
			}
			if len(standin.FindAll(r.st, r.readProj(c.to))) == 0 {
				t.Errorf("the sandbox sees %q", r.readProj(c.to))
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
				if got := r.inClear(v, c.file, c.line); got != nil {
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

// Under a key that says version an address is none (detect's versions), but not
// where the sandbox wrote its stand-in. The user's own version stays one until
// then. (TestDoors has all such places.)
func TestAddressMovedToAVersion(t *testing.T) {
	const v, own = "23.94.71.18", "version: 23.94.71.18\n"
	r := newRig(t, false, map[string]string{"hosts.txt": "at " + v + "\n", "own.yml": own})
	if got := r.readProj("own.yml"); got != own {
		t.Errorf("the user's version: %q", got)
	}
	r.sandboxWrite("a.yml", "version: "+r.shownAs("hosts.txt")+"\n")
	if got := r.readReal("a.yml"); got != own {
		t.Errorf("on the real disk: %q", got)
	}
	if es := r.bus.Recent(0); len(es) != 1 || es[0].Severity != alarm.Notice || es[0].OfMarker {
		t.Errorf("events: %+v", es)
	}
	for range 2 {
		if got := r.inClear(v, "a.yml", own); len(got) != 0 {
			t.Errorf("the sandbox sees it: %q", got)
		}
		r.relaunch(nil)
	}
	if err := r.st.Exempt(r.entry(v).ID); err != nil { // "fp" takes it back
		t.Fatal(err)
	}
	r.sync()
	if got := r.readProj("own.yml"); got != own {
		t.Errorf("after fp: %q", got)
	}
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
	if got := r.inClear(short, "b.txt", "n: a"+short+"b"); got != nil {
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
			if got := r.inClear("sunshine", c.to, ""); got != nil {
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

// A directory gets another name, with files of the same size, some with the
// same content: generated ones, empty ones. Each is read once and looked up by
// what is in it, not compared with every file that is gone.
func TestRenamedDirectoryIsReadOnce(t *testing.T) {
	did := func(n int) uint64 {
		files := map[string]string{}
		for i := range n {
			files[fmt.Sprintf("a/%05d.yml", i)] = fmt.Sprintf("password: %05d\n", 40000+i/2*2)
			files[fmt.Sprintf("a/%05d.txt", i)] = fmt.Sprintf("file %05d\n", i)
			files[fmt.Sprintf("a/%05d/__init__.py", i)] = ""
		}
		r := newRig(t, false, files)
		r.move(r.real, "a", "b")
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		r.sync()
		runtime.ReadMemStats(&after)
		for _, i := range []int{0, 1, n - 1} {
			if got := r.readProj(fmt.Sprintf("b/%05d.yml", i)); !strings.HasPrefix(got, "password: __redacted_") {
				t.Errorf("file %d of %d: %q", i, n, got)
			}
		}
		return after.Mallocs - before.Mallocs
	}
	few, many := did(100), did(400)
	if t.Logf("%d and %d allocations", few, many); many > 6*few {
		t.Errorf("four times the files take %.1f times the work", float64(many)/float64(few))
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
// password to another test, and "latest" and "testify" stay readable in a line
// that is new in this file. One that it puts between two letters after that is
// hidden there as well, and still not in other words.
func TestMovedWordLeavesLongerWords(t *testing.T) {
	r := newRig(t, false, map[string]string{"config.yml": "password: test\n"})
	mk := r.shownAs("config.yml")
	want := "password: " + mk + "\nnote: " + mk + "\n"
	r.sandboxWrite("config.yml", want)
	for i, more := range []string{"", "id: a" + mk + "b\n", "ids: a" + mk + "b\n"} {
		if i == 1 {
			r.sandboxWrite("config.yml", r.readProj("config.yml")+more)
		} else if i == 2 { // the user changes the line
			r.writeReal("config.yml", strings.Replace(r.readReal("config.yml"), "id: ", "ids: ", 1))
			want = strings.Replace(want, "id: ", "ids: ", 1)
			more = ""
		}
		words := fmt.Sprintf("The latest one, number %d, with testify.\n", i)
		r.sync()
		r.writeReal("config.yml", r.readReal("config.yml")+words)
		want += more + words
		r.stays(words, map[string]string{"config.yml": want})
	}
	if got := r.readReal("config.yml"); !strings.Contains(got, "ids: atestb\n") {
		t.Fatalf("on the real disk: %q", got)
	}
}

// The user says the value is no secret: it is in clear where it stands, and
// stays so.
func TestMovedValueExempted(t *testing.T) {
	r := newRig(t, false, map[string]string{"config.yml": "password: postgres\n", "readme.txt": "postgres 15\n"})
	r.sandboxWrite("config.yml", r.readProj("config.yml")+"image: "+r.shownAs("config.yml")+"\n")
	r.relaunch(nil)
	if got := r.readProj("config.yml"); strings.Contains(got, "postgres") {
		t.Fatalf("config.yml as the sandbox sees it: %q", got)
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
		if got := r.gitShows("config.yml", "image: postgres"); got != "+image: postgres\n" {
			t.Errorf("git shows %q", got)
		}
		r.relaunch(nil)
	}
}

// onLine is a log that calls f for each line.
type onLine struct {
	slog.Handler
	f func(line string)
}

func (l onLine) Enabled(context.Context, slog.Level) bool { return true }

func (l onLine) Handle(_ context.Context, r slog.Record) error {
	line := r.Message
	r.Attrs(func(a slog.Attr) bool {
		line += " " + a.String()
		return true
	})
	l.f(line)
	return nil
}

// The guard reads a large file for a while. What the user saves meanwhile is
// not written over: the next pass sees what both sides did, and sets the
// sandbox's version aside.
func TestSaveWhileTheGuardReads(t *testing.T) {
	r := newRig(t, false, map[string]string{"config.yml": "password: sunshine\nline: old\n"})
	saves := 0
	r.p.cfg.Alarms = alarm.New(alarm.Config{Log: slog.New(onLine{slog.DiscardHandler, func(line string) {
		if strings.Contains(line, "where no rule would hide its value") {
			saves++
			r.writeReal("config.yml", "password: sunshine\nline: old\nthe user's: 1\n")
		}
	}})})
	r.sandboxWrite("config.yml", "note: "+r.shownAs("config.yml")+"\n"+r.readProj("config.yml"))
	r.sync()
	if got, want := r.readReal("config.yml"), "password: sunshine\nline: old\nthe user's: 1\n"; got != want || saves != 1 {
		t.Errorf("%d saves, and the file has %q, not %q", saves, got, want)
	}
	if kept, _ := filepath.Glob(filepath.Join(r.cfg.State, "conflicts", "*")); len(kept) != 1 {
		t.Errorf("the sandbox's version: %q", kept)
	}
}

// Where a value is moves with what stands in front of it: the text behind a
// cut, and a marker that is taken back.
func TestPositionsOfValues(t *testing.T) {
	at := func(text string, ids ...string) (vals []value) {
		for _, id := range ids {
			i := strings.Index(text, id)
			vals = append(vals, value{i, i + len(id), id, "<marker of " + id + ">"})
		}
		return vals
	}
	const one, two, other = "__redacted_cut__000000000001__", "__redacted_cut__000000000002__", "__redacted_cut__000000000003__"
	e := &entry{cuts: map[string]string{one: strings.Repeat("a long text ", 5), two: "x"}}
	line := "k1 " + one + " k2 " + two + " k3 " + other + " k4 " + one + "\n"
	got, vals, own := e.fill(line, at(line, "k1", "k2", "k3", "k4"))
	if want := strings.NewReplacer(one, e.cuts[one], two, e.cuts[two]).Replace(line); got != want || own || !slices.Equal(vals, at(want, "k1", "k2", "k3", "k4")) {
		t.Errorf("filled: %q %+v", got, vals)
	}

	const text = "k1 a k2\nk3 k4\nk5\n"
	all := at(text, "k1", "k2", "k3", "k4", "k5")
	for n := range 1 << len(all) { // each choice of them
		m := &merged{real: text, ends: []int{8, 14, 17}, vals: slices.Clone(all)}
		want := text
		var back []value
		var left []string
		for i, v := range all {
			if n>>i&1 == 0 {
				left = append(left, v.id)
				continue
			}
			back = append(back, v)
			want = strings.Replace(want, v.id, "<marker of K"+v.id[1:]+">", 1)
		}
		m.takeBack(back)
		var ends []int
		for i, c := range want {
			if c == '\n' {
				ends = append(ends, i+1)
			}
		}
		if m.real = strings.ReplaceAll(m.real, "<marker of k", "<marker of K"); m.real != want || !slices.Equal(m.ends, ends) || !slices.Equal(m.vals, at(want, left...)) {
			t.Errorf("%05b: %q %v %+v, not %q", n, m.real, m.ends, m.vals, want)
		}
	}
}

// A value is hidden where it stands or not at all: the same one hidden next to
// it, as often as it was put in, says nothing, and a longer one hides it.
func TestHides(t *testing.T) {
	// hidden has the number of the part that hides each byte of the text, want
	// a + for each aa that is hidden and a - for one that shows.
	for _, c := range []struct{ name, text, hidden, want string }{
		{"each one", "aa bb aa", "11 22 33", "++"},
		{"one of two", "aa bb aa", "11 22   ", "+-"},
		{"the other one", "aa bb aa", "   22 33", "-+"},
		{"none", "aa bb aa", "        ", "--"},
		{"in a longer one", "xaax bb", "1111 22", "+"},
		{"twice in a longer one", "aa-aa", "11111", "++"},
		{"in a longer one, and beside it", "xaax aa", "1111   ", "+-"},
		{"beside a longer one that shows", "xaax aa", "     11", "-+"},
		{"its first half", "aa", "1 ", "-"},
		{"its second half", "aa", " 1", "-"},
		{"by two that meet in it", "xaax", "1122", "+"},
		{"in no text", "bb", "11", ""},
	} {
		var hidden [][2]int
		for i := 0; i < len(c.hidden); i++ {
			if n := len(hidden); c.hidden[i] == ' ' {
				continue
			} else if i > 0 && c.hidden[i] == c.hidden[i-1] {
				hidden[n-1][1]++
			} else {
				hidden = append(hidden, [2]int{i, i + 1})
			}
		}
		got := ""
		for at := 0; ; at += 2 {
			i := strings.Index(c.text[at:], "aa")
			if i < 0 {
				break
			}
			if at += i; hides(hidden, at, at+2) {
				got += "+"
			} else {
				got += "-"
			}
		}
		if got != c.want {
			t.Errorf("%s: %q with %v hidden: %s", c.name, c.text, hidden, got)
		}
	}
}

// Two texts behind cuts and a value of three characters in a line: its marker
// stays, in its own place.
func TestShortValueBehindCuts(t *testing.T) {
	home := "a: {password: redacted_cut1x, token: redacted_cut22x} # c\nurl: postgres://app:pw1@db.example.com/x\n"
	r := newRig(t, false, map[string]string{"config.yml": home})
	sees := r.readProj("config.yml")
	if strings.Count(sees, "__redacted_cut__") != 2 || strings.Contains(sees, "pw1") {
		t.Fatalf("before: %q", sees)
	}
	_, mk, _ := strings.Cut(sees, "app:")
	mk, _, _ = strings.Cut(mk, "@")
	r.sandboxWrite("config.yml", strings.Replace(sees, "# c\n", "# c "+mk+" d\n", 1))
	if got, want := r.readReal("config.yml"), strings.Replace(home, "# c\n", "# c "+mk+" d\n", 1); got != want {
		t.Errorf("the file has %q, not %q", got, want)
	}
}

// Git takes a line from a version that can't be read, or for which no time is left:
// what is in it nobody knows, and all of it is hidden.
func TestLineOfAVersionThatIsNotRead(t *testing.T) {
	const line = "  the shop is open"
	for name, c := range map[string]struct {
		ok   bool
		left time.Duration
		sees string
	}{
		"in time":      {true, time.Minute, line + "\n"},
		"late":         {true, 0, "  __redacted_token_"},
		"git has none": {false, time.Minute, "  __redacted_token_"},
	} {
		r := newRig(t, false, map[string]string{"a.txt": "one\n"})
		r.p.forVersions = c.left
		if err := r.p.WhileGit(context.Background(), func() GitsWork {
			r.writeReal("a.txt", "one\n"+line+"\n---\n")
			return GitsWork{From: map[string][]string{"a.txt": {"1"}}, Read: func(string) (string, bool) { return "two\n" + line + "\n", c.ok }, End: func() {}}
		}); err != nil {
			t.Fatal(err)
		}
		if sees := r.readProj("a.txt"); !strings.HasPrefix(sees, "one\n"+c.sees) || !strings.HasSuffix(sees, "\n---\n") || strings.Contains(sees, "shop") != strings.Contains(c.sees, "shop") {
			t.Errorf("%s: the sandbox sees %q", name, sees)
		}
	}
}

// The sandbox writes the files, and a sync holds the lock of files and git. So
// its time grows with the size of what was written, not with the square: many
// values in one line, one value many times, lines that git joined.
func TestGuardTakesLinearTime(t *testing.T) {
	const home = "password: sunshine\nurl: postgres://app:pw1@db.example.com/x\nhost: db7.corp.internal\n"
	written := func(text func(r *rig, n int) string) func(n int) func() {
		return func(n int) func() {
			r := newRig(t, false, map[string]string{"config.yml": home})
			sees, i := r.readProj("config.yml"), 0
			return func() {
				i++
				r.sandboxWrite("config.yml", sees+"n: "+strconv.Itoa(i)+"\n"+text(r, n))
			}
		}
	}
	marker := func(r *rig, value string) string {
		if s, ok := r.st.Alias(r.entry(value).ID); ok {
			return s
		}
		return r.marker(value)
	}
	many := func(value, sep string) func(r *rig, n int) string {
		return func(r *rig, n int) string { return "# " + strings.Repeat(marker(r, value)+sep, n) + "\n" }
	}
	// The positions alone: next to the patterns they would not be seen.
	const cut = "__redacted_cut__000000000001__"
	line := func(n int, with string) (string, []value) {
		var vals []value
		for i := range n {
			vals = append(vals, value{i * (len(with) + 4), i*(len(with)+4) + 3, "pw1", "<marker>"})
		}
		return strings.Repeat("pw1 "+with, n), vals
	}
	for name, work := range map[string]func(n int) func(){
		"what both hide": func(n int) func() {
			_, vals := line(n, "")
			return func() { both(vals, vals) }
		},
		"values behind cuts": func(n int) func() {
			text, vals := line(n, cut)
			e := &entry{cuts: map[string]string{cut: "a text"}}
			return func() { e.fill(text, slices.Clone(vals)) }
		},
		"markers taken back": func(n int) func() {
			text, vals := line(n, "")
			return func() {
				(&merged{real: text, ends: []int{len(text)}, vals: slices.Clone(vals)}).takeBack(vals)
			}
		},
		"a word in one line":         written(many("sunshine", " ")),
		"a word in many lines":       written(many("sunshine", "\n# ")),
		"a host in one line":         written(many("db7.corp.internal", " ")),
		"a short value in one line":  written(many("pw1", " ")),
		"a short value in each line": written(many("pw1", "\n# ")),
		"a word of the user's in one line": func(n int) func() {
			r, i := newRig(t, false, map[string]string{"config.yml": home}), 0
			r.sandboxWrite("config.yml", r.readProj("config.yml")+"it is "+marker(r, "sunshine")+"\n")
			r.writeReal("config.yml", r.readReal("config.yml")+"# "+strings.Repeat("sunshine ", n)+"\n")
			r.sync()
			sees := r.readProj("config.yml")
			return func() {
				i++
				r.sandboxWrite("config.yml", sees+"n: "+strconv.Itoa(i)+"\n")
			}
		},
		"many values, once each": func(n int) func() {
			var s strings.Builder
			for v := 10000; v < 10000+n; v++ {
				if v%11111 != 0 { // a placeholder
					fmt.Fprintf(&s, "password: %d\n", v)
				}
			}
			return func() {
				r := newRig(t, false, map[string]string{"config.yml": s.String()})
				sees := r.readProj("config.yml")
				r.sandboxWrite("config.yml", strings.ReplaceAll(sees, "password: ", "it is ")+sees)
				r.relaunch(nil)
				if real, sees := r.readReal("config.yml"), r.readProj("config.yml"); !strings.HasPrefix(real, "it is 10000\n") || strings.Contains(sees, "it is 1") {
					t.Fatalf("the real file %.40q, seen as %.40q", real, sees)
				}
			}
		},
		"lines that git joined": func(n int) func() {
			r := newRig(t, false, map[string]string{"config.yml": home})
			i := 0
			return func() {
				i++
				err := r.p.WhileGit(context.Background(), func() GitsWork {
					r.writeReal("run.go", strings.Repeat(fmt.Sprintf("it is sunshine %d\n", i), n)+strings.Repeat("sunshine ", n)+"\n")
					return GitsWork{From: map[string][]string{}, Read: func(string) (string, bool) { return "", false }, End: func() {}}
				})
				if err != nil || strings.Contains(r.readProj("run.go"), "sunshine") {
					t.Fatal("not hidden", err)
				}
			}
		},
	} {
		if by := testkit.Growth(8000, testkit.MostGrowth, work); by >= testkit.MostGrowth {
			t.Errorf("%s: four times as much takes %.0f times as long", name, by)
		} else {
			t.Logf("%s: %.1f", name, by)
		}
	}
}
