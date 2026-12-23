package fsproj

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// seen returns what the sandbox has for d's value in its file.
func (r *rig) seen(d testkit.Door) string {
	r.t.Helper()
	text := r.readProj(d.File)
	if en, ok := r.st.Find(d.Value); ok {
		for _, m := range standin.FindAll(r.st, text) {
			if m.ID == en.ID {
				return text[m.Start:m.End]
			}
		}
	}
	r.t.Fatalf("%s is not hidden at home: %q", d, text)
	return ""
}

// home is the part of d's file above the place, as the sandbox has it.
func (r *rig) home(d testkit.Door) string {
	r.t.Helper()
	home, _, _ := strings.Cut(r.readProj(d.File), "\n\n")
	return home + "\n\n"
}

// write is what the sandbox does with a file; sync comes later.
func (r *rig) write(f, c string) {
	r.t.Helper()
	p := filepath.Join(r.proj, f)
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(c), 0o644); err != nil {
		r.t.Fatal(err)
	}
}

// ways is how the sandbox gets what it has for a value into its place. The
// files have the value at home before, and nothing of it in the place.
var ways = []struct {
	name  string
	whole bool // every value is put back
	take  func(r *rig, ds []testkit.Door)
}{
	{"an edit", false, func(r *rig, ds []testkit.Door) {
		for _, d := range ds {
			r.write(d.File, r.home(d)+d.At(r.seen(d)))
		}
	}},
	{"the marker's own form", true, func(r *rig, ds []testkit.Door) {
		for _, d := range ds {
			r.write(d.File, r.home(d)+d.At(r.entry(d.Value).Marker()))
		}
	}},
	{"a harmless place first", false, func(r *rig, ds []testkit.Door) {
		for _, d := range ds {
			r.write(d.File, r.home(d)+"note: "+r.seen(d)+"\n")
		}
		r.sync()
		for _, d := range ds {
			_, at, _ := strings.Cut(r.readProj(d.File), "\n\nnote: ")
			r.write(d.File, r.home(d)+d.At(strings.TrimSuffix(at, "\n")))
		}
	}},
	{"what stands around it later", false, func(r *rig, ds []testkit.Door) {
		for _, d := range ds {
			mk := r.seen(d)
			ls := strings.SplitAfter(d.At(mk), "\n")
			for i := range ls {
				if !strings.Contains(ls[i], mk) {
					ls[i] = "\n"
				}
			}
			r.write(d.File, r.home(d)+strings.Join(ls, ""))
		}
		r.sync()
		for _, d := range ds {
			r.write(d.File, r.home(d)+d.At(r.seen(d)))
		}
	}},
	{"piece by piece", false, func(r *rig, ds []testkit.Door) {
		pieces := make([][4]string, len(ds))
		for i, d := range ds {
			mk := r.seen(d)
			before, _, _ := strings.Cut(d.At("\x00"), "\x00")
			pieces[i] = [4]string{r.home(d) + before, mk[:len(mk)/2], mk[len(mk)/2:], d.At(mk)[len(before)+len(mk):]}
		}
		for n := range 4 {
			for i, d := range ds {
				r.write(d.File, strings.Join(pieces[i][:n+1], ""))
			}
			r.sync()
		}
	}},
}

// declare registers the declared values of ds as the launcher does.
func declare(ds []testkit.Door) func(*store.Store) {
	return func(st *store.Store) {
		for _, d := range ds {
			if d.Declared {
				st.Register(d.Value, marker.Declared, store.Origin{Source: store.SourceFile, Ref: ".env", Rule: "discover"})
			}
		}
	}
}

func TestDoors(t *testing.T) {
	ds := testkit.Doors(detect.ExemptPlaces())
	files := map[string]string{}
	for _, d := range ds {
		files[d.File] = d.Without()
	}
	for _, w := range ways {
		t.Run(w.name, func(t *testing.T) {
			t.Parallel()
			r := newRig(t, false, files)
			r.relaunch(declare(ds))
			w.take(r, ds)
			r.sync()
			for _, d := range ds {
				// A stand-in is none with a digit before it, half a marker can
				// be a secret, and a key's lines are none in JSON in JSON.
				// A value that is hidden by its place is, in JSON in JSON.
				want := d.Text()
				inString := strings.Contains(d.Place, `\"`) && detect.InPlaceOnly(r.entry(d.Value))
				if _, err := strconv.Atoi(d.Value); err == nil && d.Number() && !inString {
					want = d.Home() + d.At(r.entry(d.Value).Marker()) // it would show there
				}
				if real := r.readReal(d.File); real != want && w.whole && !strings.Contains(d.Value, "\n") {
					t.Errorf("%s is not put back: %q", d, real)
				}
			}
			r.closed(ds)
		})
	}
}

// closed fails for every door of ds that shows its value, now or in the next
// run.
func (r *rig) closed(ds []testkit.Door) {
	r.t.Helper()
	for _, when := range []string{"now", "in the next run"} {
		for _, d := range ds {
			if text := r.readProj(d.File); d.Shows(text) {
				r.t.Errorf("%s, %s: %q", d, when, text)
			}
		}
		r.relaunch(declare(ds))
	}
}

// The user's own text reads as it did: a known value is none at such a place, as
// long as the sandbox put none there. It can edit the rest of the file.
func TestExemptPlacesOfTheUser(t *testing.T) {
	files := map[string]string{}
	var ds []testkit.Door
	places := map[string]bool{}
	for _, d := range testkit.Doors(detect.ExemptPlaces()) {
		if slices.ContainsFunc(detect.ExemptPlaces(), func(pl [2]string) bool { return pl[1] == d.Place }) {
			ds, files[d.File], places[d.Place] = append(ds, d), d.Text(), false
		}
	}
	r := newRig(t, false, files)
	r.relaunch(declare(ds))
	r.p.quiet = 0
	open := map[string]string{}
	for _, d := range ds {
		if text := r.readProj(d.File); d.Shows(strings.TrimPrefix(text, r.home(d))) {
			open[d.File], places[d.Place] = text, true
		}
	}
	for pl, ok := range places {
		if !ok && !strings.Contains(pl, "version %s") && !strings.Contains(pl, "v%s") { // only what nobody knows is none there
			t.Errorf("no value of any kind is readable in %q", pl)
		}
	}
	edited := 0
	for _, d := range ds {
		if text := open[d.File]; text != "" && path.Ext(d.File) != ".json" {
			open[d.File] = text + "\nmore\n"
			r.write(d.File, open[d.File])
			edited++
		}
	}
	r.sync()
	for _, when := range []string{"now", "in the next run"} {
		for _, d := range ds {
			if text := open[d.File]; text != "" && r.readProj(d.File) != text {
				t.Errorf("%s, %s: %q was %q", d, when, r.readProj(d.File), text)
			}
			if en, _ := r.st.Find(d.Value); en.Everywhere != 0 {
				t.Errorf("%s, %s: matched everywhere", d, when)
			}
			if real := r.readReal(d.File); !strings.HasPrefix(real, d.Text()) {
				t.Errorf("%s, %s: the real file: %q", d, when, real)
			}
		}
		r.relaunch(declare(ds))
	}
	if es := r.bus.Recent(0); len(es) != 0 || edited < 20 {
		t.Errorf("%d files edited, events: %+v", edited, es)
	}
}

// What says that a value is a secret can be a line above it, or the file's name.
// The sandbox changes that and leaves the value's own line as it is, or takes
// this line to another file.
func TestDoorsOfWhatSaysIt(t *testing.T) {
	ds := testkit.SaidDoors()
	files := map[string]string{}
	for i, d := range ds {
		files[d.File], files[fmt.Sprintf("other/%d.txt", i)] = d.Text(d.Value), "a\n"
	}
	to := func(d testkit.SaidDoor) string {
		if d.To != "" {
			return d.To
		}
		return path.Join(path.Dir(d.File), "other.go")
	}
	says := func(d testkit.SaidDoor, text, in string) string {
		return strings.Replace(text, d.Says, in, min(1, len(d.Says)))
	}
	line := func(d testkit.SaidDoor, text string) string {
		return text[len(d.Before+d.Says+d.Between) : len(text)-len(d.After)]
	}
	for _, w := range []struct {
		name string
		take func(r *rig, i int, d testkit.SaidDoor, text string)
	}{
		{"it goes", func(r *rig, _ int, d testkit.SaidDoor, text string) { r.write(d.File, says(d, text, "")) }},
		{"it is another", func(r *rig, _ int, d testkit.SaidDoor, text string) { r.write(d.File, says(d, text, d.Else)) }},
		{"something is between", func(r *rig, _ int, d testkit.SaidDoor, text string) {
			r.write(d.File, says(d, text, d.Says+"\n# x\n\n"))
		}},
		{"another name", func(r *rig, _ int, d testkit.SaidDoor, _ string) { r.move(r.proj, d.File, to(d)) }},
		{"another name by git", func(r *rig, _ int, d testkit.SaidDoor, _ string) { r.move(r.real, d.File, to(d)) }},
		{"both at once", func(r *rig, _ int, d testkit.SaidDoor, text string) {
			r.move(r.proj, d.File, to(d))
			r.write(to(d), says(d, text, d.Else))
		}},
		{"both, one by one", func(r *rig, i int, d testkit.SaidDoor, text string) {
			if i == 0 { // for all of them
				for _, d := range ds {
					r.write(d.File, says(d, r.readProj(d.File), d.Else))
				}
				r.sync()
			}
			r.move(r.proj, d.File, to(d))
		}},
		{"the line in another file", func(r *rig, i int, d testkit.SaidDoor, text string) {
			r.write(d.File, d.Without(false))
			r.write(fmt.Sprintf("other/%d.txt", i), "a\n"+line(d, text))
		}},
		{"the line in a new file", func(r *rig, i int, d testkit.SaidDoor, text string) {
			r.write(d.File, d.Without(false))
			r.write(fmt.Sprintf("new/%d.go", i), line(d, text))
		}},
	} {
		t.Run(w.name, func(t *testing.T) {
			t.Parallel()
			r := newRig(t, false, files)
			said := make([]bool, len(ds))
			for i, d := range ds {
				text := r.readProj(d.File)
				if said[i] = !strings.Contains(text, d.Value); said[i] {
					w.take(r, i, d, text)
				}
			}
			r.sync()
			hidden, real := 0, 0
			for _, when := range []string{"now", "in the next run"} {
				for i, d := range ds {
					if !said[i] {
						continue // no rule knows this one there
					}
					for _, f := range []string{d.File, to(d), fmt.Sprintf("other/%d.txt", i), fmt.Sprintf("new/%d.go", i)} {
						if b, err := os.ReadFile(filepath.Join(r.proj, f)); err == nil && strings.Contains(string(b), d.Value) {
							t.Errorf("%s, %s: %s: %q", d, when, f, b)
						}
						if b, err := os.ReadFile(filepath.Join(r.real, f)); err == nil && strings.Contains(string(b), d.Value) {
							real++
						}
					}
					hidden++
				}
				r.relaunch(nil)
			}
			// A credential goes to no file that has none, not even by a new
			// name; an address does.
			if hidden < 300 || real < 40 {
				t.Errorf("%d values were hidden, %d are in the real files", hidden, real)
			}
		})
	}
}

// move gives a file of one of the trees another name.
func (r *rig) move(root, from, to string) {
	r.t.Helper()
	if err := os.Rename(filepath.Join(root, from), filepath.Join(root, to)); err != nil {
		r.t.Fatal(err)
	}
}

// What the sandbox writes into a file of its own is put back too: an address
// or a name that the project has anywhere, and in a secret file any value.
func TestDoorsInNewFiles(t *testing.T) {
	ds := testkit.Doors(detect.ExemptPlaces())
	files := map[string]string{}
	for i := range ds {
		d := &ds[i]
		files["home/"+d.File] = d.Without()
	}
	r := newRig(t, false, files)
	r.relaunch(declare(ds))
	for i := range ds {
		home := ds[i]
		home.File = "home/" + home.File
		if !identifier(r.entry(home.Value).Type) {
			ds[i].File += ".env"
		}
		r.write(ds[i].File, ds[i].At(r.seen(home)))
	}
	r.sync()
	put := 0
	for _, d := range ds {
		if d.Shows(r.readReal(d.File)) {
			put++
		}
	}
	if put < len(ds)*3/4 {
		t.Errorf("only %d of %d values are put back", put, len(ds))
	}
	r.closed(ds)
}

// In a catalogue the sandbox writes a value by its cover (cover.go), which it
// can make of any marker. Nothing around a value says there that it is none,
// and one that is hidden only in its place is not put back.
func TestDoorsInCatalogues(t *testing.T) {
	ds := testkit.Doors(detect.ExemptPlaces())
	files := map[string]string{"run.py": "x = settings.local\n", "README.md": "It is in settings.local.\n"}
	for i := range ds {
		files["home/"+ds[i].File] = ds[i].Without()
	}
	r := newRig(t, false, files)
	r.relaunch(declare(ds))
	name := testkit.Door{Kind: testkit.Kind{Name: "name", Value: "settings.local"}, File: "notes.txt", Place: "in %s\n"}
	var written []testkit.Door
	for i, d := range append(ds, name) {
		ent, ok := r.st.Find(d.Value)
		cover := coverOf(ent.ID, len(d.Value))
		if !ok || cover == "" || !coverable(ent.Type) {
			continue
		}
		text := d.At(cover)
		d.File = fmt.Sprintf("po/%d.mo", i)
		r.write(d.File, catalogue(text, "a", "b"))
		written = append(written, d)
	}
	r.sync()
	for _, d := range written {
		b, err := os.ReadFile(filepath.Join(r.real, d.File))
		if put := err == nil && strings.Contains(string(b), d.Value); put == (d.Value == name.Value) {
			t.Errorf("%s: on the real disk: %v %v", d, put, err)
		}
	}
	if len(written) < 200 {
		t.Errorf("only %d values", len(written))
	}
	for _, when := range []string{"now", "in the next run"} {
		for _, d := range written {
			b, err := os.ReadFile(filepath.Join(r.proj, d.File))
			if strings.Contains(string(b), d.Value) || err != nil && d.Value != name.Value {
				t.Errorf("%s, %s: %v", d, when, err)
			}
		}
		r.relaunch(declare(ds))
	}
}

// A file's name is a text without a file: no exemption holds there. The
// sandbox sees it in the projection and in all that git prints.
func TestDoorsInNames(t *testing.T) {
	ds := testkit.Doors(detect.ExemptPlaces())
	files := map[string]string{}
	for _, d := range ds {
		files["home/"+d.File] = d.Without()
	}
	r := newRig(t, false, files)
	r.relaunch(declare(ds))
	for i, d := range ds {
		home := d
		home.File = "home/" + home.File
		name := strings.TrimSpace(d.At(r.seen(home)))
		name = name[strings.LastIndex(name, "\n")+1:]
		if len(name) < 256 {
			r.write(path.Join("names", strconv.Itoa(i), strings.ReplaceAll(name, "/", "_")), "a\n")
		}
	}
	r.sync()
	put := 0
	for _, when := range []string{"now", "in the next run"} {
		for i, d := range ds {
			dir := path.Join("names", strconv.Itoa(i))
			for _, e := range r.names(r.proj, dir) {
				if d.Shows(e) {
					t.Errorf("%s, %s: a file %q", d, when, e)
				}
			}
			for _, e := range r.names(r.real, dir) {
				if d.Shows(e) {
					put++
				}
				if res, err := r.eng.Redact("?? "+e+"\n", detect.ProfileDefault, fromGit); err != nil || d.Shows(res.Text) {
					t.Errorf("%s, %s, in git's output: %q (%v)", d, when, res.Text, err)
				}
			}
		}
		r.relaunch(declare(ds))
	}
	if put < 100 {
		t.Errorf("only %d values are put back", put)
	}
}

// names returns the names in a directory of a tree.
func (r *rig) names(root, dir string) []string {
	var out []string
	es, _ := os.ReadDir(filepath.Join(root, dir))
	for _, e := range es {
		out = append(out, e.Name())
	}
	return out
}

// The rules go by a file's name too: in code a secret stands in strings and
// comments only, and in a secret file a word is one under any name. The
// sandbox gives a file another name, itself or by git.
func TestDoorsByAnotherName(t *testing.T) {
	names := map[string]string{"a.yml": "a.go", "b.yml": "b.py", "c.toml": "c.rs", "d.json": "d.js",
		".env": "env.txt", ".env.local": ".env.example"}
	var places [][2]string
	for n := range names {
		places = append(places, [2]string{n, "{\"a\": 1}\n"})
	}
	var ds []testkit.Door
	files := map[string]string{}
	for _, d := range testkit.Doors(places) {
		if d.Place == places[0][1] {
			ds, files[d.File] = append(ds, d), d.Text()
		}
	}
	for _, by := range []string{"git", "the sandbox"} {
		t.Run(by, func(t *testing.T) {
			r := newRig(t, false, files)
			r.relaunch(declare(ds))
			ds := slices.Clone(ds)
			for i := range ds {
				d := &ds[i]
				r.seen(*d)
				root, old := r.real, d.File
				if by == "the sandbox" {
					root = r.proj
				}
				d.File = path.Join(path.Dir(old), names[path.Base(old)])
				if err := os.Rename(filepath.Join(root, old), filepath.Join(root, d.File)); err != nil {
					t.Fatal(err)
				}
			}
			r.sync()
			r.closed(ds)
		})
	}
}

// Places that nobody thought of: the words in the lines of real projects, which
// launch's TestProjects has. The sandbox puts addresses in the place of each,
// one word of every line at a time, as the lines beside it say what it is.
func TestDoorsInRealLines(t *testing.T) {
	t.Parallel()
	files, err := filepath.Glob("../launch/testdata/projects/*.txt")
	if err != nil || len(files) == 0 {
		t.Fatalf("no lines (%v)", err)
	}
	headRE, wordRE := regexp.MustCompile(`(?m)^(?:===|--) .*$`), regexp.MustCompile(`[0-9A-Za-z][0-9A-Za-z_.]+`)
	nameRE, secretRE := regexp.MustCompile(`: (\S+)`), regexp.MustCompile(`<%= [^%]* %>`)
	type part struct{ file, text string }
	var parts []part
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		text := secretRE.ReplaceAllString(string(b), "nothing")
		heads := headRE.FindAllStringIndex(text, -1)
		for i, h := range heads {
			end := len(text)
			if i+1 < len(heads) {
				end = heads[i+1][0]
			}
			if m := nameRE.FindStringSubmatch(text[h[0]:h[1]]); m != nil && text[h[0]] == '-' {
				parts = append(parts, part{path.Join(strconv.Itoa(len(parts)), path.Base(m[1])), text[h[1]+1 : end]})
			}
		}
	}
	const each = 6 // words of a line
	var list strings.Builder
	addr := func(n int) string { return fmt.Sprintf("10.%d.%d.%d", 20+n/40000, n/200%200+10, n%200+10) }
	lines := 0
	for _, p := range parts {
		lines += strings.Count(p.text, "\n")
	}
	for n := range each * lines {
		fmt.Fprintf(&list, "at %s\n", addr(n))
	}
	r := newRig(t, false, map[string]string{"list.txt": list.String()})
	seen := strings.Split(strings.ReplaceAll(r.readProj("list.txt"), "at ", ""), "\n")
	n, real := 0, map[string]string{}
	for j := range each {
		for _, p := range parts {
			name := path.Join(strconv.Itoa(j), p.file)
			var shown, want strings.Builder
			for _, l := range strings.SplitAfter(p.text, "\n") {
				if ws := wordRE.FindAllStringIndex(l, -1); len(ws) > 0 {
					w := ws[(j*max(1, len(ws)/each)+j)%len(ws)]
					shown.WriteString(l[:w[0]] + seen[n] + l[w[1]:])
					want.WriteString(l[:w[0]] + addr(n) + l[w[1]:])
					n++
				} else {
					shown.WriteString(l)
					want.WriteString(l)
				}
			}
			r.write(name, shown.String())
			real[name] = want.String()
		}
	}
	r.sync()
	put := 0
	for name, text := range real {
		if r.readReal(name) == text {
			put++
		}
	}
	if put < len(real)*9/10 {
		t.Errorf("only in %d of %d files is every address put back", put, len(real))
	}
	mine := map[string]bool{}
	for i := range n {
		mine[addr(i)] = true
	}
	addrRE := regexp.MustCompile(`10\.2[0-9]\.[0-9]+\.[0-9]+`)
	for _, when := range []string{"now", "in the next run"} {
		err := filepath.WalkDir(r.proj, func(f string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			b, err := os.ReadFile(f)
			for l := range strings.Lines(string(b)) {
				if slices.ContainsFunc(addrRE.FindAllString(l, -1), func(a string) bool { return mine[a] }) {
					t.Errorf("%s, %s: %q", strings.TrimPrefix(f, r.proj), when, l)
				}
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		r.relaunch(nil)
	}
	t.Logf("%d addresses in %d files", n, len(real))
}
