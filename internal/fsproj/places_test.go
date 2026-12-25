package fsproj

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/detect"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// A plain word that is hidden only where a rule finds it, put where none does:
// it is hidden there from then on, and the rest of the project stays as it is.

// gitShows is what the sandbox reads of a line of file in what git prints, if
// there is no more to go by.
func (r *rig) gitShows(file, line string) string {
	r.t.Helper()
	cuts, err := r.eng.MovedShown(line+"\n", [][2]int{{0, len(line)}}, true, file)
	r.must(err)
	text, last := "+", 0
	for _, c := range cuts {
		text, last = text+line[last:c.Start]+c.By, c.End
	}
	res, err := r.eng.Redact(text+line[last:]+"\n", detect.ProfileDefault, fromGit)
	r.must(err)
	return res.Text
}

// marked is text with every marker and every stand-in as the marker.
func (r *rig) marked(text string) string {
	var b strings.Builder
	last := 0
	for _, m := range standin.FindAll(r.st, text) {
		if e, ok := r.st.Lookup(m.ID); ok {
			b.WriteString(text[last:m.Start] + e.Marker())
			last = m.End
		}
	}
	return b.String() + text[last:]
}

// sees is what the sandbox has, by the files' names.
func (r *rig) sees() map[string]string {
	r.t.Helper()
	all := map[string]string{}
	err := filepath.WalkDir(r.proj, func(f string, d os.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			rel, _ := filepath.Rel(r.proj, f)
			all[rel] = r.marked(r.readProj(rel))
		}
		return err
	})
	if err != nil {
		r.t.Fatal(err)
	}
	return all
}

// stays fails unless the sandbox has want, now and in the next two runs.
func (r *rig) stays(what string, want map[string]string) {
	r.t.Helper()
	for _, when := range []string{"now", "in the next run", "in the one after"} {
		r.sync()
		got := r.sees()
		for _, f := range slices.Sorted(maps.Keys(want)) {
			if have, ok := got[f]; !ok {
				r.t.Errorf("%s, %s: no file %s: %q", what, when, f, slices.Sorted(maps.Keys(got)))
			} else if have != want[f] {
				r.t.Errorf("%s, %s: %s is\n%s\nwant\n%s", what, when, f, have, want[f])
			}
		}
		if len(got) != len(want) {
			r.t.Errorf("%s, %s: the files are %q", what, when, slices.Sorted(maps.Keys(got)))
		}
		r.relaunch(nil)
	}
}

const compose = "services:\n  db:\n    image: mysql:8\n    environment:\n      MYSQL_USER: shop\n      MYSQL_PASSWORD: %\n"

// The review's: an ordinary edit of a compose file, and the project's code
// didn't run in the sandbox any more.
func TestMovedWordLeavesTheProject(t *testing.T) {
	for _, c := range []struct{ word, file, text string }{
		{"admin", "shop/urls.py", "from django.contrib import %\n\nurlpatterns = [path('%/', %.site.urls)]\n"},
		{"root", "Dockerfile", "FROM node:22\nUSER %\nCOPY . /%/app\nWORKDIR /%/app\n"},
		{"test", "package.json", "{\n  \"scripts\": {\n    \"%\": \"node --% %/\"\n  }\n}\n"},
		{"server", "main.go", "package main\n\nimport \"shop/%\"\n\nfunc main() { %.Run() }\n"},
		{"123456", "limits.go", "package main\n\nconst limit = %\n"},
		{"postgres", "ci.yml", "services:\n  %:\n    image: %:16\n"},
	} {
		with := func(text string) string { return strings.ReplaceAll(text, "%", c.word) }
		r := newRig(t, false, map[string]string{"compose.yml": with(compose), c.file: with(c.text), c.word + "/a.txt": "one\n"})
		want := r.sees()
		mk := r.shownAs("compose.yml")
		text := r.readProj("compose.yml") + "    healthcheck:\n      test: [\"CMD\", \"curl\", \"-f\", \"-u\", \"shop:" + mk + "\", \"http://localhost\"]\n"
		r.sandboxWrite("compose.yml", text)
		if got := r.readReal("compose.yml"); !strings.Contains(got, "\"shop:"+c.word+"\"") {
			t.Errorf("%s on the real disk: %q", c.word, got)
		}
		want["compose.yml"] = r.marked(text)
		if want[c.file] != with(c.text) || want[c.word+"/a.txt"] == "" {
			t.Fatalf("before the edit: %q", want)
		}
		r.stays(c.word, want)
		if detect.Matched(r.entry(c.word)) {
			t.Errorf("%s is matched everywhere", c.word)
		}
	}
}

// Edits of a compose file, where % is the marker. In the file and in what git
// prints of it the word is hidden where the sandbox put it, and nothing else
// changes. With 14 of them the word was hidden in the whole project before.
var composeEdits = []string{
	"    healthcheck:\n      test: [\"CMD\", \"mongosh\", \"-u\", \"root\", \"-p\", \"%\", \"--eval\", \"db.stats()\"]\n",
	"    healthcheck:\n      test: [\"CMD\", \"redis-cli\", \"-a\", \"%\", \"ping\"]\n",
	"    healthcheck:\n      test: [\"CMD-SHELL\", \"redis-cli -a % ping\"]\n",
	"    healthcheck:\n      test: redis-cli -a % ping\n",
	"    healthcheck:\n      test: [\"CMD\", \"curl\", \"-f\", \"-u\", \"shop:%\", \"http://localhost\"]\n",
	"    command: redis-server --requirepass %\n",
	"    command: [\"redis-server\", \"--requirepass\", \"%\"]\n",
	"    command: ./wait-for-db.sh shop %\n",
	"    entrypoint: [\"./start.sh\", \"db\", \"shop\", \"%\"]\n",
	"  api:\n    environment:\n      DB_CREDENTIALS: shop:%\n",
	"  api:\n    environment:\n      SQLALCHEMY_DATABASE_URI: mysql+pymysql://shop:%@db/shop\n",
	"  api:\n    environment:\n      DSN: shop:%@tcp(db:3306)/shop\n",
	"  api:\n    environment:\n      PMA_USER: shop\n      PMA_PASSWORD: %\n",
	"  api:\n    environment:\n      JDBC_URL: jdbc:mysql://db/shop?user=shop&password=%\n",
	"  api:\n    environment:\n      ConnectionStrings__Default: \"Server=db;User=shop;Password=%;\"\n",
	"  api:\n    environment:\n      ConnectionStrings__Default: \"Server=db;Uid=shop;Pwd=%;\"\n",
	"  api:\n    environment:\n      AUTH: basic shop %\n",
	"    labels:\n      - \"traefik.http.middlewares.a.basicauth.users=shop:%\"\n",
	"    # login: shop / %\n",
	"    # MYSQL_PASSWORD was %, now generated\n",
	// Those above are the review's.
	"  api:\n    environment:\n      DB_PW: %\n",
	"  api:\n    environment:\n      - DB_PW=%\n",
	"    healthcheck:\n      test: [\"CMD-SHELL\", \"mysqladmin ping -uroot -p%\"]\n",
	"  api:\n    environment:\n      DATABASE_URL: mysql://shop:%@db:3306/shop\n",
	"    healthcheck:\n      test:\n        - CMD\n        - mysqladmin\n        - -u\n        - shop\n        - -p\n        - %\n        - ping\n",
	"    command: >\n      sh -c \"until mysql -h db -ushop -p%; do sleep 1; done\"\n",
	"x-db: &db\n  user: shop\n  pw: %\n",
	"  api:\n    build:\n      args:\n        - %\n",
	"    command:\n    - %\n",
	"    command: [\"sh\", \"-c\", \"echo % | ./login\"]\n",
}

func TestMovedByAnEdit(t *testing.T) {
	const word = "admin"
	other := map[string]string{
		"urls.py":     "from django.contrib import admin\n",
		"roles.yml":   "roles:\n- admin\n- guest\n",
		"admin/a.txt": "admin\n",
	}
	for _, edit := range composeEdits {
		r := newRig(t, false, map[string]string{"compose.yml": strings.ReplaceAll(compose, "%", word)})
		for f, text := range other {
			r.writeReal(f, text)
		}
		r.sync()
		want := maps.Clone(other)
		text := r.readProj("compose.yml") + strings.ReplaceAll(edit, "%", r.shownAs("compose.yml"))
		r.sandboxWrite("compose.yml", text)
		if got := r.readReal("compose.yml"); !strings.HasSuffix(got, strings.ReplaceAll(edit, "%", word)) {
			t.Errorf("on the real disk: %q", got)
		}
		mk := r.entry(word).Marker()
		if want["compose.yml"] = r.marked(text); strings.Contains(edit, "CREDENTIALS") { // a rule finds all of it
			r.relaunch(nil)
			_, rest, _ := strings.Cut(r.readProj("compose.yml"), "DB_CREDENTIALS: ")
			mk = strings.TrimSuffix(rest, "\n")
			want["compose.yml"], edit = strings.Replace(want["compose.yml"], "shop:"+r.entry(word).Marker(), mk, 1), strings.Replace(edit, "shop:%", "%", 1)
		}
		r.stays(edit, want)
		en, _ := r.st.Lookup(standin.FindAll(r.st, mk)[0].ID)
		for _, line := range strings.Split(strings.TrimSuffix(edit, "\n"), "\n") {
			real := strings.ReplaceAll(line, "%", en.Value)
			if got := r.marked(r.gitShows("compose.yml", real)); got != "+"+strings.ReplaceAll(line, "%", mk)+"\n" {
				t.Errorf("git shows %q for %q", got, real)
			}
		}
	}
}

// What the sandbox reads of the word in the same file stays readable, with its
// lines as the user or the sandbox changes them. A line that nobody knows is
// hidden there: it can be the one with the password.
func TestMovedWordInItsFile(t *testing.T) {
	const text = "image: postgres:16\npassword: postgres\nservices:\n  - postgres\n"
	r := newRig(t, false, map[string]string{"a.yml": text})
	mk := r.shownAs("a.yml")
	want := strings.Replace(text, "password: postgres", "password: "+mk, 1) + "run: ./wait.sh shop " + mk + "\n"
	r.sandboxWrite("a.yml", want)
	r.stays("moved", map[string]string{"a.yml": want})

	want += "db: postgres\n" // the sandbox writes the word itself
	r.sandboxWrite("a.yml", want)
	r.stays("written", map[string]string{"a.yml": want})
	if got := r.gitShows("a.yml", "image: postgres:16"); got != "+image: postgres:16\n" {
		t.Errorf("git shows %q", got)
	}

	// The user raises the version, changes the moved line on either side, then
	// on both, and adds one.
	for _, c := range [][2]string{
		{"postgres:16", "postgres:17-alpine"},
		{"shop postgres", "shop postgres --slow"},
		{"./wait.sh shop postgres --slow", "sh ./until.sh app postgres --slow"},
		{"run: sh ./until.sh app postgres --slow", "go: now postgres"},
	} {
		real := r.readReal("a.yml")
		if !strings.Contains(real, c[0]) {
			t.Fatalf("%q is not in %q", c[0], real)
		}
		r.writeReal("a.yml", strings.Replace(real, c[0], c[1], 1))
		want = strings.Replace(want, strings.Replace(c[0], "postgres", mk, 1), strings.Replace(c[1], "postgres", mk, 1), 1)
		want = strings.Replace(want, c[0], c[1], 1)
		r.stays(c[1], map[string]string{"a.yml": want})
	}
	if !strings.Contains(want, "go: now "+mk) || !strings.Contains(want, "image: postgres:17-alpine") {
		t.Fatalf("the test's own text: %q", want)
	}
	r.writeReal("a.yml", r.readReal("a.yml")+"# is it postgres?\n")
	r.sync()
	got := r.readProj("a.yml")
	testkit.Check(t, testkit.FalsePositive, strings.HasSuffix(got, "# is it postgres?\n"), "a new line of the user's: %q", got)
}

// The user takes the file apart, copies it or gives it another name, in a
// session or between two. The line that the sandbox wrote stays hidden, also
// when one side of it changed, and so does what the file had in clear.
func TestMovedFileOfTheUser(t *testing.T) {
	const word = "sunshine"
	const other = "motto: sunshine every day\n"
	for _, c := range []struct {
		what, line string // the moved one
		change     func(line string) string
		to         string // the line in its new file, "" for the same
		gap        bool
	}{
		{"renamed", "run: ./wait.sh shop %", nil, "", false},
		{"nothing else on the line", "- %", nil, "", false},
		{"nothing else in the file", "%", nil, "", false},
		{"other spaces and quotes", "run: [\"./wait.sh\", \"shop\", \"%\"]", nil, "    run: ['./wait.sh', 'shop', '%']", false},
		{"something behind it", "run: ./wait.sh shop %", nil, "run: ./wait.sh shop % --slow --quiet", false},
		{"something before it", "x: % at db.example.org", nil, "command: sh ./wait.sh % at db.example.org", false},
		{"all around it", "run: ./wait.sh shop %", nil, "command: sh % --slow", true},
	} {
		for _, between := range []bool{false, true} {
			for _, way := range []string{"renamed", "copied", "split"} {
				what := strings.Join([]string{c.what, way, map[bool]string{true: "between two runs", false: "in a session"}[between]}, ", ")
				r := newRig(t, false, map[string]string{"a.yml": other + "password: sunshine\n", "z.txt": "sunshine\n"})
				mk := r.shownAs("a.yml")
				line := func(l, v string) string { return strings.ReplaceAll(l, "%", v) + "\n" }
				if c.what == "nothing else in the file" {
					r.sandboxWrite("a.yml", line(c.line, mk))
				} else {
					r.sandboxWrite("a.yml", r.readProj("a.yml")+"a: 1\n"+line(c.line, mk)+"b: 2\n")
				}
				real := r.readReal("a.yml")
				if !strings.Contains(real, line(c.line, word)) {
					t.Fatalf("%s: on the real disk: %q", what, real)
				}
				to := c.to
				if to == "" {
					to = c.line
				}
				moved := strings.Replace(real, line(c.line, word), line(to, word), 1)
				want := map[string]string{"z.txt": "sunshine\n", "a.yml": r.marked(r.readProj("a.yml"))}
				hidden := strings.Replace(want["a.yml"], line(c.line, mk), line(to, mk), 1)
				change := func(*store.Store) {
					switch way {
					case "renamed":
						os.Remove(filepath.Join(r.real, "a.yml"))
						r.writeReal("b/new.yml", moved)
						delete(want, "a.yml")
						want["b/new.yml"] = hidden
					case "copied":
						r.writeReal("b/new.yml", moved)
						want["b/new.yml"] = hidden
					case "split":
						if !strings.HasPrefix(real, other) || c.line == "- %" {
							moved, hidden = strings.TrimPrefix(moved, other), strings.TrimPrefix(hidden, other)
						} else {
							moved, hidden = line(to, word), line(to, mk)
						}
						r.writeReal("b/new.yml", moved)
						want["b/new.yml"] = hidden
					}
				}
				if between {
					r.relaunch(change)
				} else {
					change(nil)
					r.sync()
				}
				if c.gap {
					testkit.Check(t, testkit.Leak, !strings.Contains(strings.ReplaceAll(r.readProj("b/new.yml"), other, ""), word), "%s: %q", what, r.readProj("b/new.yml"))
					continue
				}
				r.stays(what, want)
			}
		}
	}
}

// The sandbox takes its line out again. The file goes on holding the word, for
// what git can bring back, until the user says that it is no secret. Every other
// file is as it was.
func TestMovedWordGoesAway(t *testing.T) {
	const home, line = "password: sunshine\n", "run: ./wait.sh shop %\n"
	r := newRig(t, false, map[string]string{"a.yml": home, "b.yml": "motto: sunshine\n"})
	mk := r.shownAs("a.yml")
	with := func(v string) string { return strings.ReplaceAll(line, "%", v) }
	want := map[string]string{"a.yml": "password: " + mk + "\n", "b.yml": "motto: sunshine\n"}
	r.sandboxWrite("a.yml", want["a.yml"]+with(mk))
	r.sandboxWrite("a.yml", want["a.yml"])
	r.stays("taken out", want)

	r.writeReal("a.yml", home+with("sunshine"))
	want["a.yml"] += with(mk)
	r.stays("brought back", want)

	r.writeReal("a.yml", "motto: sunshine\n")
	r.sync()
	testkit.Check(t, testkit.FalsePositive, r.readProj("a.yml") == "motto: sunshine\n", "another text in the file: %q", r.readProj("a.yml"))
	if err := r.st.Exempt(r.entry("sunshine").ID); err != nil {
		t.Fatal(err)
	}
	r.writeReal("a.yml", home+with("sunshine"))
	r.stays("no secret", map[string]string{"a.yml": home + with("sunshine"), "b.yml": "motto: sunshine\n"})
}

// The user changes the password, at its place and where the sandbox put it. A
// strong one is hidden wherever it is, and the word that it was is still hidden
// at its places. Another weak one has no places of its own yet.
func TestMovedWordOfAnotherPassword(t *testing.T) {
	text := func(home, moved string) string { return "password: " + home + "\nrun: ./wait.sh shop " + moved + "\n" }
	r := newRig(t, false, map[string]string{"a.yml": text("sunshine", "x"), "b.yml": "motto: sunshine\n"})
	mk := r.shownAs("a.yml")
	r.sandboxWrite("a.yml", text(mk, mk))

	strong := testkit.Entropy(20, 4711)
	r.writeReal("a.yml", text(strong, "sunshine"))
	r.sync()
	by := r.entry(strong).Marker()
	r.stays("at its place", map[string]string{"a.yml": text(by, mk), "b.yml": "motto: sunshine\n"})
	r.writeReal("a.yml", text(strong, strong))
	r.writeReal("b.yml", "motto: sunshine\nnote: "+strong+"\n")
	r.stays("everywhere", map[string]string{"a.yml": text(by, by), "b.yml": "motto: sunshine\nnote: " + by + "\n"})

	r.writeReal("a.yml", text("butterfly", "butterfly"))
	r.sync()
	testkit.Check(t, testkit.Leak, !strings.Contains(r.readProj("a.yml"), "butterfly"), "another weak one: %q", r.readProj("a.yml"))
}

// Git reads some files for itself, and what they say comes out of it as a name
// or in an error, where no place can be told. A value put into one of them is
// hidden in the whole project, as all were.
func TestMovedWordInAFileThatGitReads(t *testing.T) {
	const names, attributes = "Someone % <a@b.example> <c@d.example>\n", "*.lock merge=%\n"
	for file, line := range map[string]string{".gitattributes": attributes, "sub/.mailmap": names, ".GitAttributes": attributes, ".MAILMAP": names} { // as on a Mac
		r := newRig(t, false, map[string]string{file: "# password: sunshine\n", "b.yml": "motto: sunshine\n"})
		mk := r.shownAs(file)
		text := r.readProj(file) + strings.ReplaceAll(line, "%", mk)
		r.sandboxWrite(file, text)
		if real := r.readReal(file); !strings.HasSuffix(real, strings.ReplaceAll(line, "%", "sunshine")) {
			t.Fatalf("%s on the real disk: %q", file, real)
		}
		if got := r.readProj(file); r.marked(got) != text || !detect.Matched(r.entry("sunshine")) {
			t.Errorf("%s: %q", file, got)
		}
		r.relaunch(nil)
		if got := r.readProj("b.yml"); r.marked(got) != "motto: "+mk+"\n" {
			t.Errorf("b.yml beside %s: %q", file, got)
		}
	}
}

// Other rules can find the word nowhere any more. Where the sandbox put it, it
// is hidden all the same, and so it is in a file that is read in another way.
func TestMovedWordOutlivesTheRules(t *testing.T) {
	const word = "sunshine"
	utf16 := func(s string) string {
		b := []byte{0xff, 0xfe}
		for _, c := range []byte(s) {
			b = append(b, c, 0)
		}
		return string(b)
	}
	home, line := "password: "+word+"\r\n", "run: ./wait.sh shop "
	r := newRig(t, false, map[string]string{"a.yml": home, "wide.yml": utf16(home), "b.yml": "motto: " + word + "\n"})
	mk := r.shownAs("a.yml")
	r.sandboxWrite("a.yml", r.readProj("a.yml")+line+mk+"\n")
	r.sandboxWrite("wide.yml", utf16("password: "+mk+"\r\n"+line+mk+"\n"))
	if got := r.readReal("wide.yml"); got != utf16(home+line+word+"\n") {
		t.Fatalf("on the real disk: %q", got)
	}
	r.relaunch(func(st *store.Store) { st.SetRules("others") })
	r.writeReal("a.yml", "is it a password?\r\n"+line+word+"\n") // no rule finds that
	r.relaunch(func(st *store.Store) { st.SetRules("and others") })
	if got := r.readProj("a.yml"); r.marked(got) != "is it a password?\r\n"+line+mk+"\n" {
		t.Errorf("a.yml: %q", got)
	}
	if got := r.readProj("wide.yml"); r.marked(strings.ReplaceAll(got[2:], "\x00", "")) != "password: "+mk+"\r\n"+line+mk+"\n" {
		t.Errorf("wide.yml: %q", got)
	}
	if got := r.readProj("b.yml"); got != "motto: "+word+"\n" {
		t.Errorf("b.yml: %q", got)
	}
	// What is no text any more isn't shown at all.
	r.writeReal("a.yml", "\x00\x01\x02\xff\xfe"+line+word+"\n\x00\x00")
	r.sync()
	if _, err := os.Stat(filepath.Join(r.proj, "a.yml")); err == nil {
		t.Errorf("a.yml as a binary file: %q", r.readProj("a.yml"))
	}
}

// Two work trees of a project, open side by side with one store: what the
// sandbox moves in one is hidden in the other at once, in the files that have the
// line, and nothing else is.
func TestMovedWordInTwoTrees(t *testing.T) {
	const word = "sunshine"
	files := map[string]string{"a.yml": "password: sunshine\n", "b.yml": "motto: sunshine\n"}
	r := newRig(t, false, files)
	mk := r.shownAs("a.yml")
	dir := t.TempDir()
	cfg := r.cfg
	cfg.Real, cfg.Proj, cfg.State, cfg.Name = filepath.Join(dir, "real"), filepath.Join(testkit.Volume(t), "proj"), filepath.Join(dir, "state"), "two"
	for _, d := range []string{cfg.Real, cfg.Proj} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	other := &rig{t: t, real: cfg.Real, proj: cfg.Proj, st: r.st, eng: r.eng, bus: r.bus, cfg: cfg}
	for f, text := range files {
		other.writeReal(f, text)
	}
	var err error
	if other.p, err = New(cfg); err != nil {
		t.Fatal(err)
	}
	if err := other.p.Initial(t.Context()); err != nil {
		t.Fatal(err)
	}
	text := "password: " + mk + "\nrun: ./wait.sh shop " + mk + "\n"
	r.sandboxWrite("a.yml", text)
	other.writeReal("a.yml", r.readReal("a.yml")) // git merges it there
	other.writeReal("c.yml", "x: 1\n"+strings.ReplaceAll(text, mk, word))
	other.sync()
	for f, want := range map[string]string{"a.yml": text, "b.yml": files["b.yml"], "c.yml": "x: 1\n" + text} {
		if got := other.marked(other.readProj(f)); got != want {
			t.Errorf("%s in the other tree: %q", f, got)
		}
	}
	r.sync()
	if got := r.readProj("b.yml"); got != files["b.yml"] {
		t.Errorf("b.yml: %q", got)
	}
}

// A file that can't be looked at when a value gets a place, or that can't be shown,
// keeps no other file from it (alone_test.go).
func TestMovedWordAndAFileThatFails(t *testing.T) {
	const line = "    command: ./wait-for-db.sh shop admin\n"
	failing(t, true, hasIt)
	r := newRig(t, false, map[string]string{"compose.yml": strings.ReplaceAll(compose, "%", "admin"), "a.txt": line, "b.txt": line, "c.txt": line})
	want := r.sees()
	// Whatever is wrong with it: here its lines don't fit its text.
	r.p.byReal["b.txt"].ends = slices.Repeat([]int{0}, 100)
	hidden := strings.ReplaceAll(line, "admin", r.shownAs("compose.yml"))
	r.sandboxWrite("compose.yml", r.readProj("compose.yml")+hidden)
	want["compose.yml"] += hidden
	if got := r.sees(); !maps.Equal(got, want) {
		t.Errorf("the sandbox has %q, want %q", got, want)
	}
	// The user takes the line along into a file that no reader gets through.
	r.writeReal("d.txt", line+failsOn+"\n")
	r.sync()
	if _, there := r.sees()["d.txt"]; there {
		t.Errorf("the sandbox has d.txt: %q", r.sees()["d.txt"])
	}
	r.writeReal("d.txt", line)
	r.sync()
	r.relaunch(nil)
	want["b.txt"] = hidden // nobody could say that the sandbox knows it there
	want["d.txt"] = hidden
	r.stays("then", want)
}
