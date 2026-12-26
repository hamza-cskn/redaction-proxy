package detect

import (
	"strings"
	"testing"
	"time"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// moveLast notes that the last word in text, the content of file, was put there
// by its marker, and returns its ID.
func moveLast(t *testing.T, e *Engine, st *store.Store, word, file, text string) string {
	t.Helper()
	if _, err := e.Redact("password: "+word+"\n", ProfileDefault, fromFile); err != nil {
		t.Fatal(err)
	}
	en, ok := st.Find(word)
	if !ok || !InPlaceOnly(en) {
		t.Fatalf("%q is not hidden in its place only", word)
	}
	i := strings.LastIndex(text, word)
	at, how, err := e.PlaceOf(text, i, i+len(word))
	if err != nil {
		t.Fatal(err)
	}
	if isNew, ok := st.Move(en.ID, file, how, at); !isNew || !ok {
		t.Fatalf("%q: not moved", text)
	}
	return en.ID
}

// A place is known by the letters next to the value: on one side, if they are
// enough, or by the lines around a line that says nothing by itself. Too little
// of it left is a place that nobody knows.
func TestPlaceIsKnown(t *testing.T) {
	const list, options = "names:\n- first one\n- admin\n- second one\n", "./start.sh shopservice admin --interactive\n"
	for _, c := range []struct {
		what, was, file, now string // the word was put in the file a
		want                 store.Seen
	}{
		{"the same line in another file", options, "b", "a: 1\n  " + options + "c: 2\n", store.ByPlace},
		{"with other signs and spaces", "test: [\"CMD\", \"curl\", \"-u\", \"shop:admin\"]\n", "b", "test: CMD curl -u shop admin\n", store.ByPlace},
		{"another text behind it", options, "b", "./start.sh shopservice admin and so on\n", store.ByPlace},
		{"another text in front of it", options, "b", "run as admin --interactive\n", store.ByPlace},
		{"other texts on both sides", options, "b", "from project.contrib import admin # the site\n", store.InClear},
		{"the same in the file", options, "a", "from project.contrib import admin # the site\n", store.ByFile},
		{"a bare item in the same list", list, "b", "x: 1\n" + list, store.ByPlace},
		{"with other indents", list, "b", "  names:\n    - first one\n    - admin\n    - second one\n", store.ByPlace},
		{"in another list", list, "b", "roles:\n- editor here\n- admin\n- nobody else\n", store.InClear},
		{"in the file, with other items", list, "a", "names:\n- 1st of them\n- admin\n- 2nd of them\n", store.ByPlace},
		{"in the file, in another list", list, "a", "roles:\n- editor here\n- admin\n- nobody else\n", store.ByFile},
		{"a short key in the same block", "db:\n  pw: admin\nx: 1\n", "a", "db:\n  host: example\n  pw: admin\ny: 22222222\n", store.ByPlace},
		{"the same in another file", "db:\n  pw: admin\nx: 1\n", "b", "db:\n  host: example\n  pw: admin\ny: 22222222\n", store.InClear},
		{"between letters, as it was put", "mysqldump -padmin shop\n", "a", "other-tool -padmin for all of it\n", store.ByFile},
		{"between others", "mysqldump -padmin shop\n", "a", "image: phpmyadmin:5\n", store.InClear},
		{"as a word", "mysqldump -padmin shop\n", "a", "image: admin for all of it\n", store.ByFile},
		{"a conflict around it", list, "b", "names:\n- first one\n<<<<<<< HEAD\n- admin\n=======\n- x\n>>>>>>> 1234abc (a subject)\n- second one\n", store.ByPlace},
		{"in the file", "db:\n  pw: admin\nx: 1\n", "a", "db:\n  host: example\n<<<<<<< HEAD\n  pw: admin\n=======\n  pw: x\n>>>>>>> 1234abc (a subject)\n", store.ByPlace},
		{"another conflict", "names:\n<<<<<<< HEAD\n- admin\n=======\n- x\n>>>>>>> 1234abc (a subject)\n", "b", "roles:\n<<<<<<< HEAD\n- editor\n=======\n- admin\n>>>>>>> 1234abc (a subject)\n", store.InClear},
		{"a file that git reads itself", options, "x/.mailmap", options, store.InClear},
		{"no file's", options, NoPlaces, options, store.InClear},
		{"a file that nobody can name", options, "", options, store.ByPlace},
		{"another line of one", options, "", "from project.contrib import admin # the site\n", store.ByFile},
		{"a file with little in it", "a\nadmin\nb\n", "b", "a\nadmin\nc\n", store.InClear},
		{"the same file", "a\nadmin\nb\n", "b", "a\nadmin\nb", store.ByPlace},
		{"letters that are not ASCII", "parola için yönetici admin şimdi\n", "b", "# için yönetici admin\n", store.ByPlace},
	} {
		e, st := newEngine(t, Config{})
		id := moveLast(t, e, st, "admin", "a", c.was)
		at := e.movedIn(c.now, everything, false, c.file)
		if len(at) != 1 || at[0].ID != id || at[0].Seen != c.want || c.now[at[0].Start:at[0].End] != "admin" {
			t.Errorf("%s: %+v, want %v", c.what, at, c.want)
		}
	}
}

// Of what git prints only the line can be told, and its file.
func TestMovedShown(t *testing.T) {
	const command, item = "    command: ./wait-for-db.sh shop admin\n", "    - admin\n"
	e, st := newEngine(t, Config{})
	id := moveLast(t, e, st, "admin", "a", "a: 1\n"+command)
	moveLast(t, e, st, "admin", "a", "names:\n"+item)
	mk := marker.Format(marker.Password, id)
	hide := func(text string) string { return strings.ReplaceAll(text, "admin", mk) }
	for _, c := range []struct {
		what, text string
		alone      bool
		files      []string
		want       string
	}{
		{"the line", command, true, []string{"b"}, hide(command)},
		{"a bare one of the file", item, true, []string{"b", "a"}, hide(item)},
		{"of another file", item, true, []string{"b"}, item},
		{"of any file", item, true, []string{""}, hide(item)},
		{"a file", "admin: 1\n" + command, false, []string{"b"}, "admin: 1\n" + hide(command)},
		{"what holds it", "admin: 1\n" + command, false, []string{"a"}, hide("admin: 1\n" + command)},
		{"a marker", hide(command), true, []string{"a"}, hide(command)},
		{"nothing", "x\n", true, []string{"a"}, "x\n"},
	} {
		cuts, err := e.MovedShown(c.text, [][2]int{{0, len(c.text)}}, c.alone, c.files...)
		got, last := "", 0
		for _, cut := range cuts {
			got, last = got+c.text[last:cut.Start]+cut.By, cut.End
		}
		if got += c.text[last:]; got != c.want || err != nil {
			t.Errorf("%s: %q, %v", c.what, got, err)
		}
	}
	// Only what somebody sees of it.
	if cuts, err := e.MovedShown(command+command, [][2]int{{len(command), 2 * len(command)}}, false, "b"); err != nil || len(cuts) != 1 || cuts[0].Start < len(command) {
		t.Errorf("the second line: %+v, %v", cuts, err)
	}
	// In a file the rules hide the rest, and a number in JSON stays one.
	res, err := e.RedactFile("a", "password: admin\n"+command, ProfileDefault, store.Origin{Source: store.SourceFile, Ref: "a"})
	if want := hide("password: admin\n" + command); err != nil || res.Text != want || res.Real() != "password: admin\n"+command {
		t.Errorf("by a rule and by its place: %q, %v", res.Text, err)
	}
	pin := marker.Format(marker.Password, moveLast(t, e, st, "48213", "a.json", "{\"door code\": \"the door has 48213\"}"))
	text := "{\"door code\": \"the door has 48213\", \"port\": 48213}\n"
	if res, err = e.RedactFile("a.json", text, ProfileDefault, store.Origin{Source: store.SourceFile, Ref: "a.json"}); err != nil || res.Text != strings.Replace(text, "48213", pin, 1) {
		t.Errorf("a number in JSON: %q, %v", res.Text, err)
	}
}

// git can print one line each of many versions of a long file, and the word can be
// on every line of it. Only what is shown is looked at: the rest took ten times as
// long, a second for 100,000 words.
func TestMovedShownTakesNoTimeForTheRest(t *testing.T) {
	e, st := newEngine(t, Config{})
	moveLast(t, e, st, "admin", "a", "a: 1\n    command: ./wait-for-db.sh shop admin\n")
	text := strings.Repeat("path('admin/', admin.site.urls),\n", 20000)
	took := func(shown [2]int) time.Duration {
		best := time.Hour
		for range 3 {
			start := testkit.Spent()
			if _, err := e.MovedShown(text, [][2]int{shown}, false, "b"); err != nil {
				t.Fatal(err)
			}
			best = min(best, testkit.Spent()-start)
		}
		return best
	}
	if one, all := took([2]int{100, 140}), took([2]int{0, len(text)}); one > all/3 {
		t.Errorf("one line took %v, all of them %v", one, all)
	}
}
