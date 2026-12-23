package fsproj

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/alarm"
	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// bigKey is a private key of n characters in lines: over 8 KiB the store
// doesn't hold it, and the projection shows a cut.
func bigKey(n int, seed uint64) string {
	var b strings.Builder
	for body := testkit.Entropy(n, seed); body != ""; {
		l := body[:min(64, len(body))]
		body = body[len(l):]
		b.WriteString(l + "\n")
	}
	return testkit.PrivateKey("RSA", strings.TrimSuffix(b.String(), "\n"))
}

// swap changes one place of a text; the place has to be there.
func swap(t *testing.T, s, old, new string) string {
	t.Helper()
	if strings.Count(s, old) != 1 {
		t.Fatalf("%q is not in the text once", old)
	}
	return strings.Replace(s, old, new, 1)
}

// setAside returns the sandbox's versions of f that the state directory
// holds.
func (r *rig) setAside(f string) []string {
	r.t.Helper()
	paths, err := filepath.Glob(filepath.Join(r.cfg.State, "conflicts", "*", f))
	if err != nil {
		r.t.Fatal(err)
	}
	var out []string
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			r.t.Fatal(err)
		}
		out = append(out, string(b))
	}
	return out
}

// An edit of a file with a cut in it arrives whole, and the text behind the
// cut stays where it was, byte for byte: what the same edit makes of the
// real file. The text once became the cut's own text on the real disk.
func TestEditAroundCutArrives(t *testing.T) {
	a, b := bigKey(9000, 1), bigKey(9000, 2)
	py := "import os\n\ndef test_one():\n    key = \"\"\"" + a + "\"\"\"  # a test's key\n    assert load(key)\n\ndef test_two():\n    pass\n"
	two := "first = 1\n# one\nk1 = \"\"\"" + a + "\"\"\"\nuse(k1)\n# two\nk2 = \"\"\"" + b + "\"\"\"\nuse(k2)\n# end\nlast = 1\n"
	// A key's header without a key, as in a parser's test, once hid all that
	// follows it, up to the end of the file. An edit arrives either way.
	header := "import pytest\n\ndef test_header():\n    key = b\"-----BEGIN PUBLIC KEY-----\" * 3\n    assert prepare(key)\n" +
		strings.Repeat("\ndef test_more():\n    assert prepare(b\"key\") is not None  # still a key\n", 200)
	many := "token: " + testkit.GitHub(11) + "\nkey: |\n" + bigKey(64*4500, 3) + "\nother: " + testkit.GitHub(12) + "\nmode: fast\nend: 1\n"
	crlf := func(s string) string { return strings.ReplaceAll(s, "\n", "\r\n") }
	for name, tc := range map[string]struct {
		real string
		edit func(string) string
	}{
		"a line appended": {py, func(s string) string { return s + "\ndef test_three():\n    pass\n" }},
		"a line appended behind the cut, no newline there": {"x = 1\n" + a, func(s string) string { return s + "\ny = 2\n" }},
		"a newline appended behind the cut":                {"x = 1\n" + a, func(s string) string { return s + "\n" }},
		"a line appended behind the cut":                   {"x = 1\n" + a + "\n", func(s string) string { return s + "y = 2\n" }},
		"the first line changed, the cut last":             {"x = 1\n" + a, func(s string) string { return swap(t, s, "x = 1", "x = 2") }},
		"the line above the cut changed":                   {py, func(s string) string { return swap(t, s, "test_one", "test_1") }},
		"the cut's line changed before it":                 {py, func(s string) string { return swap(t, s, "    key = ", "    pem = ") }},
		"the cut's line changed behind it":                 {py, func(s string) string { return swap(t, s, "  # a test's key", "") }},
		"the cut's line and the last line changed": {py, func(s string) string {
			return strings.TrimSuffix(swap(t, s, "    key = ", "    pem = "), "    pass\n") + "    assert True"
		}},
		"every other line written anew": {py, func(s string) string {
			i, j := strings.Index(s, "\"\"\""), strings.LastIndex(s, "\"\"\"")
			return "import sys\n\nKEY = " + s[i:j] + "\"\"\"\n\ndef test():\n    assert KEY\n"
		}},
		"a byte order mark set":               {py, func(s string) string { return "\ufeff" + s }},
		"two cuts, a line between":            {two, func(s string) string { return swap(t, s, "use(k1)", "check(k1)") }},
		"two cuts, the second's line changed": {two, func(s string) string { return swap(t, s, "k2 = ", "key2 = ") }},
		"two cuts, both lines changed":        {two, func(s string) string { return swap(t, swap(t, s, "k1 = ", "key1 = "), "k2 = ", "key2 = ") }},
		"two cuts, the parts swapped": {two, func(s string) string {
			one, sec, end := strings.Index(s, "# one\n"), strings.Index(s, "# two\n"), strings.Index(s, "# end\n")
			return s[:one] + s[sec:end] + s[one:sec] + s[end:]
		}},
		"two cuts, one part twice": {two, func(s string) string {
			one, sec := strings.Index(s, "# one\n"), strings.Index(s, "# two\n")
			return s[:sec] + s[one:]
		}},
		"two cuts in one line, swapped": {"pair(\"" + a + "\", \"" + b + "\")\nx = 1\n", func(s string) string {
			parts := strings.Split(s, "\"")
			parts[1], parts[3] = parts[3], parts[1]
			return strings.Join(parts, "\"")
		}},
		"CRLF, a line appended":          {crlf(py), func(s string) string { return s + "\r\ndef test_three():\r\n    pass\r\n" }},
		"CRLF, the cut's line changed":   {crlf(py), func(s string) string { return swap(t, s, "    key = ", "    pem = ") }},
		"CRLF, the cut at the end":       {crlf("x = 1\n" + a), func(s string) string { return s + "\r\ny = 2" }},
		"a header with no end, appended": {header, func(s string) string { return s + "\n" }},
		"a header with no end, line one": {header, func(s string) string { return swap(t, s, "import pytest\n", "import pytest  # noqa\n") }},
		// A word that reads as a part of a marker is cut where a password
		// stands, and is in clear elsewhere (a test of RuoYi-Vue3-FastAPI).
		"a word behind the cut, in clear too": {"rule = {'redact': True}\ncreate(detail={'password': 'redact'})\nx = 1\n",
			func(s string) string { return swap(t, s, "x = 1", "x = 2") }},
		"many lines behind the cut":       {many, func(s string) string { return swap(t, s, "mode: fast", "mode: slow") }},
		"many lines behind the cut, both": {many, func(s string) string { return swap(t, swap(t, s, "token: ", "tok: "), "key: |", "key: >") }},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, false, map[string]string{"f.txt": tc.real})
			seen := r.readProj("f.txt")
			if !strings.Contains(seen, detect.CutText) && !strings.HasPrefix(name, "a header") {
				t.Fatalf("no cut in the projection: %.300q", seen)
			}
			testkit.AssertNoLeak(t, seen, "the projection", a[40:120], b[40:120])
			r.sandboxWrite("f.txt", tc.edit(seen))
			if got, want := r.readReal("f.txt"), tc.edit(tc.real); got != want {
				t.Fatalf("the real file has %d bytes, want %d; it begins\n%.300q\nand ends\n%.200q", len(got), len(want), got, got[max(0, len(got)-200):])
			}
			if ev := append(r.events(alarm.Notice), r.events(alarm.Alarm)...); len(ev) > 0 {
				t.Errorf("events: %+v", ev)
			}
			// And once more, now that the first edit has been taken.
			r.sandboxWrite("f.txt", "# head\n"+r.readProj("f.txt"))
			if got, want := r.readReal("f.txt"), "# head\n"+tc.edit(tc.real); got != want {
				t.Fatalf("after a second edit the real file has %d bytes, want %d", len(got), len(want))
			}
		})
	}
}

// Often the file alone says that a text is a secret: a .env, or a list of
// users only PgBouncer's settings name. An edit around a cut arrives there
// too: whether its text would show is asked the way the file is projected.
func TestEditAroundCutInASecretFile(t *testing.T) {
	big := testkit.Entropy(9000, 6)
	for f, tc := range map[string]struct{ real, old, new string }{
		".env":       {"MODE=fast\nLICENSE_DATA=" + big + "\n", "MODE=fast", "MODE=slow"},
		"lists/prod": {"\"app\" \"" + big + "\"\n\"web\" \"\"\n", "\"web\"", "\"www\""},
	} {
		t.Run(f, func(t *testing.T) {
			r := newRig(t, false, map[string]string{f: tc.real, "pgbouncer.ini": "[pgbouncer]\nauth_file = lists/prod\n"})
			seen := r.readProj(f)
			testkit.AssertNoLeak(t, seen, "the projection", big[40:120])
			if !detect.CutPattern.MatchString(seen) {
				t.Fatalf("no cut in the projection: %.300q", seen)
			}
			r.sandboxWrite(f, swap(t, seen, tc.old, tc.new))
			if got, want := r.readReal(f), swap(t, tc.real, tc.old, tc.new); got != want {
				t.Fatalf("the real file has %d bytes, want %d; it begins\n%.100q", len(got), len(want), got)
			}
			if ev := append(r.events(alarm.Notice), r.events(alarm.Alarm)...); len(ev) > 0 {
				t.Errorf("events: %+v", ev)
			}
		})
	}
}

// The sandbox can't delete what it can't see. A change that would drop the
// text behind a cut is not taken where it does; the rest of the edit is,
// unless the file was written anew. The user is told once, and the sandbox
// sees the real file again.
func TestCutDroppedStays(t *testing.T) {
	a, b := bigKey(9000, 4), bigKey(9000, 5)
	py := "import os\nimport sys\n\ndef test_one():\n    key = \"\"\"" + a + "\"\"\"\n    assert load(key)\n\ndef test_two():\n    pass\n"
	two := "first = 1\nk1 = \"\"\"" + a + "\"\"\"\nuse(k1)\nk2 = \"\"\"" + b + "\"\"\"\nuse(k2)\nlast = 1\n"
	crlf := func(s string) string { return strings.ReplaceAll(s, "\n", "\r\n") }
	// without returns s without the lines from the one that holds from up
	// to the one that holds to.
	without := func(t *testing.T, s, from, to string) string {
		t.Helper()
		i, j := strings.Index(s, from), strings.Index(s, to)
		if i < 0 || j < i {
			t.Fatalf("no lines from %q to %q", from, to)
		}
		return s[:strings.LastIndex(s[:i], "\n")+1] + s[strings.LastIndex(s[:j], "\n")+1:]
	}
	for name, tc := range map[string]struct {
		real string
		edit func(*testing.T, string) string
		want string // "": the real file as it was
	}{
		"its line deleted": {py, func(t *testing.T, s string) string { return without(t, s, "    key", "    assert load") }, ""},
		"its line deleted, others changed": {py, func(t *testing.T, s string) string {
			return swap(t, swap(t, without(t, s, "    key", "    assert load"), "import sys\n", ""), "    pass\n", "    assert True")
		}, swap(t, swap(t, py, "import sys\n", ""), "    pass\n", "    assert True")},
		"its line deleted, the file's last": {"x = 1\ny = 2\nz = 3\n" + a + "\n", func(t *testing.T, s string) string {
			return swap(t, s[:strings.Index(s, detect.CutText)], "x = 1", "x = 3")
		}, "x = 3\ny = 2\nz = 3\n" + a + "\n"},
		"its line deleted, no newline at the end": {"x = 1\ny = 2\n" + a, func(t *testing.T, s string) string { return s[:strings.Index(s, detect.CutText)] }, ""},
		"its line deleted, CRLF": {crlf(py), func(t *testing.T, s string) string {
			return swap(t, without(t, s, "    key", "    assert load"), "import sys", "import re")
		}, swap(t, crlf(py), "import sys", "import re")},
		"its function deleted, others changed": {py, func(t *testing.T, s string) string {
			return swap(t, without(t, s, "def test_one", "def test_two"), "import os", "import re")
		}, swap(t, py, "import os", "import re")},
		"the cut replaced by a value": {py, func(t *testing.T, s string) string {
			i, j := strings.Index(s, detect.CutText), strings.LastIndex(s, "\"\"\"")
			return swap(t, s[:i]+"dummy"+s[j:], "import sys", "import re")
		}, swap(t, py, "import sys", "import re")},
		"the cut shortened": {py, func(t *testing.T, s string) string { return detect.CutPattern.ReplaceAllString(s, detect.CutText) }, ""},
		"another cut in its place": {py, func(t *testing.T, s string) string {
			return detect.CutPattern.ReplaceAllString(s, detect.CutText+"0123456789ab__")
		}, ""},
		"one of two deleted, the other's line changed": {two, func(t *testing.T, s string) string {
			return swap(t, without(t, s, "k1 = ", "use(k1)"), "k2 = ", "key2 = ")
		}, swap(t, two, "k2 = ", "key2 = ")},
		"both deleted":      {two, func(t *testing.T, s string) string { return "first = 1\nuse(k1)\nuse(k2)\nlast = 2\n" }, swap(t, two, "last = 1", "last = 2")},
		"written anew":      {py, func(t *testing.T, s string) string { return "import os\n\ndef test_new():\n    assert os\n" }, ""},
		"emptied":           {py, func(t *testing.T, s string) string { return "" }, ""},
		"no text any more":  {py, func(t *testing.T, s string) string { return randomBytes(9000, 10) }, ""},
		"one line, emptied": {a, func(t *testing.T, s string) string { return "" }, ""},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, false, map[string]string{"f.txt": tc.real})
			want := tc.want
			if want == "" {
				want = tc.real
			}
			p1 := tc.edit(t, r.readProj("f.txt"))
			r.p.quiet = time.Hour
			r.sandboxWrite("f.txt", p1)
			if got := r.readReal("f.txt"); got != want {
				t.Fatalf("the real file has %d bytes, want %d; it begins\n%.300q\nand ends\n%.200q", len(got), len(want), got, got[max(0, len(got)-200):])
			}
			// The sandbox may be writing still.
			if ev := r.events(alarm.Notice); len(ev) > 0 || r.readProj("f.txt") != p1 {
				t.Fatalf("not left alone at first: %+v", ev)
			}
			r.p.quiet = 0
			r.sync()
			r.sync()
			ev := r.events(alarm.Notice)
			if len(ev) != 1 || ev[0].Path != "f.txt" || !strings.Contains(ev[0].Kind, "the sandbox can't see") {
				t.Fatalf("events: %+v", ev)
			}
			if got := r.readReal("f.txt"); got != want {
				t.Fatalf("the real file changed after all: %d bytes, want %d", len(got), len(want))
			}
			res, err := r.eng.Redact(want, detect.ProfileDefault, store.Origin{Source: store.SourceFile})
			if err != nil {
				t.Fatal(err)
			}
			if got := r.readProj("f.txt"); got != res.Text || !strings.Contains(got, detect.CutText) {
				t.Fatalf("the sandbox doesn't see the real file: %.300q", got)
			}
			if kept := r.setAside("f.txt"); len(kept) != 1 || kept[0] != p1 {
				t.Fatalf("the sandbox's version is not in the state directory: %.300q", kept)
			}
		})
	}
}

// A program that writes the file empties it first: what is missing then is
// yet to come. The proxy neither tells the user nor takes the file from
// under the program.
func TestCutFileBeingWritten(t *testing.T) {
	a := bigKey(9000, 6)
	real := "one = 1\nkey = \"" + a + "\"\ntwo = 2\nthree = 3\n"
	r := newRig(t, false, map[string]string{"f.txt": real})
	seen := r.readProj("f.txt")
	f, err := os.OpenFile(filepath.Join(r.proj, "f.txt"), os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	next := swap(t, seen, "two = 2", "two = 4")
	for _, part := range []string{"", next[:4], next[4:30], next[30:]} {
		if _, err := f.WriteString(part); err != nil {
			t.Fatal(err)
		}
		r.sync()
		r.sync()
		if got := r.readReal("f.txt"); !strings.Contains(got, a) {
			t.Fatalf("the text is gone: %.200q", got)
		}
	}
	if got, want := r.readReal("f.txt"), swap(t, real, "two = 2", "two = 4"); got != want {
		t.Fatalf("got %d bytes, want %d: %.200q", len(got), len(want), got)
	}
	if ev := r.events(alarm.Notice); len(ev) > 0 {
		t.Fatalf("events: %+v", ev)
	}
}

// Run looks again once the time a file is left alone is over: the user is
// told then, not at some later change.
func TestCutDroppedIsToldSoon(t *testing.T) {
	r := newRig(t, false, map[string]string{"f.txt": "one = 1\n" + bigKey(9000, 7) + "\n"})
	r.p.cfg.Every, r.p.quiet = time.Hour, 500*time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.p.Run(ctx)
	time.Sleep(200 * time.Millisecond)
	os.WriteFile(filepath.Join(r.proj, "f.txt"), []byte("one = 1\n"), 0o644)
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if len(r.events(alarm.Notice)) > 0 {
			return
		}
	}
	t.Fatal("no event")
}

// In a JSON string the text behind a cut stands with the document's
// escapes, and comes back with them, also into a line the sandbox changed.
func TestCutInJSONComesBack(t *testing.T) {
	a := bigKey(9000, 8)
	raw := strings.NewReplacer("\n", `\u000a`, "/", `\/`).Replace(a)
	member := `"note":"a\/b \ud83d\ude00: ` + raw + `, \u00fcber"`
	line := `{"title":"caf\u00e9",` + member + `,"token":"` + testkit.GitHub(81) + `","n":1}` + "\n"
	pretty := "{\n  \"title\": \"caf\\u00e9\",\n  " + member + ",\n  \"n\": 1\n}\n"
	r := newRig(t, false, map[string]string{"line.json": line, "pretty.json": pretty})
	for _, f := range []string{"line.json", "pretty.json"} {
		if seen := r.readProj(f); !strings.Contains(seen, detect.CutText) || !json.Valid([]byte(seen)) {
			t.Fatalf("%s: no cut, or no JSON: %.300q", f, seen)
		}
	}
	r.sandboxWrite("pretty.json", swap(t, r.readProj("pretty.json"), `"n": 1`, `"n": 2`))
	if got := r.readReal("pretty.json"); got != swap(t, pretty, `"n": 1`, `"n": 2`) {
		t.Errorf("pretty.json: %.300q", got)
	}
	r.sandboxWrite("line.json", swap(t, r.readProj("line.json"), `"n":1`, `"n":2`))
	got := r.readReal("line.json")
	var was, is map[string]any
	if json.Unmarshal([]byte(swap(t, line, `"n":1`, `"n":2`)), &was) != nil || json.Unmarshal([]byte(got), &is) != nil || !reflect.DeepEqual(was, is) {
		t.Errorf("line.json holds other values: %.300q", got)
	}
	if !strings.Contains(got, raw) {
		t.Errorf("line.json: the text came back in another form: %.300q", got)
	}
	if ev := r.events(alarm.Notice); len(ev) > 0 {
		t.Errorf("events: %+v", ev)
	}
}

// The other ways a file comes back: none takes the text behind a cut off
// the disk.
func TestCutFileOtherWaysBack(t *testing.T) {
	a, b := bigKey(9000, 9), bigKey(9000, 10)
	real := "one = 1\nkey = \"" + a + "\"\ntwo = 2\n"
	other := "three = 3\nkey = \"" + b + "\"\nfour = 4\n"
	edit := func(s string) string { return swap(t, s, "two = 2", "two = 4") }
	type sandbox struct {
		*rig
		seen string // f.txt as projected
	}
	path := func(r *rig, f string) string { return filepath.Join(r.proj, f) }
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	trash := func(r *rig, f string) string {
		t.Helper()
		paths, _ := filepath.Glob(filepath.Join(r.cfg.State, "trash", "*", f))
		if len(paths) == 0 {
			t.Fatalf("%s is not in the trash", f)
		}
		b, err := os.ReadFile(paths[len(paths)-1])
		must(err)
		return string(b)
	}
	for name, tc := range map[string]struct {
		do      func(t *testing.T, s sandbox)
		want    string // f.txt on the real disk
		notices int    // events that name a cut
	}{
		// sed -i, and most editors.
		"a temporary file renamed over it": {func(t *testing.T, s sandbox) {
			must(os.WriteFile(path(s.rig, "sedXyz"), []byte(edit(s.seen)), 0o644))
			must(os.Rename(path(s.rig, "sedXyz"), path(s.rig, "f.txt")))
		}, edit(real), 0},
		"the same, seen half way": {func(t *testing.T, s sandbox) {
			s.sandboxWrite("sedXyz", edit(s.seen))
			testkit.AssertNoLeak(t, s.readReal("sedXyz"), "the temporary file", a[40:120])
			must(os.Rename(path(s.rig, "sedXyz"), path(s.rig, "f.txt")))
		}, edit(real), 1},
		"deleted and written again": {func(t *testing.T, s sandbox) {
			must(os.Remove(path(s.rig, "f.txt")))
			s.sync()
			if _, err := os.Stat(filepath.Join(s.real, "f.txt")); err == nil || trash(s.rig, "f.txt") != real {
				t.Fatal("the deleted file is not in the trash as it was")
			}
			s.sandboxWrite("f.txt", edit(s.seen))
		}, edit(real), 1},
		"deleted and written again in parts": {func(t *testing.T, s sandbox) {
			must(os.Remove(path(s.rig, "f.txt")))
			s.sync()
			s.sandboxWrite("f.txt", "one = 1\n")
			s.sandboxWrite("f.txt", edit(s.seen))
		}, edit(real), 1},
		"renamed and back": {func(t *testing.T, s sandbox) {
			must(os.Rename(path(s.rig, "f.txt"), path(s.rig, "g.txt")))
			s.sync()
			must(os.Rename(path(s.rig, "g.txt"), path(s.rig, "f.txt")))
		}, real, 2},
		// A cut is no way to bring a text into a file that didn't hold it.
		"renamed": {func(t *testing.T, s sandbox) {
			must(os.Rename(path(s.rig, "f.txt"), path(s.rig, "g.txt")))
			s.sync()
			if trash(s.rig, "f.txt") != real || s.readReal("g.txt") != s.seen {
				t.Errorf("trash and new file: %.100q %.300q", trash(s.rig, "f.txt"), s.readReal("g.txt"))
			}
		}, "", 2},
		"deleted, and written again without it": {func(t *testing.T, s sandbox) {
			must(os.Remove(path(s.rig, "f.txt")))
			s.sync()
			s.sandboxWrite("f.txt", "one = 1\n")
			if trash(s.rig, "f.txt") != real {
				t.Error("the deleted file is not in the trash as it was")
			}
		}, "one = 1\n", 1},
		"copied": {func(t *testing.T, s sandbox) {
			s.sandboxWrite("g.txt", s.seen)
			if got := s.readReal("g.txt"); got != s.seen {
				t.Errorf("the copy: %.300q", got)
			}
		}, real, 1},
		"another file moved over it": {func(t *testing.T, s sandbox) {
			must(os.Rename(path(s.rig, "other.txt"), path(s.rig, "f.txt")))
			s.sync()
			if trash(s.rig, "other.txt") != other {
				t.Error("the other file is not in the trash as it was")
			}
		}, real, 2},
		"another file copied over it": {func(t *testing.T, s sandbox) { s.sandboxWrite("f.txt", s.readProj("other.txt")) }, real, 1},
		// An older version, whose text was another, printed over the file.
		"an older version": {func(t *testing.T, s sandbox) {
			res, err := s.eng.Redact(strings.Replace(real, a, b, 1), detect.ProfileDefault, store.Origin{Source: store.SourceFile})
			must(err)
			s.sandboxWrite("f.txt", res.Text)
		}, real, 1},
		"a directory in its place": {func(t *testing.T, s sandbox) {
			must(os.Remove(path(s.rig, "f.txt")))
			must(os.Mkdir(path(s.rig, "f.txt"), 0o755))
			s.sync()
			if trash(s.rig, "f.txt") != real {
				t.Error("the deleted file is not in the trash as it was")
			}
		}, "", 1},
		"a link in its place": {func(t *testing.T, s sandbox) {
			must(os.Remove(path(s.rig, "f.txt")))
			must(os.Symlink("other.txt", path(s.rig, "f.txt")))
		}, real, 0},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, false, map[string]string{"f.txt": real, "other.txt": other})
			r.p.quiet = 0
			tc.do(t, sandbox{r, r.readProj("f.txt")})
			r.sync()
			r.sync()
			got, err := os.ReadFile(filepath.Join(r.real, "f.txt"))
			if string(got) != tc.want || err != nil && tc.want != "" {
				t.Errorf("f.txt has %d bytes, want %d (%v): %.300q", len(got), len(tc.want), err, got)
			}
			n := 0
			for _, e := range r.events(alarm.Notice) {
				if strings.Contains(e.Kind, "can't see") || strings.Contains(e.Kind, "a cut written") {
					n++
				}
			}
			if n != tc.notices {
				t.Errorf("%d notices, want %d: %+v", n, tc.notices, r.events(alarm.Notice))
			}
		})
	}
}

// Git runs on the real files, between two syncs (internal/gitexec): what it
// stashes, checks out and puts back is the text itself.
func TestCutFileThroughGit(t *testing.T) {
	a := bigKey(9000, 12)
	real := "one = 1\nkey = \"" + a + "\"\ntwo = 2\nthree = 3\n"
	r := newRig(t, true, map[string]string{"f.txt": real})
	git := func(args ...string) {
		t.Helper()
		r.sync()
		cmd := exec.Command("git", append([]string{"-C", r.real, "-c", "user.name=t", "-c", "user.email=t@example.com"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
		r.sync()
	}
	check := func(when, want string) {
		t.Helper()
		if got := r.readReal("f.txt"); got != want {
			t.Fatalf("%s: %d bytes, want %d: %.300q", when, len(got), len(want), got)
		}
		if seen := r.readProj("f.txt"); !strings.Contains(seen, detect.CutText) || strings.Contains(seen, a[40:104]) {
			t.Fatalf("%s: the projection is wrong: %.300q", when, seen)
		}
	}
	seen, edited := r.readProj("f.txt"), swap(t, real, "two = 2", "two = 4")
	r.sandboxWrite("f.txt", swap(t, seen, "two = 2", "two = 4"))
	git("stash")
	check("stash", real)
	git("stash", "pop")
	check("stash pop", edited)
	git("commit", "-qam", "two")
	git("checkout", "-q", "HEAD~1")
	check("checkout of the first commit", real)
	git("checkout", "-q", "-")
	check("back", edited)
	// With a change waiting that drops the cut: git sees the real file.
	r.sandboxWrite("f.txt", "one = 1\ntwo = 4\nthree = 3\n")
	git("stash")
	git("mv", "f.txt", "g.txt")
	git("mv", "g.txt", "f.txt")
	check("moved and back", edited)
}

// A cut brings back what the file held, and nothing else: not another
// file's text, and nothing of the text behind it is looked at as if the
// sandbox had written it.
func TestCutBringsNothingElse(t *testing.T) {
	tok := testkit.GitHub(13)
	a := strings.Replace(bigKey(9000, 14), "\n", "\n"+tok+"\n", 1)
	r := newRig(t, true, map[string]string{"held.txt": "one = 1\nkey = \"" + a + "\"\n", "app.env": "GITHUB_TOKEN=" + tok + "\n", "README.md": "# app\n"})
	cut := detect.CutPattern.FindString(r.readProj("held.txt"))
	if cut == "" || r.marker(tok) == "" {
		t.Fatal("no cut, or no marker")
	}
	r.sandboxWrite("held.txt", "two = 2\nkey2 = \""+cut+"\"\n")
	if got, want := r.readReal("held.txt"), "two = 2\nkey2 = \""+a+"\"\n"; got != want {
		t.Fatalf("held.txt: %d bytes, want %d", len(got), len(want))
	}
	if ev := append(r.events(alarm.Notice), r.events(alarm.Alarm)...); len(ev) > 0 {
		t.Fatalf("the sandbox was taken to have written the hidden text: %+v", ev)
	}
	r.sandboxWrite("README.md", "# app\nkey: "+cut+"\nand "+cut+"\n")
	if got := r.readReal("README.md"); got != "# app\nkey: "+cut+"\nand "+cut+"\n" {
		t.Fatalf("README.md: %.300q", got)
	}
	ev := r.events(alarm.Notice)
	if len(ev) != 1 || ev[0].Path != "README.md" || !strings.Contains(ev[0].Kind, "stays a cut") {
		t.Fatalf("events: %+v", ev)
	}
	// Cut text nobody made stands for nothing, in either file.
	r.sandboxWrite("held.txt", r.readProj("held.txt")+"# "+detect.CutText+"\n")
	if got := r.readReal("held.txt"); got != "two = 2\nkey2 = \""+a+"\"\n# "+detect.CutText+"\n" {
		t.Fatalf("held.txt: %d bytes", len(got))
	}
}

// Nor does it bring back what the user took out: once the user has written a
// file anew that the sandbox had deleted, its old cuts stand for nothing.
func TestCutOfAFileWrittenAnew(t *testing.T) {
	old := "one = 1\nkey = \"" + bigKey(9000, 15) + "\"\n"
	r := newRig(t, false, map[string]string{"f.txt": old})
	seen := r.readProj("f.txt")
	remove := func() {
		if err := os.Remove(filepath.Join(r.proj, "f.txt")); err != nil {
			t.Fatal(err)
		}
		r.sync()
	}
	remove()
	r.writeReal("f.txt", "one = 1\nkey = \"\"\n")
	r.sync()
	remove()
	r.sandboxWrite("f.txt", seen)
	if got := r.readReal("f.txt"); got != seen {
		t.Fatalf("the real file has %d bytes, want the sandbox's %d: %.100q", len(got), len(seen), got)
	}
}

// The store doesn't hold the text behind a cut: only what stands around it
// says that it is a secret, and the sandbox can write that. A change after
// which the projection would show the text is not taken, so that no later
// launch shows it either.
func TestCutStaysHidden(t *testing.T) {
	val := testkit.Entropy(9000, 15)
	var b strings.Builder
	for body := testkit.Entropy(64*300, 16); body != ""; body = body[64:] {
		b.WriteString("    " + body[:64] + "\n")
	}
	block := strings.TrimSpace(b.String())
	js := "{\n  \"a\": 1,\n  \"password\": \"" + val + "\",\n  \"b\": 2\n}\n"
	// Text that reads as such is known by its name only, not by its pieces.
	words := strings.Repeat("The quick brown fox jumps over the lazy dog and keeps running. ", 150)
	text := strings.Replace(js, val, words, 1)
	yaml := "a: 1\ndata: |\n    " + block + "\nb: 2\n"
	for name, tc := range map[string]struct {
		file, real string
		edit       func(*testing.T, string) string
		taken      bool
	}{
		"a name that is no secret's": {"f.json", js, func(t *testing.T, s string) string { return swap(t, s, "password", "note") }, true},
		"a second one, under such a name": {"f.json", js, func(t *testing.T, s string) string {
			c := detect.CutPattern.FindString(s)
			if c == "" { // the real file, with the text
				c = val
			}
			return swap(t, s, "\"b\": 2", "\"note\": \""+c+"\"")
		}, true},
		"no JSON any more":                    {"f.json", js, func(t *testing.T, s string) string { return swap(t, s, "2\n}", "2\n") }, true},
		"the first line in the block no more": {"f.yaml", yaml, func(t *testing.T, s string) string { return swap(t, s, "    __", "    x.y __") }, false},
		"text, under a name that is none":     {"f.json", text, func(t *testing.T, s string) string { return swap(t, s, "password", "note") }, false},
		"text, in no JSON any more":           {"f.json", text, func(t *testing.T, s string) string { return swap(t, s, "\"password\": \"", "") }, false},
		"text, under another secret's name":   {"f.json", text, func(t *testing.T, s string) string { return swap(t, s, "password", "db_password") }, true},
		"another secret's name":               {"f.json", js, func(t *testing.T, s string) string { return swap(t, s, "password", "db_password") }, true},
		"another member":                      {"f.json", js, func(t *testing.T, s string) string { return swap(t, s, "\"b\": 2", "\"b\": 3") }, true},
		"a line above the block":              {"f.yaml", yaml, func(t *testing.T, s string) string { return swap(t, s, "data: |", "info: |") }, true},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, false, map[string]string{tc.file: tc.real})
			r.p.quiet = 0
			seen := r.readProj(tc.file)
			hidden := func(when string) {
				t.Helper()
				testkit.AssertNoLeak(t, r.readProj(tc.file), when, val[100:140], val[8000:8040], block[10:50], block[9000:9040], words[100:140])
			}
			hidden("the projection")
			r.sandboxWrite(tc.file, tc.edit(t, seen))
			want, notices := tc.real, 1
			if tc.taken {
				want, notices = tc.edit(t, tc.real), 0
			}
			if got := r.readReal(tc.file); got != want {
				t.Fatalf("the real file has %d bytes, want %d: %.300q", len(got), len(want), got)
			}
			if ev := r.events(alarm.Notice); len(ev) != notices {
				t.Errorf("events: %+v", ev)
			}
			r.relaunch(nil)
			hidden("the projection of the next launch")
			if tc.taken {
				return
			}
			// Deleted and written again like this, it is a new file with a cut.
			os.Remove(filepath.Join(r.proj, tc.file))
			r.sync()
			r.sandboxWrite(tc.file, tc.edit(t, seen))
			if got := r.readReal(tc.file); got != tc.edit(t, seen) {
				t.Errorf("written again: the real file has %d bytes: %.300q", len(got), got)
			}
			if ev := r.events(alarm.Notice); len(ev) != 3 || !strings.Contains(ev[1].Kind, "was deleted") || !strings.Contains(ev[2].Kind, "stays a cut") {
				t.Errorf("written again: events: %+v", ev)
			}
		})
	}
}

// Whether a change shows the text behind a cut is asked of the same scan
// that makes the projection, with all it goes by, the file's name included:
// what is a secret in a string of a program may be none beside it.
func TestCutOutOfItsString(t *testing.T) {
	val := testkit.Entropy(9000, 17)
	for file, edit := range map[string][2]string{
		"a.py": {`H = {"Authorization": "Bearer ` + val + `"}` + "\n", "H = {}\nAuthorization: Bearer %s\n"},
		"a.js": {`const h = { 'X-Api-Key': '` + val + `' }` + "\n", "const h = {}\nX-Api-Key: %s\n"},
		"a.md": {"Send `X-Api-Key: " + val + "` with it.\n", "Send %s with it.\n"},
	} {
		r := newRig(t, false, map[string]string{file: edit[0]})
		r.p.quiet = 0
		c := detect.CutPattern.FindString(r.readProj(file))
		if c == "" {
			t.Fatalf("%s: no cut: %.200q", file, r.readProj(file))
		}
		r.sandboxWrite(file, strings.Replace(edit[1], "%s", c, 1))
		if !strings.Contains(r.readReal(file), val) {
			t.Errorf("%s: the text is gone: %.200q", file, r.readReal(file))
		}
		r.relaunch(nil)
		testkit.AssertNoLeak(t, r.readProj(file), file, val[100:140], val[8000:8040])
	}
}

// A launch knows nothing of what the sandbox did in the last one: the text
// is in the real file still, or in the trash.
func TestCutFileAfterRestart(t *testing.T) {
	a := bigKey(9000, 17)
	real := "one = 1\nkey = \"" + a + "\"\ntwo = 2\nthree = 3\n"
	without := "one = 1\ntwo = 2\nthree = 3\n"
	inTrash := func(r *rig) bool {
		paths, _ := filepath.Glob(filepath.Join(r.cfg.State, "trash", "*", "f.txt"))
		return slices.ContainsFunc(paths, func(p string) bool { b, _ := os.ReadFile(p); return string(b) == real })
	}
	old := func(st *store.Store) { // the store of a version that had no limit
		if _, err := st.Register(a, marker.PrivateKey, store.Origin{Source: store.SourceFile, Ref: "f.txt"}); err != nil {
			t.Fatal(err)
		}
	}
	for name, tc := range map[string]struct {
		do   func(r *rig, seen string)
		want string // "": the file has the cut, and the trash the text
	}{
		"a change that drops it waits": {func(r *rig, seen string) {
			r.p.quiet = time.Hour
			r.sandboxWrite("f.txt", without)
			r.relaunch(nil)
		}, real},
		"a change waits, and is made again": {func(r *rig, seen string) {
			r.p.quiet = time.Hour
			r.sandboxWrite("f.txt", without)
			r.relaunch(nil)
			r.p.quiet = 0
			r.sandboxWrite("f.txt", without)
		}, real},
		"a line with the last launch's cut": {func(r *rig, seen string) {
			r.relaunch(nil)
			r.sandboxWrite("f.txt", swap(t, seen, "key = ", "pem = "))
		}, swap(t, real, "key = ", "pem = ")},
		"deleted, then written again": {func(r *rig, seen string) {
			os.Remove(filepath.Join(r.proj, "f.txt"))
			r.sync()
			r.relaunch(nil)
			r.sandboxWrite("f.txt", seen)
		}, ""},
		"a store that holds the text": {func(r *rig, seen string) {
			r.relaunch(old)
			r.sandboxWrite("f.txt", swap(t, r.readProj("f.txt"), "key = ", "pem = "))
		}, swap(t, real, "key = ", "pem = ")},
		"such a store, the text's marker in the cut's place": {func(r *rig, seen string) {
			r.relaunch(old)
			r.p.quiet = 0
			r.sandboxWrite("f.txt", detect.CutPattern.ReplaceAllString(seen, r.marker(a)))
		}, real},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, false, map[string]string{"f.txt": real})
			seen := r.readProj("f.txt")
			tc.do(r, seen)
			r.sync()
			want := tc.want
			if want == "" {
				want = seen
				if !inTrash(r) {
					t.Error("the text is not in the trash")
				}
			}
			if got := r.readReal("f.txt"); got != want {
				t.Errorf("the real file has %d bytes, want %d: %.300q", len(got), len(want), got)
			}
			if got := r.readProj("f.txt"); !strings.Contains(got, detect.CutText) || strings.Contains(got, a[40:104]) {
				t.Errorf("the projection is wrong: %.300q", got)
			}
		})
	}
}

// Nothing kept in the state directory is written over: a file deleted, or
// in conflict, more than once in a second is there every time.
func TestStateKeepsEveryVersion(t *testing.T) {
	r := newRig(t, false, map[string]string{"d": "one\n", "c.txt": "0\n"})
	remove := func() {
		t.Helper()
		if err := os.RemoveAll(filepath.Join(r.proj, "d")); err != nil {
			t.Fatal(err)
		}
		r.sync()
	}
	remove()
	for _, f := range []string{"d", "d", "d/e", "d/e", "d/e/f"} {
		r.sandboxWrite(f, f+" once more\n")
		remove()
	}
	for _, v := range []string{"1\n", "2\n", "3\n"} {
		r.writeReal("c.txt", "real "+v)
		r.sandboxWrite("c.txt", v)
	}
	kept := func(dir string) []string {
		var out []string
		filepath.WalkDir(filepath.Join(r.cfg.State, dir), func(p string, d os.DirEntry, err error) error {
			if err == nil && d.Type().IsRegular() {
				b, _ := os.ReadFile(p)
				out = append(out, string(b))
			}
			return nil
		})
		slices.Sort(out)
		return out
	}
	if got, want := kept("trash"), []string{"d once more\n", "d once more\n", "d/e once more\n", "d/e once more\n", "d/e/f once more\n", "one\n"}; !slices.Equal(got, want) {
		t.Errorf("the trash holds %q, want %q", got, want)
	}
	if got, want := kept("conflicts"), []string{"1\n", "2\n", "3\n"}; !slices.Equal(got, want) {
		t.Errorf("conflicts holds %q, want %q", got, want)
	}
}

// The user saves a file while the sandbox's change of it is worked on: what
// they saved stays on the real disk. A large file takes a while there, and
// the write at its end once went over a save it hadn't seen.
func TestUserSavesMeanwhile(t *testing.T) {
	tok := testkit.GitHub(85)
	const old, saved = "one = 1\ntwo = 2\n", "one = 1\ntwo = 2\nthree = 'just now'\n"
	r := newRig(t, false, map[string]string{"a.py": old, "gone.py": old, "b.env": "TOKEN=" + tok + "\n"})
	var save func() // when the first alarm is raised, in the middle of a pass
	r.p.cfg.Alarms = alarm.New(alarm.Config{FreezeAfter: 100, Log: r.cfg.Log, Now: func() time.Time {
		if f := save; f != nil {
			save = nil
			f()
		}
		return time.Now()
	}})
	for _, f := range []string{"a.py", "new.py"} {
		save = func() { r.writeReal(f, saved) }
		r.sandboxWrite(f, "one = 1\ntwo = '"+tok+"'\n")
		if save != nil {
			t.Fatalf("%s: nothing was saved meanwhile", f)
		}
		r.sync()
		if got := r.readReal(f); got != saved {
			t.Errorf("%s: %q, not what the user saved", f, got)
		}
		if got := r.readProj(f); got != saved {
			t.Errorf("%s: the sandbox sees %q", f, got)
		}
	}
	if got := r.setAside("a.py"); len(got) != 1 {
		t.Errorf("%d copies of the sandbox's version", len(got))
	}
	// Deleted by the sandbox, and saved just before the real file goes too.
	e := r.p.byReal["gone.py"]
	os.Remove(filepath.Join(r.proj, "gone.py"))
	r.writeReal("gone.py", saved)
	if err := r.p.trash(e); err != nil {
		t.Fatal(err)
	}
	r.sync()
	if got := r.readReal("gone.py"); got != saved || r.readProj("gone.py") != saved {
		t.Errorf("gone.py: %q, not what the user saved", got)
	}
}

// A large value in clear in what the sandbox writes is told of once for a
// file, however many lines hold a part of it, and stays: as a cut its text
// would be lost, and no marker gives it back. The next session sees it cut.
func TestLargeValueTheSandboxWrites(t *testing.T) {
	v, made := testkit.Entropy(9000, 61), testkit.Entropy(9000, 62)
	key := bigKey(9000, 63)
	r := newRig(t, false, map[string]string{".env.prod": "APP_BLOB=" + v + "\n", "key.pem": key + "\n", "a.txt": "one\n"})
	told := func(when string, want ...string) {
		t.Helper()
		var got []string
		for _, e := range r.events(alarm.Alarm) {
			got = append(got, fmt.Sprintf("%s: %s, %d", e.Path, e.Kind, e.Count))
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: alarms %q, want %q", when, got, want)
		}
	}
	quoted := "> " + strings.ReplaceAll(key, "\n", "\n> ") + "\n"
	a := "one\nsee " + v + "\nand " + v + "\n" + quoted
	r.sandboxWrite("a.txt", a)
	if got := r.readReal("a.txt"); got != a {
		t.Errorf("the real file has %d bytes, want %d: %.200q", len(got), len(a), got)
	}
	want := slices.Repeat([]string{"a.txt: known value written to a file, 1"}, 2) // the value, the key
	told("a copy of the file's", want...)
	// One the sandbox made is known when it is seen elsewhere, in the output
	// of a command, say: then the projection shows it no more.
	r.sandboxWrite("made.txt", "see "+made+"\nand "+made+"\n")
	told("one it made", want...)
	if _, err := r.p.cfg.Engine.Redact(`{"password": "`+made+`"}`, detect.ProfileDefault, store.Origin{Source: store.SourceSandbox}); err != nil {
		t.Fatal(err)
	}
	r.sync()
	told("one it made, known now", append(want, "made.txt: a value the sandbox wrote became known, 1")...)
	testkit.AssertNoLeak(t, r.readProj("made.txt"), "the projection", made)
	if got := r.readReal("made.txt"); strings.Count(got, made) != 2 {
		t.Errorf("the sandbox's own value is gone: %.200q", got)
	}
	r.relaunch(nil)
	testkit.AssertNoLeak(t, r.readProj("made.txt")+r.readProj("a.txt"), "the next session's projection", made, v, key[2000:2060])
}

// A large value the user says is no secret is in the projection from the next
// change on, and the sandbox can change it as any text.
func TestLargeValueLifted(t *testing.T) {
	v, w := testkit.Entropy(9000, 64), testkit.Entropy(9000, 65)
	env, notes := "LOGO="+v+"\nBLOB="+w+"\n", "the logo is "+v+"\n"
	r := newRig(t, false, map[string]string{".env.prod": env, "notes.txt": notes})
	testkit.AssertNoLeak(t, r.readProj(".env.prod")+r.readProj("notes.txt"), "the projection", v, w)
	if err := r.st.Exempt(r.st.ID(v)); err != nil {
		t.Fatal(err)
	}
	r.sync()
	if got := r.readProj("notes.txt"); got != notes {
		t.Errorf("notes.txt: %.200q", got)
	}
	got := r.readProj(".env.prod")
	if !strings.HasPrefix(got, "LOGO="+v+"\nBLOB="+detect.CutText) {
		t.Errorf(".env.prod: %.200q", got)
	}
	testkit.AssertNoLeak(t, got, ".env.prod", w)
	r.sandboxWrite(".env.prod", strings.Replace(got, v, "none", 1))
	if real := r.readReal(".env.prod"); real != "LOGO=none\nBLOB="+w+"\n" {
		t.Errorf("the real .env.prod: %.200q", real)
	}
	if ev := append(r.events(alarm.Alarm), r.events(alarm.Notice)...); len(ev) != 0 {
		t.Errorf("events: %+v", ev)
	}
}

// A file made to have a cut on every line takes no longer than another: from
// some number on, a change of it is not taken. The user is told, and the text
// behind the cuts stays where it was.
func TestFileOfCuts(t *testing.T) {
	file := func(n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, "password: redacted_cut%dx\n", i)
		}
		return b.String()
	}
	for _, c := range []struct {
		n     int
		taken bool
	}{{mostCuts, true}, {mostCuts + 1, false}} {
		r := newRig(t, false, map[string]string{"a.yml": file(c.n)})
		r.p.quiet = 0
		r.sandboxWrite("a.yml", "a: 1\n"+r.readProj("a.yml"))
		want, aside := "a: 1\n"+file(c.n), 0
		if !c.taken {
			want, aside = file(c.n), 1
		}
		if got := r.readReal("a.yml"); got != want {
			t.Errorf("%d cuts: the real file begins with %.40q", c.n, got)
		}
		if n := len(r.setAside("a.yml")); n != aside || len(r.events(alarm.Notice)) != aside {
			t.Errorf("%d cuts: %d versions set aside, %+v", c.n, n, r.bus.Recent(0))
		}
		// The user turns the file round, and a line of the sandbox's is taken
		// or not as before.
		lines := strings.SplitAfter(strings.TrimSuffix(r.readReal("a.yml"), "\n"), "\n")
		lines[len(lines)-1] += "\n"
		slices.Reverse(lines)
		turned := strings.Join(lines, "")
		r.writeReal("a.yml", turned)
		r.sync()
		r.sandboxWrite("a.yml", r.readProj("a.yml")+"b: 1\n")
		if got := r.readReal("a.yml"); (got == turned+"b: 1\n") != c.taken || !c.taken && got != turned {
			t.Errorf("%d cuts, turned round: the real file ends with %q", c.n, got[max(0, len(got)-40):])
		}
	}
}
