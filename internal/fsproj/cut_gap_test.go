package fsproj

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/alarm"
	"redactproxy/internal/testkit"
)

// What is open in how the projection treats large text, and changes that
// can't be taken. A case says what should happen; the mark says that it
// doesn't yet (testkit.Check).

// A value over 8 KiB is no entry of the store, and what stands around it may
// say no more that it is a secret. It is known by its pieces, as a smaller one
// is by itself: at once, and in the next session.
func TestLargeValueLosesItsPlace(t *testing.T) {
	wrap := func(v string) string {
		var b strings.Builder
		for ; v != ""; v = v[min(76, len(v)):] {
			b.WriteString("  " + v[:min(76, len(v))] + "\n")
		}
		return b.String()
	}
	plain := func(v string) string { return v }
	for name, tc := range map[string]struct {
		file, real string // §: the value
		to, then   string // what the user makes of it, and its new name
		form       func(string) string
	}{
		"a secret file gets an ordinary name": {".env.prod", "APP_BLOB=§\n", "notes.txt", "APP_BLOB=§\n", plain},
		"a secret file becomes source code":   {".env.prod", "APP_BLOB=§\n", "env.go", "APP_BLOB=§\n", plain},
		"a JSON file gets a syntax error":     {"conf.json", "{\n  \"password\": \"§\"\n}\n", "conf.json", "{\n  \"password\": \"§\",\n}\n", plain},
		"a line of it is copied":              {".env.prod", "APP_BLOB=§\n", "notes.txt", "see §, it is new\n", plain},
		"a wrapped one gets another name":     {".env.yaml", "blob: |\n§n: 1\n", "notes.txt", "blob: |\n§n: 1\n", wrap},
		"it is wrapped and quoted":            {".env.prod", "APP_BLOB=§\n", "notes.md", "§\n", func(v string) string { return strings.ReplaceAll(wrap(v), "  ", "> ") }},
	} {
		for _, n := range []int{4000, 9000} {
			for _, next := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s, %d characters, next session %v", name, n, next), func(t *testing.T) {
					v := testkit.Entropy(n, 95)
					was := strings.Replace(tc.real, "§", v, 1)
					if name == "a wrapped one gets another name" {
						was = strings.Replace(tc.real, "§", wrap(v), 1)
					}
					r := newRig(t, false, map[string]string{tc.file: was})
					testkit.AssertNoLeak(t, r.readProj(tc.file), "the projection", v)
					if err := os.Remove(filepath.Join(r.real, tc.file)); err != nil {
						t.Fatal(err)
					}
					r.writeReal(tc.to, strings.Replace(tc.then, "§", tc.form(v), 1))
					if next {
						r.relaunch(nil)
					} else {
						r.sync()
					}
					testkit.AssertNoLeak(t, r.readProj(tc.to), tc.to, v)
				})
			}
		}
	}
}

// What the sandbox did reaches the real side or, where both sides did
// something, is set aside in the state directory: a case says which of the
// two it should be.
func TestSandboxChangeArrivesOrIsKept(t *testing.T) {
	v := testkit.Entropy(9000, 96)
	arrives := func(f, want string) func(*rig) bool {
		return func(r *rig) bool {
			b, err := os.ReadFile(filepath.Join(r.real, f))
			return err == nil && string(b) == want
		}
	}
	aside := func(f, want string) func(*rig) bool {
		return func(r *rig) bool { return slices.Contains(r.setAside(f), want) }
	}
	remove := func(r *rig, f string) {
		t.Helper()
		if err := os.RemoveAll(filepath.Join(r.proj, f)); err != nil {
			t.Fatal(err)
		}
	}
	type scenario struct {
		gap   testkit.Gap
		files map[string]string
		do    func(r *rig)
		ok    func(r *rig) bool
	}
	// deleted is a file from which the sandbox deletes one line.
	deleted := func(gap testkit.Gap, line string) scenario {
		return scenario{gap, map[string]string{"f.txt": "one = 1\n" + line + "\ntwo = 2\nthree = 3\n"}, func(r *rig) {
			ls := splitLines(r.readProj("f.txt"))
			r.sandboxWrite("f.txt", strings.Join(slices.Delete(ls, 1, 2), ""))
		}, arrives("f.txt", "one = 1\ntwo = 2\nthree = 3\n")}
	}
	// twice is a JSON file that says one value under two names, as a and as b
	// are written; the sandbox deletes the second.
	twice := func(gap testkit.Gap, a, b string) scenario {
		first := "{\n  \"password\": \"" + a + "\",\n  \"n\": 1"
		return scenario{gap, map[string]string{"v.json": first + ",\n  \"token\": \"" + b + "\"\n}\n"}, func(r *rig) {
			seen := r.readProj("v.json")
			r.sandboxWrite("v.json", seen[:strings.Index(seen, ",\n  \"token\"")]+"\n}\n")
		}, arrives("v.json", first+"\n}\n")}
	}
	for name, tc := range map[string]scenario{
		"both sides change a file": {testkit.Works, map[string]string{"f.txt": "one\n"}, func(r *rig) {
			r.writeReal("f.txt", "the user's\n")
			r.sandboxWrite("f.txt", "the sandbox's\n")
		}, aside("f.txt", "the sandbox's\n")},
		"the user deletes a file the sandbox changes": {testkit.Works, map[string]string{"f.txt": "one\n"}, func(r *rig) {
			if err := os.Remove(filepath.Join(r.real, "f.txt")); err != nil {
				t.Fatal(err)
			}
			r.sandboxWrite("f.txt", "the sandbox's\n")
		}, aside("f.txt", "the sandbox's\n")},
		"both sides create a file": {testkit.Wrong, nil, func(r *rig) {
			r.writeReal("f.txt", "the user's\n")
			r.sandboxWrite("f.txt", "the sandbox's\n")
		}, aside("f.txt", "the sandbox's\n")},
		// A change that isn't taken waits a while before it is set aside.
		"the proxy stops while a change waits": {testkit.Wrong, map[string]string{"f.txt": "key = \"" + bigKey(9000, 97) + "\"\n"}, func(r *rig) {
			r.p.quiet = time.Hour
			r.sandboxWrite("f.txt", "written anew\n")
			r.relaunch(nil)
		}, aside("f.txt", "written anew\n")},
		// The real directory stays, and is empty then.
		"a file in the place of its directory": {testkit.Wrong, map[string]string{"d/f.txt": "one\n"}, func(r *rig) {
			remove(r, "d")
			r.sync()
			r.sandboxWrite("d", "a file now\n")
		}, arrives("d", "a file now\n")},
		"a directory in the place of a file": {testkit.Wrong, map[string]string{"d": "one\n"}, func(r *rig) {
			remove(r, "d")
			os.Mkdir(filepath.Join(r.proj, "d"), 0o755)
			os.WriteFile(filepath.Join(r.proj, "d", "f.txt"), []byte("new\n"), 0o644)
			r.p.Sync(t.Context()) // an error: "d" is a file on the real side
		}, arrives("d/f.txt", "new\n")},
		"a line with a secret deleted": deleted(testkit.Works, "token = "+testkit.GitHub(98)),
		// A value that reads as a part of a marker is cut, however short, and
		// the text behind a cut isn't the sandbox's to delete. The first two
		// lines are from tests of RuoYi-Vue3-FastAPI and n8n.
		"a line with a short cut deleted, a dict":  deleted(testkit.Wrong, "            detail={'password': 'redact'},"),
		"a line with a short cut deleted, a URL":   deleted(testkit.Wrong, "const message = 'tried mongodb+srv://c:d@cluster, both failed';"),
		"a line with a short cut deleted, a dummy": deleted(testkit.Works, "password: __redacted__"),
		"a value twice, one deleted":               twice(testkit.Works, v, v),
		"a value in two spellings, one deleted":    twice(testkit.Wrong, v+`/`, v+`\/`),
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, false, tc.files)
			r.p.quiet = 0
			tc.do(r)
			r.sync()
			r.sync()
			var told []string
			for _, e := range r.events(alarm.Notice) {
				told = append(told, e.Path+": "+e.Kind)
			}
			testkit.Check(t, tc.gap, tc.ok(r), "not so; the user was told %q", told)
		})
	}
}

// Words on lines of their own right below a secret without quotes read as
// more of it, as wrapped Base64 does: they were hidden with it, and the
// sandbox, which saw one line, deleted them all.
func TestWordsBelowASecretStay(t *testing.T) {
	for name, tc := range map[string]struct {
		gap  testkit.Gap
		line string
	}{
		"in quotes": {testkit.Works, `token = "` + testkit.GitHub(99) + `"`},
		"without":   {testkit.Works, "token = " + testkit.GitHub(99)},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, false, map[string]string{"f.txt": "one\n" + tc.line + "\ntwo\nthree\n"})
			ls := splitLines(r.readProj("f.txt"))
			r.sandboxWrite("f.txt", strings.Join(slices.Delete(ls, 1, 2), ""))
			got := r.readReal("f.txt")
			testkit.Check(t, tc.gap, got == "one\ntwo\nthree\n", "the real file: %q", got)
		})
	}
}
