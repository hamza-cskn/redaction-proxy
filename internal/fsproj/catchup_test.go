package fsproj

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"redactproxy/internal/detect"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

// tree reads the tree at root: a file's or a link's path and what is in it.
func (r *rig) tree(root string) map[string]string {
	r.t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name, _ := filepath.Rel(root, p)
		switch {
		case d.IsDir():
			out[name] = "a directory"
		case d.Type()&fs.ModeSymlink != 0:
			to, err := os.Readlink(p)
			out[name] = "a link to " + to
			return err
		default:
			b, err := os.ReadFile(p)
			out[name] = string(b)
			return err
		}
		return nil
	})
	if err != nil {
		r.t.Fatal(err)
	}
	return out
}

// asNext checks that the projection is what the next launch, which knows
// every value from the start, makes of the workspace, and that the passes
// after it take it for no work of the sandbox's.
func (r *rig) asNext() {
	r.t.Helper()
	first, real := r.tree(r.proj), r.tree(r.real)
	for range 2 {
		r.sync()
	}
	if got := r.tree(r.proj); !maps.Equal(got, first) {
		r.t.Errorf("a pass changed the projection:\n%q\nwas\n%q", got, first)
	}
	if got := r.tree(r.real); !maps.Equal(got, real) {
		r.t.Errorf("a pass changed the workspace:\n%q\nwas\n%q", got, real)
	}
	if got := r.bus.Recent(0); len(got) > 0 {
		r.t.Errorf("alarms: %+v", got)
	}
	r.relaunch(nil)
	if got := r.tree(r.proj); !maps.Equal(got, first) {
		r.t.Errorf("the first projection:\n%q\nthe next one:\n%q", first, got)
	}
}

// README.md:69, config.json:7 and inputs.json:7 of
// AutomationPanda/bulldoggy-reminders-app, and README.md:153 and
// docker-compose.yml of evrone/go-clean-template: only the last file of each
// says what is a password. The files are projected in the order of their
// names, and what one of them teaches was not looked for in those before it.
func TestValueFoundInALaterFile(t *testing.T) {
	pw := testkit.Entropy(12, 71)
	for name, files := range map[string]map[string]string{
		"bulldoggy": {
			"README.md":   "The \"default\" username is `pythonista` with the password `" + pw + "`.\n",
			"config.json": "{\n  \"users\": {\n    \"pythonista\": \"" + pw + "\"\n  }\n}\n",
			"inputs.json": "{\n  \"users\": [{\n    \"username\": \"pythonista\",\n    \"password\": \"" + pw + "\"\n  }]\n}\n",
		},
		"go-clean-template": {
			"README.md":          "- URL: http://127.0.0.1:15672\n- Credentials: `guest` / `" + pw + "`\n",
			"docker-compose.yml": "services:\n  rabbitmq:\n    environment:\n      RABBITMQ_DEFAULT_USER: guest\n      RABBITMQ_DEFAULT_PASS: " + pw + "\n",
		},
		// What was hidden in the test was known when the README was projected
		// already. Now it is code there (keyBlocks), at the next launch too.
		"php-jwt": phpJWT(t),
		// A plain word is hidden where it was found only, until a secret file has it.
		"a word": {
			"README.md":  "a day of sunshine\n",
			"config.yml": "password: sunshine\n",
			"of/.env":    "SHOP_PASSWORD=sunshine\n",
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, false, files)
			for _, v := range []string{pw, "sunshine"} {
				if got := r.holding(v); len(got) > 0 {
					t.Errorf("in clear after the first projection: %v", got)
				}
			}
			r.asNext()
		})
	}
}

// Wherever the projection can hold a value: what the last file teaches is
// hidden in the first one before the sandbox starts.
func TestFirstProjectionLooksBack(t *testing.T) {
	pw := testkit.Entropy(20, 71) + `"` + testkit.Entropy(20, 72)
	line := "the account of the shop: " + pw + "\n"
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	percent, escapes := "", ""
	for _, c := range []byte(line[:len(line)-1]) {
		percent += fmt.Sprintf("%%%02X", c)
		escapes += fmt.Sprintf(`\u%04x`, c)
	}
	quoted := strings.ReplaceAll(pw, `"`, `\"`)
	folded := b64(strings.Repeat("the shop is open. ", 5) + line)
	folded = folded[:76] + "\n" + folded[76:152] + "\n" + folded[152:]
	claims := `{"sub":"shop","note":"` + pw[:20] + `","exp":1893456000}`
	header := `{"alg":"HS256","kid":"` + pw[:20] + `"}`
	for _, c := range []struct {
		name          string
		gap           testkit.Gap
		file, content string
		link          string // its target, for a link
		clear         string // what must not stay, if not pw
		teach         string // what z.env says is the password, if not pw
	}{
		{name: "text", file: "a.txt", content: line},
		{name: "a piece of it", file: "a.txt", content: "it starts with " + pw[:20] + "\n", clear: pw[:20]},
		{name: "a string of a document", file: "a.json", content: `{"note": "of the shop: ` + quoted + `"}`, clear: quoted},
		{name: "a string with another escape", file: "a.json", content: `{"note": "\u006ff the shop:\n\u00` + fmt.Sprintf("%02x", pw[0]) + quoted[1:] + `"}`, clear: quoted[1:]},
		{name: "a document in a string", file: "a.json", content: testkit.NestedArgs(`{"note": "` + quoted + `"}`), clear: pw[:20]},
		{name: "base64", file: "a.txt", content: "blob " + b64(line) + "\n", clear: b64(line)},
		{name: "base64 in base64", file: "a.txt", content: "blob " + b64("blob "+b64(line)) + "\n", clear: b64("blob " + b64(line))},
		{name: "base64 over lines", file: "a.txt", content: "blob:\n" + folded + "\n", clear: folded[153:]},
		{name: "base64 in a document", file: "a.json", content: `{"note": "` + b64(line) + `"}`, clear: b64(line)},
		{name: "a JWT's payload", file: "a.txt", content: "Bearer " + testkit.JWT(`{"alg":"HS256"}`, claims, testkit.B64URL(testkit.Entropy(32, 73))) + "\n", clear: testkit.B64URL(claims)},
		// The stand-in has the header as it is, also when the value is known from the start.
		{name: "a JWT's header", gap: testkit.Leak, file: "a.txt", content: "Bearer " + testkit.JWT(header, `{"sub":"shop"}`, testkit.B64URL(testkit.Entropy(32, 73))) + "\n", clear: testkit.B64URL(header)},
		{name: "hex", file: "a.txt", content: "blob " + hex.EncodeToString([]byte(line)) + "\n", clear: hex.EncodeToString([]byte(pw))},
		{name: "percent-encoded", file: "a.txt", content: "blob " + percent + "\n", clear: percent},
		{name: "escapes", file: "a.txt", content: "blob " + escapes + "\n", clear: escapes},
		{name: "a secret file", file: ".npmrc", content: "# " + line},
		{name: "a binary file", file: "a.dump", content: "\x00\x01" + line},
		{name: "a file's name", file: "a-" + pw + ".txt", content: "of the shop\n"},
		{name: "a directory's name", file: "a/of-" + pw + "/b/c.txt", content: "of the shop\n"},
		{name: "a link's target", file: "a", link: "of-" + pw + ".txt"},
		// backend/src/backend/migrations/data.py and backend/development.env of
		// pgjones/tozo: a path's names are redacted one by one.
		{name: "two names of a path", gap: testkit.Leak, file: "a/" + pw[:10] + "/" + pw[10:20], content: "of the shop\n",
			clear: pw[:10] + "/" + pw[10:20], teach: pw[:10] + "/" + pw[10:20]},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.clear == "" {
				c.clear = pw
			}
			alone := newRig(t, false, nil)
			r := &rig{t: t, real: alone.real, proj: alone.proj, st: alone.st, eng: alone.eng, bus: alone.bus, cfg: alone.cfg, key: alone.key}
			if c.link != "" {
				if err := os.Symlink(c.link, filepath.Join(r.real, c.file)); err != nil {
					t.Fatal(err)
				}
			} else {
				r.writeReal(c.file, c.content)
			}
			r.relaunch(nil)
			if len(r.holding(c.clear)) == 0 {
				t.Fatalf("hidden before anything taught it: %q", r.tree(r.proj))
			}
			if c.teach == "" {
				c.teach = pw
			}
			r.writeReal("z.env", "SHOP_PASSWORD='"+c.teach+"'\n")
			r.relaunch(nil)
			got := r.holding(c.clear)
			testkit.Check(t, c.gap, len(got) == 0, "in clear after the first projection: %q", got)
			r.asNext()
		})
	}
}

// chain is a workspace in which each look teaches what only the next one
// finds: the last of the files has the password in an encoded run, which is
// a value then, the one before it has a piece of that in a run of its own,
// and so on.
func chain(pw string, files ...string) map[string]string {
	out := map[string]string{"z.env": "SHOP_PASSWORD=" + pw + "\n"}
	piece := pw
	for i, f := range slices.Backward(files) {
		run := base64.StdEncoding.EncodeToString([]byte(testkit.Entropy(24, uint64(i)) + " " + piece))
		out[f] = "blob " + run + "\n"
		piece = run[:40]
	}
	return out
}

// The second look at a file can teach a value too: what an encoded run
// holds makes the run one. danny-avila/LibreChat took nine looks when the
// rules hid five times as much in it as they should; here it is eleven.
func TestFirstProjectionLooksUntilNothingIsNew(t *testing.T) {
	files := chain(testkit.Entropy(20, 71), strings.Fields("a b c d e f g h i j k")...)
	r := newRig(t, false, files)
	if len(r.p.Withheld) > 0 {
		t.Errorf("withheld: %v", r.p.Withheld)
	}
	for f, was := range files {
		if r.readProj(f) == was {
			t.Errorf("%s is in clear after the first projection", f)
		}
	}
	r.asNext()
}

// The looks have a bound. A file that still holds a value found after it was
// projected is withheld then, with a reason, and not taken for deleted. The
// next launch, which knows the value, projects it.
func TestFirstProjectionWithholdsWhatDoesNotSettle(t *testing.T) {
	defer func(n int) { maxLooks = n }(maxLooks)
	maxLooks = 1
	files := chain(testkit.Entropy(20, 71), "a.txt", "of/b.txt", "p.txt")
	r := newRig(t, false, files)
	nothingKnown := func() {
		t.Helper()
		for _, e := range r.st.Entries() {
			if got := r.holding(e.Value); len(got) > 0 {
				t.Errorf("a known %s is in clear in %v", e.Type, got)
			}
		}
	}
	nothingKnown()
	r.sync()
	if seen := r.tree(r.proj); seen["p.txt"] == "" || seen["p.txt"] == files["p.txt"] || seen["of"] != "" {
		t.Errorf("the projection: %q", seen)
	}
	if len(r.p.Withheld) != 1 || r.p.Withheld["of/b.txt"] == "" {
		t.Errorf("withheld: %v", r.p.Withheld)
	}
	for f, was := range files {
		if got := r.readReal(f); got != was {
			t.Errorf("the real %s became %q", f, got)
		}
	}
	r.relaunch(nil)
	nothingKnown()
	if seen := r.readProj("of/b.txt"); seen == files["of/b.txt"] || len(r.p.Withheld) > 0 {
		t.Errorf("the next launch shows %q and withholds %v", seen, r.p.Withheld)
	}
}

// The workspace and the directories beside it share what is known, and are
// projected one after the other.
func TestFirstProjectionLooksBackInEveryTree(t *testing.T) {
	pw := testkit.Entropy(20, 71)
	r, d := dirRig(t, map[string]string{"a.txt": "the account of the shop: " + pw + "\n"})
	if len(d.holding(pw)) == 0 {
		t.Fatal("hidden before anything taught it")
	}
	r.learn(pw) // as a third tree does, or the key given for a vendor
	if err := CatchUp(r.p, d.p); err != nil {
		t.Fatal(err)
	}
	if got := d.holding(pw); len(got) > 0 {
		t.Errorf("in clear before the sandbox starts: %v", got)
	}
}

// A copy of a large value in a file that comes before the one that tells what
// it is: hidden before the sandbox starts, as a small one's.
func TestFirstProjectionLooksBackForLargeValues(t *testing.T) {
	v, key := testkit.Entropy(9000, 66), bigKey(9000, 67)
	body := strings.Split(key, "\n")[1:]
	copied := " one\n+" + strings.Join(body[:len(body)-1], "\n+") + "\n two\n"
	r := newRig(t, false, map[string]string{
		"a/copy.txt": "see " + v + ", it is new\n",
		"a/copy.bin": "\x00\x01" + v + "\xff",
		"a/key.diff": copied,
		"b/.env":     "APP_BLOB=" + v + "\n",
		"b/key.pem":  key + "\n",
	})
	if got := detect.CutPattern.ReplaceAllString(r.readProj("a/copy.txt"), "¶"); got != "see ¶, it is new\n" {
		t.Errorf("a/copy.txt: %.200q", got)
	}
	if got := detect.CutPattern.ReplaceAllString(r.readProj("a/key.diff"), "¶"); got != " one\n"+strings.Repeat("+¶\n", len(body)-1)+" two\n" {
		t.Errorf("a/key.diff: %.200q", got)
	}
	if _, err := os.Stat(filepath.Join(r.proj, "a/copy.bin")); err == nil {
		t.Error("a/copy.bin is projected")
	}
}
