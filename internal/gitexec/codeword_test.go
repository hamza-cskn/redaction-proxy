package gitexec

import (
	"bytes"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/detect"
	"redactproxy/internal/discover"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// foundAtStart registers what discover finds in the project, as the launcher does
// before the proxy starts.
func foundAtStart(p *projected) {
	st, err := store.Open(filepath.Join(filepath.Dir(p.real), "state", "store.bin"), bytes.Repeat([]byte{7}, 32), "c1")
	if err != nil {
		p.t.Fatal(err)
	}
	search := discover.Search
	if readers.Paranoid {
		search = discover.SearchParanoid
	}
	found, _, err := search(p.real)
	if err != nil {
		p.t.Fatal(err)
	}
	for _, f := range found {
		t := marker.Declared
		if detect.TokenOnly(f.Value) {
			t = marker.Password
		}
		if _, err := st.Register(f.Value, t, store.Origin{Source: store.SourceFile, Ref: f.Source, Rule: "discover", Key: f.Key}); err != nil {
			p.t.Fatal(err)
		}
	}
	if err := st.Flush(); err != nil {
		p.t.Fatal(err)
	}
}

// A password that is a word of the code's, a keyword or a name, is hidden where it
// stands as one, and the code is what it was: in the files, their names, git's output,
// a request, and in what the sandbox writes, in every mode (the user's decision of
// 2026-12-25). Tiger2024 is no word, and is hidden everywhere.
func TestPasswordThatIsAWordInTheCode(t *testing.T) {
	defer func() { readers = detect.Config{} }()
	for _, c := range []struct {
		word string
		code bool // it stays in the code
	}{{"class", true}, {"import", true}, {"function", true}, {"user", true}, {"tiger", true}, {"sunshineLane", true}, {"Tiger" + "2024", false}} {
		for _, where := range []string{".env", "config.yml"} {
			for _, paranoid := range []bool{false, true} {
				readers = detect.Config{Paranoid: paranoid}
				w, in := c.word, c.word+" in "+where+map[bool]string{true: ", paranoid"}[paranoid]
				secret := "DB_PASSWORD=" + w + "\n"
				if where != ".env" {
					secret = "password: " + w + "\n"
				}
				tree := map[string]string{
					where:              secret,
					"a.js":             w + " f(a) { return a; }\nlet s = \"" + w + "\";\n// a " + w + " here\n",
					"a.go":             "package a\nvar x = " + w + "\nvar s = \"" + w + "\"\n// a " + w + " here\n",
					"a.py":             w + " Foo\ns = \"" + w + "\"\n# a " + w + " here\n",
					"src/" + w + ".js": "let a = 1;\n",
				}
				p := newProjected(t, tree, foundAtStart)
				for run := 1; run <= 2; run++ { // the second is the next launch
					gap := testkit.Works
					if w == "function" && !paranoid { // on the list of the words that are nobody's secret (stopwords)
						gap = testkit.Leak
					}
					testkit.Check(t, gap, !strings.Contains(p.read(p.proj, where), w), "%s, run %d: %s shows it: %q", in, run, where, p.read(p.proj, where))
					seen := map[string]string{"git show": p.git("show", "HEAD:a.js").Stdout, "the names": listed(t, p.proj)}
					for _, f := range []string{"a.js", "a.go", "a.py"} {
						seen[f] = p.read(p.proj, f)
						if c.code && seen[f] != tree[f] {
							t.Errorf("%s, run %d: %s is %q in the sandbox", in, run, f, seen[f])
						}
					}
					if c.code && (seen["git show"] != tree["a.js"] || !strings.Contains(seen["the names"], "src/"+w+".js")) {
						t.Errorf("%s, run %d: git shows %q, and the files are %s", in, run, seen["git show"], seen["the names"])
					}
					diff := p.git("show", "HEAD:"+where).Stdout
					testkit.Check(t, gap, !strings.Contains(diff, w), "%s, run %d: git shows the secret: %q", in, run, diff)
					request := "Look: " + w + " f(a) { } and x = " + w
					res, err := detect.New(p.st, readers).Redact(request, detect.ProfileDefault, store.Origin{Source: store.SourceSandbox})
					if err != nil || c.code && res.Text != request {
						t.Errorf("%s, run %d: a request says %q %v", in, run, res.Text, err)
					}
					seen["a request"] = res.Text
					if !c.code {
						for f, s := range seen {
							testkit.AssertNoLeak(t, s, in+", "+f, w)
						}
					}

					// What the sandbox writes: a new file, and a line in one that is there.
					fresh := w + " g(b) { return b; }\nlet t = " + w + ";\n"
					p.write(p.proj, "new.js", fresh)
					p.write(p.proj, "a.js", p.read(p.proj, "a.js")+"// more\n")
					p.git("status")
					if got := p.read(p.real, "new.js"); c.code && got != fresh {
						t.Errorf("%s, run %d: new.js on the real disk: %q", in, run, got)
					}
					if got := p.read(p.real, "a.js"); got != tree["a.js"]+"// more\n" {
						t.Errorf("%s, run %d: a.js on the real disk: %q", in, run, got)
					}
					for f, want := range tree {
						if got := p.read(p.real, f); f != "a.js" && got != want {
							t.Errorf("%s, run %d: %s on the real disk: %q", in, run, f, got)
						}
					}
					tree["a.js"] += "// more\n"
					p.host("add", "-A")
					p.host("commit", "-q", "-m", "more")
					foundAtStart(p)
					p.launch()
				}
			}
		}
	}
}

// listed returns the paths of the files below dir.
func listed(t *testing.T, dir string) string {
	var out []string
	if err := filepath.WalkDir(dir, func(f string, d fs.DirEntry, err error) error {
		out = append(out, strings.TrimPrefix(f, dir+"/"))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return strings.Join(out, " ")
}

// What only paranoid mode hides in a file of settings, however short it is, comes back
// as it was: in a file that the sandbox changes, and the same words in the code and in a
// new file are left alone.
func TestShortPasswordsRoundTrip(t *testing.T) {
	defer func() { readers = detect.Config{} }()
	readers = detect.Config{Paranoid: true}
	values := []string{"a", "7", "ab", "abc", "30d", "secret", "true", "function", "11111111", "billing", "4821", "$Hun" + "ter2!x", "%Tig" + "er9", "<Tig" + "er9!>"}
	env, yml, code := "", "", "let a = 7;\n"
	for i, v := range values {
		name := string(rune('A'+i)) + "X_PASSWORD"
		if v == "billing" {
			name = "BILLING_X_PASSWORD"
		}
		env += name + "=" + v + "\n"
		yml += strings.ToLower(name) + ": \"" + v + "\"\n"
		if !strings.ContainsAny(v, "$%<") {
			code += "// a " + v + " here " + v + "\n"
		}
	}
	doc := "{\n" + strings.ReplaceAll(strings.TrimSuffix(strings.ReplaceAll(yml, "\n", ",\n"), ",\n"), "x_password:", "x_password\":")
	doc = strings.ReplaceAll(doc, "\n", "\n  \"") + "\n}\n"
	tree := map[string]string{".env": env, "config.yml": yml, "settings.json": doc, "a.js": code}
	p := newProjected(t, tree, foundAtStart)
	for run := 1; run <= 2; run++ {
		for _, f := range []string{".env", "config.yml", "settings.json"} {
			for how, got := range map[string]string{"the file": p.read(p.proj, f), "git show": p.git("show", "HEAD:"+f).Stdout, "git log": p.git("log", "-p", "--", f).Stdout, "git blame": p.git("blame", f).Stdout} {
				for _, l := range strings.Split(got, "\n") {
					if strings.Contains(strings.ToLower(l), "x_password") && !strings.Contains(l, "__redacted_") {
						t.Errorf("run %d, %s, %s shows %q", run, f, how, l)
					}
				}
			}
		}
		if got := p.read(p.proj, "a.js"); got != tree["a.js"] {
			t.Errorf("run %d: the code is %q", run, got)
		}
		p.write(p.proj, "new.js", code)
		for _, f := range []string{".env", "config.yml", "settings.json"} {
			p.write(p.proj, f, p.read(p.proj, f)+"\n")
			tree[f] += "\n"
		}
		p.git("status")
		tree["new.js"] = code
		for f, want := range tree {
			if got := p.read(p.real, f); got != want {
				t.Errorf("run %d: %s on the real disk: %q", run, f, got)
			}
		}
		p.host("add", "-A")
		p.host("commit", "-q", "-m", "more")
		foundAtStart(p)
		p.launch()
	}
}
