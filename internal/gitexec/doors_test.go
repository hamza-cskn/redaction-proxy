package gitexec

import (
	"bytes"
	"fmt"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/detect"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// seen returns what the sandbox has for a value that the text of a file
// holds.
func (p *projected) seen(value, text string) string {
	p.t.Helper()
	if en, ok := p.st.Find(value); ok {
		for _, m := range standin.FindAll(p.st, text) {
			if m.ID == en.ID {
				return text[m.Start:m.End]
			}
		}
	}
	p.t.Fatalf("%q is not hidden: %q", value, text)
	return ""
}

// withoutCommits returns out without the names of the commits ids, long and short ones. They
// are made from the time of the commit as well, and can have the digits of a value.
func withoutCommits(out, ids string) string {
	return hashes.ReplaceAllStringFunc(out, func(h string) string {
		if strings.Contains("\n"+ids, "\n"+h) {
			return ""
		}
		return h
	})
}

// The first commit of TestDoorsOfGit had this name when it was made at 15:53:18 UTC on
// 2026-12-25, and git's log seemed to show the password 40017.
func TestCommitsNameShowsNothing(t *testing.T) {
	const id = "191d8b8bec159c33a400174d24760b737a164224"
	d := testkit.Door{Kind: testkit.Kind{Value: "40017"}}
	for out, want := range map[string]bool{
		"commit " + id + "\n+specifier: \">=1.0,<\"\n":      false,
		"^" + id[:24] + " (Host 2026-12-25 1) a\n":          false,
		"commit " + id + "\n+specifier: \">=1.0,<40017\"\n": true,
		"+key: 8b8bec159c33a400174d24760b\n":                true, // no commit is called so
	} {
		if got := d.Shows(withoutCommits(out, "0000000000000000000000000000000000000001\n"+id+"\n")); got != want {
			t.Errorf("%q: %v", out, got)
		}
	}
}

// What the sandbox moves is hidden in what git prints of it, whatever stands
// around it. So is what it did not touch.
func TestDoorsOfGit(t *testing.T) {
	t.Parallel()
	ds := testkit.Doors(detect.ExemptPlaces())
	ds = slices.DeleteFunc(ds, func(d testkit.Door) bool { return d.Declared }) // the launcher's
	tree := map[string]string{}
	show := []string{"show"}
	for _, d := range ds {
		tree[d.File] = d.Without()
		show = append(show, "HEAD:"+d.File)
	}
	p := newProjected(t, tree, nil)
	marks := regexp.MustCompile(`(?m)^index .*$|__redacted_[a-z]+_[0-9a-f]{32}__`)
	closed := func(what, out string, all bool) {
		t.Helper()
		out = withoutCommits(marks.ReplaceAllString(out, ""), p.host("rev-list", "--all")) // with the digits of a number, by chance
		n := 0
		for _, d := range ds {
			if strings.Contains(out, d.File) {
				n++
			}
			if d.Shows(out) {
				t.Errorf("%s shows %s", what, d)
			}
		}
		if all && n < len(ds) {
			t.Errorf("%s prints %d of %d files", what, n, len(ds))
		}
	}
	closed("log -p at the start", p.git("log", "-p").Stdout, true)
	closed("show HEAD:<file> at the start", p.git(show...).Stdout, false)
	for _, d := range ds {
		text := p.read(p.proj, d.File)
		home, _, _ := strings.Cut(text, "\n\n")
		p.write(p.proj, d.File, home+"\n\n"+d.At(p.seen(d.Value, text)))
	}
	closed("diff", p.git("diff").Stdout, true)
	closed("diff -U0", p.git("diff", "-U0").Stdout, true)
	p.git("add", "-A")
	closed("diff --cached", p.git("diff", "--cached").Stdout, true)
	p.git("stash")
	closed("stash show -p", p.git("stash", "show", "-p").Stdout, true)
	p.git("stash", "pop", "-q")
	closed("commit", p.git("commit", "-am", "moved").Stdout, false)
	closed("show", p.git("show").Stdout, true)
	closed("log -p", p.git("log", "-p", "--reverse").Stdout, true)
	closed("show HEAD:<file>", p.git(show...).Stdout, false)
	for i, d := range ds {
		if i%300 == 0 {
			closed("blame", p.git("blame", d.File).Stdout, false)
		}
	}
}

// commit has texts of the user's in the history.
type commit struct{ subject, body, author, note string }

// commits puts cs on main.
func (p *projected) commits(cs []commit) {
	p.t.Helper()
	var in bytes.Buffer
	data := func(s string) { fmt.Fprintf(&in, "data %d\n%s\n", len(s), s) }
	for i, c := range cs {
		fmt.Fprintf(&in, "commit refs/heads/main\nmark :%d\nauthor %s <a@host.example> 1700000000 +0000\ncommitter Host <h@host.example> 1700000000 +0000\n", i+1, c.author)
		data(c.subject + "\n\n" + c.body)
		if i == 0 {
			in.WriteString("from refs/heads/main^0\n")
		}
		in.WriteString("\n")
	}
	for i, c := range cs {
		fmt.Fprintf(&in, "commit refs/notes/commits\ncommitter Host <h@host.example> 1700000000 +0000\n")
		data("note")
		fmt.Fprintf(&in, "N inline :%d\n", i+1)
		data(c.note)
		in.WriteString("\n")
	}
	cmd := exec.Command("git", "fast-import", "--quiet")
	cmd.Dir, cmd.Stdin = p.real, &in
	if out, err := cmd.CombinedOutput(); err != nil {
		p.t.Fatalf("fast-import: %v\n%s", err, out)
	}
}

// places are the places of the doors, as formats of git's with one
// placeholder for the value.
func places() []string {
	var out []string
	for _, d := range testkit.Doors(detect.ExemptPlaces()) {
		if !slices.Contains(out, d.Place) {
			out = append(out, d.Place)
		}
	}
	return out
}

// What a format puts around the user's text tells nothing about it.
func TestDoorsOfFormats(t *testing.T) {
	placeholders := []string{"%s", "%b", "%an", "%N"}
	for _, known := range []bool{true, false} {
		t.Run(fmt.Sprintf("known %v", known), func(t *testing.T) {
			t.Parallel()
			var cs []commit
			home := map[string]string{"README": "x\n"}
			kinds := len(testkit.Kinds(0))
			value := map[int][]testkit.Kind{} // of each place, one of each kind for each placeholder
			ps := places()
			for i := range ps {
				for k := range kinds {
					c := commit{"subject", "body", "Host", "note"}
					for j, field := range []*string{&c.subject, &c.body, &c.author, &c.note} {
						kind := testkit.Kinds(i*len(placeholders) + j)[k]
						if strings.Contains(kind.Value, "\n") {
							continue // an author's name has one line
						}
						*field = kind.Value
						value[i] = append(value[i], kind)
						if known {
							home[fmt.Sprintf("%d.yml", j)] += kind.Key + ": \"" + kind.Value + "\"\n"
						}
					}
					cs = append(cs, c)
				}
			}
			p := newProjected(t, home, func(p *projected) { p.commits(cs) })
			// A word that a guess took for a password is one in its place only.
			alone := p.s.engine
			if !known {
				alone = newProjected(t, map[string]string{"README": "x\n"}, nil).s.engine
			}
			n := 0
			for i, place := range ps {
				format := "--format="
				for _, ph := range placeholders {
					format += strings.ReplaceAll(strings.ReplaceAll(place, "%", "%%"), "%%s", ph) + "%n"
				}
				out := p.git("log", format, fmt.Sprintf("main~%d..main~%d", len(cs)-i*kinds, len(cs)-(i+1)*kinds)).Stdout
				for _, k := range value[i] {
					res, err := alone.Redact(k.Value, detect.ProfileDefault, store.Origin{Source: store.SourceSandbox})
					if err != nil {
						t.Fatal(err)
					}
					if strings.Contains(res.Text, k.Value) {
						continue
					}
					n++
					if strings.Contains(out, k.Value) {
						t.Errorf("%s in %q", k.Name, place)
					}
				}
			}
			if n < len(ps)*len(placeholders)*8 {
				t.Errorf("only %d values are hidden where nothing stands around them", n)
			}
		})
	}
}

// Nor does it say so of what the sandbox names, or cuts to a width: a list of
// tags has a commit's message behind the tag's name, a list of changes the end
// of a long name.
func TestDoorsOfNames(t *testing.T) {
	ps := places()
	var cs []commit
	for i := range ps {
		cs = append(cs, commit{testkit.Kinds(i)[0].Value + " is new", "", "Host", "note"})
	}
	home := map[string]string{"hosts.txt": "at 23.94.71.18\n"}
	p := newProjected(t, home, func(p *projected) { p.commits(cs) })
	names := regexp.MustCompile(`[^A-Za-z0-9=.,<>"-]+`)
	for i, place := range ps {
		before, _, _ := strings.Cut(place, "%s")
		name := strings.Trim(names.ReplaceAllString(before, "-"), "-.") // as far as a tag can have it
		if name == "" {
			continue
		}
		p.git("tag", fmt.Sprintf("a-very-long-tag/%d-%s", i, name), fmt.Sprintf("main~%d", len(ps)-1-i))
	}
	for _, args := range [][]string{{"tag", "-n"}, {"tag", "-n3", "-l"}, {"branch", "-v"}, {"log", "--oneline", "--decorate"}} {
		out := p.git(args...).Stdout
		for i, c := range cs {
			if v, _, _ := strings.Cut(c.subject, " "); strings.Contains(out, v) {
				t.Errorf("git %v shows the address behind %q", args, ps[i])
			}
		}
	}
	seen := p.seen("23.94.71.18", p.read(p.proj, "hosts.txt"))
	long := "db-" + seen + "-" + strings.Repeat("x", 60) + ".txt"
	p.write(p.proj, long, "new\n")
	p.git("add", "-A")
	if got := p.host("diff", "--cached", "--name-only"); !strings.Contains(got, "db-23.94.71.18-") {
		t.Fatalf("staged: %q", got)
	}
	for _, args := range [][]string{{"diff", "--cached", "--stat"}, {"diff", "--cached", "--stat=100,72"}, {"diff", "--cached", "--stat=100,75"}} {
		if out := p.git(args...).Stdout; !strings.Contains(out, long) {
			t.Errorf("git %v: %q", args, out)
		}
	}
	p.git("switch", "-c", "other")
	p.git("commit", "-m", "x")
	p.git("switch", "main")
	if out := p.git("merge", "--no-ff", "--stat", "other").Stdout; !strings.Contains(out, long) {
		t.Errorf("merge: %q", out)
	}
}

// Behind a hunk's place stands a line from above it, cut to a width: a part of
// a value there is recognized by nothing.
func TestDoorsOfHunks(t *testing.T) {
	jwt := testkit.JWT(`{"alg":"HS256","typ":"JWT"}`, `{"sub":"1234567890","name":"app"}`, testkit.Entropy(32, 7))
	rest := strings.Repeat("# more\n", 8)
	for _, name := range []string{"link", "bağlantı_şğüöçıİŞĞÜÖÇ", "url_リンクのアドレスと", "k🔑🔑🔑🔑🔑🔑🔑🔑"} { // git counts bytes
		p := newProjected(t, map[string]string{"a.yml": name + ": " + jwt + "\n" + rest + "a: 1\n"}, nil)
		p.write(p.proj, "a.yml", p.read(p.proj, "a.yml")+"b: 1\n")
		if out := p.git("diff").Stdout; strings.Contains(out, jwt[:20]) || !strings.Contains(out, "+b: 1") {
			t.Errorf("below %s: %q", name, out)
		}
	}
	p := newProjected(t, map[string]string{"a.yml": "link: " + jwt + "\n" + rest + "a: 1\n"}, nil)
	shut := func(what, out, hunk string) {
		t.Helper()
		if strings.Contains(out, jwt[:20]) || !strings.Contains(out, "\n"+hunk+"\n") {
			t.Errorf("%s: %q", what, out)
		}
	}
	change := func(a string) { p.write(p.proj, "a.yml", strings.TrimSuffix(p.read(p.proj, "a.yml"), "a: 1\n")+a) }
	change("a: 2\n")
	shut("diff", p.git("diff").Stdout, "@@ -7,4 +7,4 @@")
	p.git("commit", "-am", "two")
	p.git("switch", "-q", "-c", "other", "HEAD~1")
	change("a: 3\n")
	p.git("commit", "-am", "three")
	if r := p.s.git(t, p.proj, "merge", "main"); r.Code == 0 {
		t.Fatalf("no conflict: %+v", r)
	}
	shut("a merge's diff", p.git("diff").Stdout, "@@@ -7,4 -7,4 +7,8 @@@")
}

// In a secret file a word is a secret under any name. Git shows the file by a
// hash, a tag or another file's name as well, with a mark before every line,
// and between lines that look like git's own.
func TestDoorsOfSecretFiles(t *testing.T) {
	old, now, user := testkit.Word(1), testkit.Word(2), testkit.Word(3)
	env := func(word string) string {
		return "diff --git a/x b/x\n@@ -1 +1 @@\ncommit 0123456\n\n1) A=1 2) B=2\nAUTH_ADMIN=" + word + "\nMODE=fast\n"
	}
	p := newProjected(t, map[string]string{".env": env(old), "x.txt": "x\n", "pgbouncer.ini": "auth_file = etc/users.txt\n",
		"etc/users.txt": "\"app\" \"" + user + "\"\n"}, func(p *projected) {
		p.write(p.real, ".env", env(now))
		p.host("commit", "-aqm", "two")
	})
	hash := strings.TrimSpace(p.host("rev-parse", "HEAD~1:.env"))
	p.git("tag", "light", hash)
	p.git("tag", "-m", "x", "heavy", hash)
	p.write(p.proj, "x.txt", "y\n")
	for _, args := range [][]string{
		{"show"}, {"log", "-p"}, {"log", "-p", "-U0", "--format=diff --git a/x b/x%n@@ -1,9 +1,9 @@"}, {"log", "-p", "--graph"}, {"show", "--graph", "--format=%s"},
		{"diff", "HEAD~1"}, {"diff", "-U0", "HEAD~1", "HEAD"}, {"show", "HEAD:.env"}, {"show", "HEAD~1:./.env"}, {"show", "HEAD:x.txt", "HEAD~1:.env"},
		{"show", hash}, {"show", hash[:8]}, {"show", "light"}, {"show", "heavy"}, {"show", "heavy", "HEAD"}, {"diff", hash, "HEAD:x.txt"},
		{"diff", hash, "x.txt"}, {"diff", "light", "HEAD:.env"}, {"blame", ".env"}, {"blame", "-s", ".env"}, {"blame", "-l", "-e", ".env"},
		{"blame", "--porcelain", ".env"}, {"blame", "--line-porcelain", "HEAD~1", "--", ".env"}, {"show", "HEAD:etc/users.txt"},
		{"blame", "etc/users.txt"}, {"show", "HEAD~1"},
	} {
		out := p.git(args...).Stdout
		if strings.Contains(out, old) || strings.Contains(out, now) || strings.Contains(out, user) {
			t.Errorf("git %v prints %s", args, out)
		}
		if !strings.Contains(out, "__redacted_") {
			t.Errorf("git %v hides nothing: %s", args, out)
		}
	}
	if out := p.git("log", "-p").Stdout; strings.Count(out, "\n+MODE=fast\n") != 1 || !strings.Contains(out, "\n+commit 0123456\n+\n") {
		t.Errorf("log -p: %s", out)
	}
}

// Of a value of several lines in a secret file git shows a part, or the whole
// with a mark before each line.
func TestDoorsOfKeysInSecretFiles(t *testing.T) {
	word, key := testkit.Word(4), strings.TrimSpace(testkit.PrivateKey("RSA", testkit.Entropy(64, 1)+"\n"+testkit.Entropy(64, 2)+"\n"+testkit.Entropy(64, 3)))
	p := newProjected(t, map[string]string{".env": "AUTH_ADMIN=" + word + "\nTLS=\"" + key + "\"\nMODE=fast\n"}, nil)
	for _, args := range [][]string{{"show"}, {"show", "HEAD:.env"}, {"blame", ".env"}} {
		out := p.git(args...).Stdout
		for _, l := range append(strings.Split(key, "\n")[1:4], word) {
			if strings.Contains(out, l) {
				t.Errorf("git %v prints %s", args, out)
			}
		}
		if !strings.Contains(out, "MODE=fast") {
			t.Errorf("git %v: %s", args, out)
		}
	}
}

// What the proxy puts around git's placeholders is gone in the output, and
// changes nothing else.
func TestFormatsPrintWhatGitPrints(t *testing.T) {
	p := newProjected(t, map[string]string{"a.txt": "one\ntwo\n"}, func(p *projected) {
		p.host("commit", "-q", "--allow-empty", "-m", "fix: a thing", "-m", "The body.\nIts end.", "-m", "Change-Id: I1\nReviewed-by: Jo\nReviewed-by: Al")
		p.host("tag", "v1.0")
		p.host("tag", "-m", "first\nsecond\nthird", "v1.1-long-name-of-a-tag")
		p.host("branch", "topic", "HEAD~1")
		p.write(p.real, "a.txt", "one\n2\n")
		p.host("commit", "-qam", "second")
	})
	for _, args := range [][]string{
		{"log", "--format=%h %an %s%n%b%%|%x41%x00%C(auto)%d%C(reset)%Cred|%+b|% b|%m"}, {"log", "--format=%"}, {"log", "--format=%zz%"},
		{"log", "--pretty=format:%H%x09%s"}, {"log", "--pretty=tformat:%H"}, {"log", "--pretty=oneline"}, {"log", "--format=short"}, {"log", "--oneline", "--graph"},
		{"log", "--graph", "--format=%h %s%n%b"}, {"log", "-p", "--format=%s"}, {"show", "-s", "--format=%B"}, {"log", "--date=format:%Y-%m %H", "--format=%ad %s"},
		{"log", "--date=format:%Y"}, {"log", "--date=format-local:%Y"}, {"log", "--date=short", "--format=%cd"},
		{"log", "--format=%(trailers:key=Reviewed-by,valueonly,separator=%x2C )|%(trailers:key_value_separator=%x3D,unfold)|%(trailers)"},
		{"log", "--format=%(trailers:key=reviewed-by:,key=Change-Id,key_value_separator=%x20)|%(trailers:key_value_separator= : )"},
		{"log", "--format=%(decorate:prefix=<,suffix=>,separator= + ,tag=t:)"},
		{"branch", "--format=%(if)%(HEAD)%(then)* %(else)  %(end)%(align:20,right)%(refname:short)%(end)|%(objectname:short)%0a%%"},
		{"branch", "--format", "%(refname) %(contents:subject)"}, {"branch", "--format=%(if:equals=main)%(refname:short)%(then)here%(else)%(refname:lstrip=1)%(end)", "-a"},
		{"tag", "-n"}, {"tag", "-n3"}, {"tag", "-n0", "-l"}, {"tag", "-l", "-n2", "--sort=-refname", "v1.1*"}, {"tag", "-n", "--", "v1.0"},
		{"diff", "--stat", "HEAD~1"}, {"diff", "--stat=40", "HEAD~1"}, {"log", "--stat", "--format=%s"},
		{"blame", "-s", "a.txt"}, {"blame", "--date=format:%Y", "-s", "a.txt"},
	} {
		if got, want := p.git(args...).Stdout, p.host(args...); got != want {
			t.Errorf("git %v prints\n%q\nin place of\n%q", args, got, want)
		}
	}
	for _, args := range [][]string{{"log", "--format=%f"}, {"log", "--format=%+f"}, {"log", "--pretty=format:%h %w(10,2)%s"}, {"branch", "--format=%(contents:subject:sanitize)"},
		{"branch", "--format", "%(subject:sanitize)"}, {"log", "--format=%(trailers:key=DB-Password,valueonly)"}, {"log", "--format=%h %(trailers:valueonly=yes,key=Cc,key=DB-Password)"},
		{"branch", "--format=%(contents:trailers:valueonly)"}, {"log", "--format=%(trailers:valueonly,separator=key=Cc)"}, {"log", "--format=%(trailers:key_value_separator=%x20)"},
		{"branch", "--format=%(trailers:key_value_separator=%x0Aversion:)"}, {"branch", "--format=%(*trailers:key_value_separator)"}} {
		if r := p.s.git(t, p.proj, args...); r.Code != refused {
			t.Errorf("git %v: %+v", args, r)
		}
	}
	if r := p.git("log", "-1", "--format=%%f %%w(1)"); r.Stdout != "%f %w(1)\n" {
		t.Errorf("text of a format: %+v", r)
	}
}

// These would print text around the user's, or a part of it, by other ways.
func TestDoorsThatGitKeepsShut(t *testing.T) {
	for _, args := range []string{"diff --src-prefix=version:", "diff --dst-prefix=v", "diff --line-prefix=version:", "diff --word-diff", "diff --word-diff-regex=.",
		"diff --color-words", "diff --output-indicator-new=2", "diff --output-indicator-context=x", "diff --stat-width=30", "diff --stat-name-width=9", "diff --compact-summary",
		"diff --ws-error-highlight=all", "diff --color=always", "log -S 1", "log -G 1", "log -L 1,2:.env", "log --grep=1", "log --notes=x", "log --show-notes", "log -g",
		"log --encoding=UTF-16", "log --line-prefix=version:", "log --format=%<(9,trunc)%s", "log --format=%f", "show --format=%w(9)%s", "shortlog", "reflog", "grep 1",
		"for-each-ref --format=%(subject)", "blame -L 1,2 .env", "blame --contents x .env", "annotate .env", "cat-file -p HEAD:.env", "archive HEAD", "format-patch -1",
		"range-diff HEAD~1 HEAD~1 HEAD", "diff-tree -p HEAD", "diff-index -p HEAD", "diff-files -p", "notes show", "tag --format=%(subject)", "tag --column=always",
		"branch --column=always", "branch --format=%(subject:sanitize)", "config --get-regexp .", "config --get-urlmatch http https://x", "stash list --format=%f",
		// A patch that says in another way which file its lines are from.
		"diff --no-index a b", "diff --no-prefix", "diff --relative", "diff -R", "diff -W", "diff --function-context", "diff --binary", "diff --full-index", "diff --text", "diff -a",
		"diff --submodule=diff", "diff --raw", "diff -c HEAD", "diff --cc HEAD", "log -p -c", "log -p --cc", "log -p -m", "log --diff-merges=on", "log -p --remerge-diff", "log --textconv",
		"show --ext-diff", "blame -M .env", "blame -C .env", "blame --incremental .env", "blame --reverse HEAD~1..HEAD .env", "blame -S x .env", "rev-list --objects HEAD", "ls-tree -r HEAD",
		// A pattern that is read in another way than byKnownNames reads it.
		"ls-files -- :(glob)certs/**", "ls-files -- :(literal)certs/*", "ls-files -- :(top)certs", "ls-files -- :(exclude)certs", "ls-files -- :(attr:binary)", "ls-files -- :(icase,glob)a*",
		"ls-files -x *.pem -o", "ls-files --exclude=*.pem -o", "add --pathspec-from-file=x", "log --glob=refs/tags/*", "log --exclude=v* --tags", "rev-list --glob=heads/*",
		// Behind the dashes git takes the words for files, and stashes them.
		"stash -- show certs/a*", "stash -- list a.txt", "stash -q -- pop a.txt", "stash -u -- a.txt",
		"tag --sort=refname -l --points-at=v*", "name-rev --refs=v* HEAD", "log --decorate-refs=v*"} {
		if _, err := Check(strings.Fields(args)); err == nil {
			t.Errorf("git %s is allowed", args)
		}
	}
}

// A setting read by its name says as little about itself as a list of all, and
// is hidden as there.
func TestDoorsOfSettings(t *testing.T) {
	pw := testkit.Entropy(20, 9)
	p := newProjected(t, map[string]string{"x": "x\n"}, func(p *projected) {
		p.host("config", "smtp.password", pw)
		p.host("config", "smtp.user", "app")
	})
	for _, args := range [][]string{{"config", "--list"}, {"config", "--get", "smtp.password"}, {"config", "smtp.password"}, {"config", "--local", "SMTP.Password"}} {
		if out := p.git(args...).Stdout; strings.Contains(out, pw) || !strings.Contains(out, "__redacted_password_") {
			t.Errorf("git %v prints %q", args, out)
		}
	}
	if out := p.git("config", "smtp.user").Stdout; out != "app\n" {
		t.Errorf("%q", out)
	}
	if r := p.s.git(t, p.proj, "config", "smtp.none"); r.Code != 1 || r.Stdout+r.Stderr != "" {
		t.Errorf("%+v", r)
	}
}
