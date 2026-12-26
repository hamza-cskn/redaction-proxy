package gitexec

import (
	"path"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/detect"
	"redactproxy/internal/standin"
	"redactproxy/internal/testkit"
)

// A plain word is hidden where a rule finds it, and where the sandbox put it by
// its marker. What git prints of a file shows it nowhere there, and of all
// other files as it is.

// unmarked is text with each marker and stand-in as the value.
func (p *projected) unmarked(text string) string {
	var b strings.Builder
	last := 0
	for _, m := range standin.FindAll(p.st, text) {
		if e, ok := p.st.Lookup(m.ID); ok {
			b.WriteString(text[last:m.Start] + e.Value)
			last = m.End
		}
	}
	return b.String() + text[last:]
}

// asInFiles compares what the sandbox's git prints with what the user's does:
// a line with word shows it only if a line of one of the files open does, and
// in every one of those. ends are how such lines end.
func (p *projected) asInFiles(word string, ends []string, args ...string) {
	p.t.Helper()
	p.asIn("", word, ends, args...)
}

func (p *projected) asIn(dir, word string, ends []string, args ...string) {
	p.t.Helper()
	r := p.s.git(p.t, path.Join(p.proj, dir), args...)
	if r.Code > 1 {
		p.t.Errorf("git %v: %+v", args, r)
	}
	n := 0
	for _, l := range strings.Split(r.Stdout, "\n") {
		real := p.unmarked(l)
		if !strings.Contains(real, word) || strings.HasPrefix(l, "index ") {
			continue
		}
		n++
		open := slices.ContainsFunc(ends, func(end string) bool { return strings.HasSuffix(real, end) })
		if open != (l == real) {
			p.t.Errorf("git %v prints %q", args, l)
		}
	}
	if n == 0 {
		p.t.Errorf("git %v prints nothing of it: %q", args, r.Stdout)
	}
}

func TestMovedWordInGit(t *testing.T) {
	const word = "admin"
	const compose = "services:\n  db:\n    image: mysql:8\n    environment:\n      MYSQL_USER: shop\n      MYSQL_PASSWORD: admin\n"
	files := []string{"compose.yml", "deploy/com pose.yml", "deploy/ä.yml", "x b/y.yml", "a\"b.yml"}
	open := []string{"import admin", "path('admin/', admin.site.urls)", "- admin # role", "role: admin"}
	tree := map[string]string{"shop/urls.py": "from django.contrib import admin\npath('admin/', admin.site.urls)\n", "roles.yml": "roles:\n- admin # role\n"}
	for _, f := range files {
		tree[f] = compose
	}
	p := newProjected(t, tree, func(p *projected) {
		p.write(p.real, "shop/urls.py", "import os\n"+tree["shop/urls.py"])
		p.host("commit", "-qam", "two")
	})
	mk := p.seen(word, p.read(p.proj, "compose.yml"))
	moved := "    command:\n    - " + mk + "\n    healthcheck:\n      test: [\"CMD\", \"curl\", \"-u\", \"shop:" + mk + "\", \"http://localhost\"]\n" +
		"x-more:\n  a: 1\n  b: 2\n  c: 3\npw: " + mk + "\n  # 4\n  # 5\n  # 6\n"
	for _, f := range files {
		p.write(p.proj, f, p.read(p.proj, f)+moved)
	}
	p.write(p.proj, "shop/urls.py", p.read(p.proj, "shop/urls.py")+"role: admin\n")
	all := func(what string, args ...string) {
		t.Helper()
		if t.Failed() {
			t.Fatal(what)
		}
		p.asInFiles(word, open, args...)
	}
	all("in the tree", "diff")
	all("no context", "diff", "-U0")
	all("other signs", "diff", "-w", "--patch", "-z")
	p.git("add", "-A")
	all("staged", "diff", "--cached")
	p.git("stash")
	all("stashed", "stash", "show", "-p")
	p.git("stash", "pop", "-q")
	p.git("commit", "-am", "moved")
	all("shown", "show")
	all("the history", "log", "-p", "-U1")
	all("its end first", "log", "-p", "--reverse", "--format=%h %s")
	all("other formats", "log", "-p", "-z", "--format=")
	for _, f := range files {
		p.asInFiles(word, open, "show", "HEAD:"+f)
		p.asIn(path.Dir(f), word, open, "show", "HEAD:./"+path.Base(f))
		p.asInFiles(word, open, "blame", f)
		p.asIn(path.Dir(f), word, open, "blame", "-s", path.Base(f))
		p.asInFiles(word, open, "blame", "--porcelain", f)
		p.asInFiles(word, open, "log", "-p", "--follow", "--", f)
	}
	p.asInFiles(word, open, "blame", "shop/urls.py")
	// Each file is read by itself.
	r := p.git("show", "HEAD:shop/urls.py", "HEAD:compose.yml")
	if !strings.Contains(r.Stdout, "import admin") {
		t.Errorf("two files at once: %q", r.Stdout)
	}
	// A line of the file is the hunk's title.
	p.write(p.proj, "compose.yml", strings.Replace(p.read(p.proj, "compose.yml"), "# 6", "# 7", 1))
	p.asInFiles(word, open, "diff", "-U0")
	p.git("commit", "-am", "title")

	// By its hash a file has no name, and what is in it can be from any.
	blob := strings.TrimSpace(p.host("rev-parse", "HEAD~1:compose.yml"))
	now := strings.TrimSpace(p.host("rev-parse", "HEAD:compose.yml"))
	p.asInFiles(word, nil, "show", blob)
	p.asInFiles(word, nil, "diff", "-U99", blob, now)

	// A copy under another name, a merge of two changes to the moved lines, and
	// a conflict in them.
	p.git("mv", "compose.yml", "stack.yml")
	p.write(p.proj, "stack.yml", strings.Replace(p.read(p.proj, "stack.yml"), "\"-u\"", "\"-s\", \"-u\"", 1))
	p.asInFiles(word, open, "diff", "HEAD", "-M")
	p.git("commit", "-am", "renamed")
	p.asInFiles(word, open, "show", "-M")
	p.asInFiles(word, open, "show", "--no-renames")
	p.git("switch", "-q", "-c", "side", "HEAD~1")
	p.write(p.proj, "compose.yml", strings.Replace(p.read(p.proj, "compose.yml"), "pw: ", "pass: ", 1))
	p.git("commit", "-am", "side")
	p.git("switch", "-q", "main")
	p.git("merge", "-q", "side")
	p.asInFiles(word, open, "log", "-p", "main")
	p.git("switch", "-q", "side")
	p.write(p.proj, "x b/y.yml", strings.Replace(p.read(p.proj, "x b/y.yml"), "pw: ", "password-for-db: ", 1))
	p.git("commit", "-am", "one")
	p.git("switch", "-q", "main")
	p.write(p.proj, "x b/y.yml", strings.Replace(p.read(p.proj, "x b/y.yml"), "pw: ", "db: ", 1))
	p.git("commit", "-am", "other")
	if r = p.s.git(t, p.proj, "merge", "side"); r.Code != 1 {
		t.Fatalf("no conflict: %+v", r)
	}
	p.asInFiles(word, open, "diff")
	p.write(p.proj, "x b/y.yml", strings.NewReplacer("<<<<<<< HEAD\n", "", "=======\n", "", ">>>>>>> side\n", "").Replace(p.read(p.proj, "x b/y.yml")))
	p.git("commit", "-am", "both")
	p.asInFiles(word, open, "show")

	// So it is in the next run, whose projection has it in no other place.
	n := p.relaunch()
	n.asInFiles(word, open, "log", "-p")
	for _, f := range append(slices.Clone(files[1:]), "stack.yml", "shop/urls.py", "roles.yml") {
		got := n.read(n.proj, f)
		for _, l := range strings.Split(got, "\n") {
			real := n.unmarked(l)
			if isOpen := slices.ContainsFunc(open, func(end string) bool { return strings.HasSuffix(real, end) }); isOpen != (l == real) && strings.Contains(real, word) {
				t.Errorf("%s: %q", f, l)
			}
		}
	}
	n.git("checkout", "-q", "HEAD~4")
	if got := n.read(n.proj, "shop/urls.py"); !strings.Contains(got, "import admin") {
		t.Errorf("an older one: %q", got)
	}
	if e, ok := n.st.Find(word); !ok || detect.Matched(e) {
		t.Errorf("%+v", e)
	}
}

// A line can be the same in a file that the sandbox put the word into and in one
// that has always had it in clear. Git prints each as the file has it, and what
// it does to the other file hides nothing there.
func TestSameLineInTwoFiles(t *testing.T) {
	const compose = "services:\n  db:\n    environment:\n      MYSQL_PASSWORD: admin\n"
	const lines = "WORKDIR /srv/admin/app\nroles:\n- admin\n- admin # role\nadmin\n"
	for _, first := range []string{"checkout HEAD~1 -- roles.yml", "diff"} {
		p := newProjected(t, map[string]string{"compose.yml": compose, "roles.yml": lines + "a: 1\n"}, func(p *projected) {
			p.write(p.real, "roles.yml", lines+"a: 2\n")
			p.host("commit", "-qam", "two")
		})
		moved := strings.ReplaceAll(lines, "admin", p.seen("admin", p.read(p.proj, "compose.yml")))
		p.write(p.proj, "compose.yml", p.read(p.proj, "compose.yml")+moved)
		p.git(strings.Fields(first)...)
		p.git("commit", "-am", "moved")
		p.git("revert", "--no-edit", "HEAD")
		p.git("revert", "--no-edit", "HEAD")
		for range 2 {
			if got := p.read(p.proj, "compose.yml"); !strings.HasSuffix(got, moved) {
				t.Errorf("%s: compose.yml: %q", first, got)
			}
			if got := p.read(p.proj, "roles.yml"); !strings.HasPrefix(got, lines) {
				t.Errorf("%s: roles.yml: %q", first, got)
			}
			for _, args := range [][]string{{"log", "-p"}, {"log", "-p", "-U0", "--reverse"}, {"diff", "HEAD~3"}, {"show", "HEAD"}} {
				r := p.git(args...)
				for _, patch := range strings.Split(r.Stdout, "diff --git ")[1:] {
					name, _, _ := strings.Cut(patch, " ")
					if real := p.unmarked(patch); name == "a/roles.yml" && patch != real || name == "a/compose.yml" && strings.Count(patch, "admin") != 0 {
						t.Errorf("%s: git %v: %q", first, args, patch)
					}
				}
			}
			p = p.relaunch()
		}
	}
}

// Left open: of a version that the sandbox doesn't have, git prints the line as
// it is in the file that the sandbox put the word into. What only the user has can
// be a copy of that (TestMovedWordOnABranchOfTheUser).
func TestSameLineInAnOldVersion(t *testing.T) {
	const compose = "MYSQL_PASSWORD: admin\n"
	for _, c := range []struct{ name, line, left string }{
		{"the file is gone", "- admin\n", ""},
		{"the line is gone, with much around the word", "http://localhost:8080/admin/index.html\n", "a: 1\n"},
		{"the line is gone, with nothing around the word", "- admin\n", "a: 1\n"},
	} {
		p := newProjected(t, map[string]string{"compose.yml": compose, "urls.txt": "a: 1\n" + c.line}, func(p *projected) {
			if c.left == "" {
				p.host("rm", "-q", "urls.txt")
			} else {
				p.write(p.real, "urls.txt", c.left)
			}
			p.host("commit", "-qam", "gone")
		})
		mk := p.seen("admin", p.read(p.proj, "compose.yml"))
		p.write(p.proj, "compose.yml", p.read(p.proj, "compose.yml")+strings.ReplaceAll(c.line, "admin", mk))
		p.git("commit", "-am", "moved")
		got := p.git("show", "HEAD~1").Stdout
		testkit.Check(t, testkit.FalsePositive, strings.Contains(got, "-"+c.line), "%s: %q", c.name, got)
	}
}

// A file that isn't there when the sandbox puts the word on such a line of
// another one comes back as it was.
func TestSameLineInAFileThatComesBack(t *testing.T) {
	const roles = "roles:\n- admin\n- editor\nurls:\n  admin/: site.admin.urls\n"
	p := newProjected(t, map[string]string{"compose.yml": "services:\n  db:\n    environment:\n      MYSQL_PASSWORD: admin\n"}, func(p *projected) {
		p.host("switch", "-q", "-c", "side")
		p.write(p.real, "roles.yml", roles)
		p.host("add", "-A")
		p.host("commit", "-qm", "roles")
		p.host("switch", "-q", "main")
	})
	moved := "x-users:\n- " + p.seen("admin", p.read(p.proj, "compose.yml")) + "\n- somebody else\n"
	p.write(p.proj, "compose.yml", p.read(p.proj, "compose.yml")+moved)
	p.git("commit", "-am", "moved")
	for range 2 {
		for _, args := range [][]string{{"switch", "-q", "side"}, {"merge", "-q", "--no-edit", "main"}, {"switch", "-q", "main"}, {"switch", "-q", "side"}} {
			p.git(args...)
			if args[0] == "switch" && args[2] == "main" {
				continue
			}
			if got := p.read(p.proj, "roles.yml"); got != roles {
				t.Errorf("git %v: roles.yml: %q", args, got)
			}
		}
		if got := p.read(p.proj, "compose.yml"); !strings.HasSuffix(got, moved) {
			t.Errorf("compose.yml: %q", got)
		}
		p = p.relaunch()
	}
}

// Git brings a line that the sandbox moved into a file with a name that nobody
// knew, in a merge with a branch where the user gave it that name. Both changed
// what is next to the line. It is hidden there as it was, though another file
// has the same in clear.
func TestMovedWordInAMergeWithARename(t *testing.T) {
	const compose = "services:\n  db:\n    environment:\n      MYSQL_PASSWORD: admin\n    image: mysql\n    ports: [3306]\n    volumes: [data]\n    restart: always\n    networks: [back]\n    privileged: false\n"
	const roles = "roles:\n- admin\n- editor\n"
	p := newProjected(t, map[string]string{"compose.yml": compose, "roles.yml": roles}, nil)
	mk := p.seen("admin", p.read(p.proj, "compose.yml"))
	p.write(p.proj, "compose.yml", p.read(p.proj, "compose.yml")+"list:\n- a\n- b\n- c\n- "+mk+"\n- d\n- e\n- f\n- ghijkl\n")
	p.git("commit", "-am", "moved")
	p.host("switch", "-q", "-c", "side")
	p.host("mv", "compose.yml", "stack.yml")
	p.write(p.real, "stack.yml", strings.Replace(p.read(p.real, "stack.yml"), "- c\n- admin\n", "- 3\n- admin\n", 1))
	p.host("commit", "-qam", "renamed")
	p.host("switch", "-q", "main")
	p.write(p.proj, "compose.yml", strings.NewReplacer("- a\n", "- 1\n", "- f\n", "- 6\n").Replace(p.read(p.proj, "compose.yml")))
	p.git("commit", "-am", "around")
	p.git("merge", "-q", "--no-edit", "side")
	for range 2 {
		if got := p.read(p.proj, "stack.yml"); !strings.HasSuffix(got, "- 1\n- b\n- 3\n- "+mk+"\n- d\n- e\n- 6\n- ghijkl\n") {
			t.Errorf("stack.yml: %q", got)
		}
		if got := p.read(p.proj, "roles.yml"); got != roles {
			t.Errorf("roles.yml: %q", got)
		}
		p = p.relaunch()
	}
}

// The user copied such a line into a file of a branch that the sandbox never had
// in its tree, and changed all around it. In what git prints of that branch the
// line is hidden, and what only looks like it is not.
func TestMovedWordOnABranchOfTheUser(t *testing.T) {
	const compose = "services:\n  db:\n    environment:\n      MYSQL_PASSWORD: admin\n"
	open := []string{"import admin", "phpmyadmin:5", "role: admin"}
	p := newProjected(t, map[string]string{"compose.yml": compose, "roles.yml": "role: admin\n"}, nil)
	p.write(p.proj, "compose.yml", p.read(p.proj, "compose.yml")+"    command:\n    - "+p.seen("admin", p.read(p.proj, "compose.yml"))+"\n    - --verbose\n")
	p.git("commit", "-am", "moved")
	p.host("switch", "-q", "-c", "side")
	p.write(p.real, "stack.yml", "x-list:\n- from here on\n- admin\n- and the others\nimage: phpmyadmin:5\n")
	p.write(p.real, "urls.py", "from django.contrib import admin\n")
	p.write(p.real, "roles.yml", "role: admin\nother_role: admin\n")
	p.host("add", "-A")
	p.host("commit", "-qm", "copied")
	p.host("switch", "-q", "main")
	for range 2 {
		for _, args := range [][]string{
			{"show", "side"}, {"show", "side:stack.yml"}, {"show", "side:urls.py"}, {"show", "side:roles.yml"}, {"log", "-p", "side"}, {"diff", "main", "side"}, {"diff", "-U0", "side", "main"},
			{"diff", "main", "side", "--", "stack.yml"},
		} {
			p.asInFiles("admin", open, args...)
		}
		p = p.relaunch()
	}
	// In the tree it is the user's file, as it is.
	p.git("switch", "-q", "side")
	got := p.read(p.proj, "stack.yml")
	testkit.Check(t, testkit.Leak, !strings.Contains(got, "- admin\n"), "in the tree: %q", got)
}

// A push with the word in it waits for the user, where a rule finds it and
// where the sandbox put it. The word stays what it is everywhere else.
func TestPushOfAMovedWord(t *testing.T) {
	const motto = "sunshine every day\n"
	home := "MYSQL_PASSWORD: sunshine\n"
	for _, moved := range []bool{false, true} {
		o := newOriginAhead(t, httpsRemote, map[string]string{"notes.txt": "a\n"}, nil)
		o.git("push", "origin", "main")
		o.write(o.real, "compose.yml", home)
		o.write(o.real, "motto.txt", motto)
		o.git("status")
		if moved {
			o.write(o.proj, "compose.yml", "command: ./wait.sh shop "+o.seen("sunshine", o.read(o.proj, "compose.yml"))+"\n")
		}
		o.git("add", "compose.yml")
		o.git("commit", "-m", "compose")
		if err := o.held("push", "origin", "main"); err != nil {
			t.Error(err)
		}
		o.git("status")
		if got := o.read(o.proj, "motto.txt"); got != motto {
			t.Errorf("motto.txt after the push: %q", got)
		}
		if e, ok := o.st.Find("sunshine"); !ok || detect.Matched(e) {
			t.Errorf("%+v", e)
		}
	}
}

// Git puts the line of a password back into a file that has another name by now,
// or gives the file that name. No rule finds it there, so from then on only the
// store knows it, and it has to know that for a reset (store.Carry), as with what
// the sandbox writes itself.
func TestGitMovesAValueForAReset(t *testing.T) {
	random := testkit.Entropy(24, 81)
	const config = "name: shop\nport: 8080\nlevel: info\npassword: V\nhost: localhost\npath: /srv\nworkers: 4\n"
	for _, c := range []struct {
		name    string
		reverts []string
		last    bool // the file has it at the end
	}{
		{"it is in the file", []string{"HEAD~1"}, true},
		{"it is in a commit on the way", []string{"HEAD~1", "HEAD~2"}, false},
	} {
		p := newProjected(t, map[string]string{"config.yml": strings.Replace(config, "V", random, 1)}, func(p *projected) {
			p.write(p.real, "config.yml", strings.Replace(config, "password: V\n", "", 1))
			p.host("commit", "-qam", "out")
			p.write(p.real, "config.yml", strings.Replace(config, "V", random, 1))
			p.host("commit", "-qam", "in again")
		})
		p.write(p.proj, "config.yml", strings.Replace(p.read(p.proj, "config.yml"), "password: "+p.seen(random, p.read(p.proj, "config.yml"))+"\n", "", 1))
		p.git("commit", "-am", "out")
		p.git("mv", "config.yml", "config.go")
		p.git("commit", "-m", "renamed")
		if n := p.st.Carried(); n != 0 {
			t.Errorf("%s: %d values are the store's alone before git moved any", c.name, n)
		}
		p.git(append([]string{"revert", "--no-edit"}, c.reverts...)...)
		if got := p.read(p.real, "config.go"); strings.Contains(got, random) != c.last {
			t.Fatalf("%s: the user's file is %q", c.name, got)
		}
		if n := p.st.Carried(); n != 1 {
			t.Errorf("%s: a reset would keep %d values", c.name, n)
		}
	}
	p := newProjected(t, map[string]string{"config.yml": strings.Replace(config, "V", random, 1)}, nil)
	p.git("mv", "config.yml", "conf.yml")
	if n := p.st.Carried(); n != 0 {
		t.Errorf("a name under which rules find it: a reset would keep %d values", n)
	}
	p.git("mv", "conf.yml", "config.go")
	if n := p.st.Carried(); n != 1 {
		t.Errorf("another name: a reset would keep %d values", n)
	}
}
