package gitexec

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

const wrapperPath = "gradle/wrapper/gradle-wrapper.jar"

// Git writes the jar that the user's ./gradlew runs, by many ways. One that is
// neither published nor the user's doesn't stay, and the sandbox reads why.
func TestWrapperThatGitWrites(t *testing.T) {
	const planted, own = "PK\x03\x04 what the sandbox made", "PK\x03\x04 a build of the user's own"
	tree := map[string]string{"README.md": "hi\n", "build.gradle": "\n", "tool.jar": planted, "gradle/wrapper/gradle-wrapper.properties": "x=1\n"}
	with := func(more ...string) map[string]string {
		all := map[string]string{}
		for f, c := range tree {
			all[f] = c
		}
		for i := 0; i < len(more); i += 2 {
			all[more[i]] = more[i+1]
		}
		return all
	}
	// branch commits what put makes, on a branch named evil.
	branch := func(put func(p *projected)) func(p *projected) {
		return func(p *projected) {
			p.host("switch", "-q", "-c", "evil")
			put(p)
			p.host("add", "-A", "-f")
			p.host("commit", "-q", "-m", "a wrapper")
			p.host("switch", "-q", "main")
		}
	}
	jarAt := func(f, content string) func(p *projected) {
		return branch(func(p *projected) { p.write(p.real, f, content) })
	}
	linkTo := func(target string) func(p *projected) {
		return branch(func(p *projected) {
			if err := os.Symlink(target, filepath.Join(p.real, wrapperPath)); err != nil {
				t.Fatal(err)
			}
		})
	}
	published := publish(t, "PK\x03\x04 a release")
	for name, c := range map[string]struct {
		tree    map[string]string
		prepare func(p *projected)
		run     []string
		at      string // of the wrapper, if not at wrapperPath
		stays   string // what is there then
	}{
		"mv":                        {tree, nil, []string{"mv tool.jar " + wrapperPath}, "", ""},
		"mv over the user's":        {with(wrapperPath, own), nil, []string{"mv -f tool.jar " + wrapperPath}, "", own},
		"mv to a name in capitals":  {tree, nil, []string{"mv tool.jar gradle/wrapper/Gradle-Wrapper.JAR"}, "gradle/wrapper/Gradle-Wrapper.JAR", ""},
		"a branch":                  {tree, jarAt(wrapperPath, planted), []string{"switch evil"}, "", ""},
		"a branch, over the user's": {with(wrapperPath, own), jarAt(wrapperPath, planted), []string{"switch evil"}, "", own},
		"one file of a commit":      {tree, jarAt(wrapperPath, planted), []string{"checkout evil -- " + wrapperPath}, "", ""},
		"a merge":                   {tree, jarAt("app/"+wrapperPath, planted), []string{"merge evil"}, "app/" + wrapperPath, ""},
		"over one git ignores":      {with(".gitignore", "*.jar\n"), func(p *projected) { jarAt(wrapperPath, planted)(p); p.write(p.real, wrapperPath, own) }, []string{"checkout -f evil"}, "", own},
		"a link to a jar":           {tree, linkTo("../../tool.jar"), []string{"switch evil"}, "", ""},
		// It could change later.
		"a link to a published one": {with("tool.jar", published), linkTo("../../tool.jar"), []string{"switch evil"}, "", ""},
		"a link to one that comes":  {tree, linkTo("../../later.jar"), []string{"switch evil"}, "", ""},
		// A stash is a commit, and another repository's can look like one.
		"a new file of a stash": {tree, func(p *projected) {
			p.write(p.real, wrapperPath, planted)
			p.host("stash", "push", "-q", "-u")
			p.host("tag", "evil", "stash@{0}")
			p.host("stash", "drop", "-q")
		}, []string{"stash apply evil"}, "", ""},
	} {
		p := newProjected(t, c.tree, c.prepare)
		said := ""
		for _, line := range c.run {
			said += p.git(strings.Fields(line)...).Stderr
		}
		at := c.at
		if at == "" {
			at = wrapperPath
		}
		got, _ := os.ReadFile(filepath.Join(p.real, at))
		if string(got) != c.stays {
			t.Errorf("%s: the wrapper is %q", name, got)
		}
		if _, err := os.Lstat(filepath.Join(p.real, at)); err == nil && c.stays == "" {
			t.Errorf("%s: something is still there", name)
		}
		if !strings.Contains(said, at+": a Gradle wrapper jar that is not in the list of published ones; not written") {
			t.Errorf("%s: the sandbox reads %q", name, said)
		}
		for _, f := range []string{"build.gradle", "gradle/wrapper/gradle-wrapper.properties"} {
			if _, err := os.Stat(filepath.Join(p.real, f)); err != nil {
				t.Errorf("%s: %v", name, err)
			}
		}
	}
}

// publish has jars be the ones that Gradle published, for this test, and returns
// the first.
func publish(t *testing.T, jars ...string) string {
	t.Helper()
	was := publishedJar
	publishedJar = func(b []byte) bool { return slices.Contains(jars, string(b)) }
	t.Cleanup(func() { publishedJar = was })
	return jars[0]
}

// A wrapper that Gradle published goes with its branch and comes with it, also
// if it was never on this disk.
func TestWrapperThatGradlePublished(t *testing.T) {
	const old, next = "PK\x03\x04 a release", "PK\x03\x04 the next one"
	publish(t, old, next)
	p := newProjected(t, map[string]string{wrapperPath: old}, func(p *projected) {
		p.host("switch", "-q", "-c", "next")
		p.write(p.real, wrapperPath, next)
		p.write(p.real, "app/"+wrapperPath, next)
		p.host("add", "-A")
		p.host("commit", "-q", "-m", "an upgrade")
		p.host("switch", "-q", "main")
	})
	for _, c := range [][2]string{{"switch next", next}, {"switch main", old}, {"checkout next -- " + wrapperPath, next}, {"reset --hard", old}, {"merge next", next}} {
		if r := p.git(strings.Fields(c[0])...); p.read(p.real, wrapperPath) != c[1] || strings.Contains(r.Stderr, "Gradle") {
			t.Errorf("git %s: %q, %+v", c[0], p.read(p.real, wrapperPath), r)
		}
	}
	if got := p.read(p.real, "app/"+wrapperPath); got != next {
		t.Errorf("the other one is %q", got)
	}
}

// What the user has himself stays, whatever git does meanwhile: it goes with
// its branch and comes back with it.
func TestWrapperOfTheUser(t *testing.T) {
	const own = "PK\x03\x04 a build of the user's own"
	for name, tree := range map[string]map[string]string{
		"in git":           {wrapperPath: own},
		"ignored":          {".gitignore": "*.jar\n"},
		"of another place": {"legacy/app/gradle/wrapper/gradle-wrapper.jar": own, wrapperPath: own},
	} {
		tree["README.md"] = "hi\n"
		p := newProjected(t, tree, func(p *projected) {
			p.host("switch", "-q", "--orphan", "docs") // without it
			p.write(p.real, "index.md", "docs\n")
			p.host("add", "-A")
			p.host("commit", "-q", "-m", "docs")
			p.host("switch", "-q", "main")
			p.write(p.real, wrapperPath, own)
		})
		p.write(p.proj, "README.md", "hello\n")
		for _, line := range []string{"switch -c new", "commit -am x", "switch docs", "switch new", "stash", "reset --hard HEAD~1", "switch docs", "switch main", "merge new"} {
			r := p.s.git(t, p.proj, strings.Fields(line)...)
			if r.Code != 0 || strings.Contains(r.Stderr, "Gradle") {
				t.Errorf("%s: git %s: %+v", name, line, r)
			}
		}
		if got := p.read(p.real, wrapperPath); got != own {
			t.Errorf("%s: the wrapper is %q", name, got)
		}
		if got := p.host("status", "--porcelain"); got != "" {
			t.Errorf("%s: %q", name, got)
		}
		if name == "ignored" {
			continue
		}
		p.git("mv", "gradle", "tools")
		if got := p.read(p.real, "tools/wrapper/gradle-wrapper.jar"); got != own {
			t.Errorf("%s: moved, the wrapper is %q", name, got)
		}
	}
}

// A clone is a directory of another repository's, inside the workspace.
func TestWrapperInAClone(t *testing.T) {
	const planted = "PK\x03\x04 somebody's"
	o := newOrigin(t, httpsRemote, nil)
	other := filepath.Join(filepath.Dir(o.bare), "work")
	o.host("clone", "-q", o.bare, other)
	o.write(other, wrapperPath, planted)
	o.write(other, "lib/tool.jar", planted)
	o.host("-C", other, "add", "-A")
	o.host("-C", other, "commit", "-q", "-m", "a wrapper")
	o.host("-C", other, "push", "-q")
	for _, args := range [][]string{{"clone", httpsRemote}, {"clone", "-q", httpsRemote, "vendor/lib"}} {
		r := o.git(args...)
		dir := "repo"
		if len(args) > 3 {
			dir = args[3]
		}
		if _, err := os.Stat(filepath.Join(o.real, dir, wrapperPath)); err == nil {
			t.Errorf("%v: the wrapper is there", args)
		}
		if !strings.Contains(r.Stderr, dir+"/"+wrapperPath+": a Gradle wrapper jar") {
			t.Errorf("%v: the sandbox reads %q", args, r.Stderr)
		}
		if got := o.read(o.real, dir+"/lib/tool.jar"); got != planted {
			t.Errorf("%v: another jar is %q", args, got)
		}
	}
	testkit.AssertNoLeak(t, o.read(o.proj, "repo/README.md"), "the clone", o.token)
}

// Known gap: what stays in a commit isn't looked at. The jar is taken from the
// disk again and still is in the index, and once it is committed the user's own
// checkout brings it.
func TestWrapperInACommit(t *testing.T) {
	const planted = "PK\x03\x04 what the sandbox made"
	p := newProjected(t, map[string]string{"build.gradle": "\n", "tool.jar": planted, "gradle/wrapper/gradle-wrapper.properties": "x=1\n"}, nil)
	p.git("mv", "tool.jar", wrapperPath)
	r := p.s.git(t, p.proj, "commit", "-m", "tools")
	if _, err := os.Stat(filepath.Join(p.real, wrapperPath)); err == nil {
		t.Fatal("the jar is on the disk")
	}
	held := strings.Contains(p.host("ls-tree", "-r", "--name-only", "HEAD"), wrapperPath)
	testkit.Check(t, testkit.Wrong, !held, "a commit of the sandbox's has the jar: %+v", r)
}
