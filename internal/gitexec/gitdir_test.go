package gitexec

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

// withGitDir is a sandbox with the .git that the proxy puts there
// (fsproj.GitDir), on a repository whose one commit has the tag v1.2.3.
func withGitDir(t *testing.T) *twoGits {
	t.Helper()
	return withGitDirOf(t, map[string]string{"src/a.txt": "a\n"})
}

func withGitDirOf(t *testing.T, tree map[string]string) *twoGits {
	t.Helper()
	g := newTwoGits(t, newProjected(t, tree, func(p *projected) { p.host("tag", "v1.2.3") }))
	for _, dir := range []string{"objects", "refs"} {
		if err := os.MkdirAll(filepath.Join(g.proj, ".git", dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	g.write(g.proj, ".git/HEAD", "ref: refs/heads/main\n")
	return g
}

// Programs that look for .git and then ask git, by their code: what they run, and
// what they get. $WS/.git is the sandbox's, so what is made there is as well.
func TestToolsThatLookForGit(t *testing.T) {
	for tool, c := range map[string]struct {
		line, want string
	}{
		// husky 7 (hagopj13/node-express-boilerplate, chatwoot/chatwoot,
		// excalidraw/excalidraw) and 9: rev-parse says whether it is a repository.
		"husky":                {"rev-parse", ""},
		"husky 4":              {"rev-parse --show-prefix --git-common-dir", "\n$WS/.git\n"},
		"pre-commit":           {"rev-parse --git-path hooks", "$WS/.git/hooks\n"},
		"pre-commit's look":    {"rev-parse --is-inside-git-dir", "false\n"},
		"versioneer":           {"rev-parse --git-dir", "$WS/.git\n"},
		"lint-staged":          {"rev-parse --absolute-git-dir --git-common-dir", "$WS/.git\n$WS/.git\n"},
		"lefthook":             {"rev-parse --path-format=absolute --show-toplevel --git-path hooks --git-path info --git-dir", "$WS\n$WS/.git/hooks\n$WS/.git/info\n$WS/.git\n"}, // authelia/authelia
		"pbr":                  {"--git-dir=.git describe --tags", "v1.2.3\n"},
		"setuptools-scm":       {"--git-dir $WS/.git describe --dirty --tags --long --match *[0-9]*", "v1.2.3-0-g$REV\n"}, // ultrajson/ultrajson, holoviz/lumen
		"its place":            {"--git-dir $WS/.git rev-parse --show-prefix", "\n"},
		"its look for changes": {"--git-dir $WS/.git status --porcelain --untracked-files=no", ""},
		"its branch":           {"--git-dir $WS/.git rev-parse --abbrev-ref HEAD", "main\n"},
	} {
		t.Run(tool, func(t *testing.T) {
			g := withGitDir(t)
			want := strings.Replace(g.expand(c.want), "$REV", strings.TrimSpace(g.host("rev-parse", "--short", "HEAD")), 1)
			if r := g.run(g.proj, nil, behaviorSplit(g.expand(c.line))...); r.Code != 0 || r.Stdout != want {
				t.Errorf("git %s: %+v, want %q", c.line, r, want)
			}
		})
	}
}

// All that setuptools-scm asks before it has a version (vcs-versioning 2.6), for
// ultrajson/ultrajson, Aider-AI/aider, holoviz/lumen and pyauth/pyotp.
func TestVersionFromTheUsersTag(t *testing.T) {
	g := withGitDir(t)
	g.lines(`
		$WS $ git version
		$WS $ git --git-dir $WS/.git rev-parse --show-prefix
		$WS $ git --git-dir $WS/.git describe --dirty --tags --long --abbrev=40 --match *[0-9]*
		$WS $ git --git-dir $WS/.git status --porcelain --untracked-files=no
		$WS $ git --git-dir $WS/.git rev-parse --abbrev-ref HEAD
		$WS $ git --git-dir $WS/.git -c log.showSignature=false log -n 1 HEAD --format=%cI
		$WS $ git --git-dir $WS/.git rev-parse --verify --quiet HEAD
		$WS $ git --git-dir $WS/.git rev-list HEAD
		$WS $ git --git-dir $WS/.git describe --exact-match --tags HEAD
		$WS $ git --git-dir $WS/.git diff --name-only`)
}

// The files that setuptools-scm (vcs-versioning 2.6) puts into a package. Refused, the
// list was empty, and Aider-AI/aider was installed without aider/resources/*.json. The
// names are those that the sandbox knows; the .gitattributes is the only one it can ask for.
func TestFilesOfAPackage(t *testing.T) {
	const line = "ls-files -z -s -- . "
	token := testkit.GitHub(3)
	tree := map[string]string{".gitattributes": "docs/* export-ignore\n", "docs/a.md": "a\n", "notes/" + token + ".txt": "n\n", ".env": "API_TOKEN=" + token + "\n"}
	for i := range 600 { // so many numbers under each other are read as one long value
		tree[fmt.Sprintf("aider/resources/%d.json", i)] = fmt.Sprintf("{\"n\": %d}\n", i)
	}
	g := withGitDirOf(t, tree)
	want := strings.TrimSuffix(g.host("ls-files", "-z", "-s", "--", ".", notExported), "\n")
	r := g.run(g.proj, nil, append([]string{"--git-dir", g.proj + "/.git"}, append(strings.Fields(line), notExported)...)...)
	testkit.AssertNoLeak(t, r.Stdout+r.Stderr, line, token)
	fields := func(s string) (out []string) {
		for _, e := range strings.Split(s, "\x00") {
			if !strings.Contains(e, "\tnotes/") {
				out = append(out, e)
			}
		}
		return out
	}
	if r.Code != 0 || !slices.Equal(fields(r.Stdout), fields(want)) || strings.Contains(r.Stdout, "docs/") {
		t.Errorf("git %s: %d, %s%.300s", line, r.Code, r.Stderr, r.Stdout)
	}
	name := regexp.MustCompile(`notes/[^\x00]+`).FindString(r.Stdout)
	if _, err := os.Stat(filepath.Join(g.proj, name)); name == "" || err != nil {
		t.Errorf("the sandbox has no file %q", name)
	}
	for _, spec := range []string{":(exclude,attr:binary)", ":(attr:export-ignore)", ":(exclude,top,attr:export-ignore)"} {
		if r := g.run(g.proj, nil, append(strings.Fields(line), spec)...); r.Code == 0 {
			t.Errorf("%s: %+v", spec, r)
		}
	}
	if r := g.run(g.proj, nil, "ls-files", "--", "notes/g*", notExported); r.Code == 0 {
		t.Errorf("with a pattern: %+v", r)
	}
}

// Where the user's own hooks are is no place for a tool of the sandbox to put
// some: it is told of the .git that it has.
func TestPlaceForHooks(t *testing.T) {
	g := withGitDir(t)
	g.host("config", "core.hooksPath", ".husky/_")
	for dir, line := range map[string]string{g.proj: "rev-parse --git-path hooks/pre-commit", g.proj + "/src": "rev-parse --path-format=absolute --git-path hooks/pre-commit"} {
		if r := g.run(dir, nil, strings.Fields(line)...); r.Stdout != g.proj+"/.git/hooks/pre-commit\n" {
			t.Errorf("git %s in %s: %+v", line, dir, r)
		}
	}
}

// The installers of hooks set core.hooksPath (husky, Husky.Net), and so does many
// a "prepare" of a package.json, which stops "npm install" when it fails. The
// setting would have the user's git run files that the sandbox writes.
func TestHooksPathIsDropped(t *testing.T) {
	g := withGitDir(t)
	before := g.users()
	for _, line := range []string{"config core.hooksPath .husky", "config --local core.hookspath .husky/_", "config core.hooksPath $WS/.githooks",
		"config --unset core.hooksPath", "config --local --unset-all core.hooksPath", "config --replace-all core.hooksPath x", "config set core.hooksPath x",
		"--git-dir=$WS/.git config core.hooksPath x"} {
		if r := g.run(g.proj, nil, strings.Fields(g.expand(line))...); r.Code != 0 || r.Stdout != "" || !strings.Contains(r.Stderr, "hooks don't run") {
			t.Errorf("git %s: %+v", line, r)
		}
	}
	// What it is, is the user's setting (simple-git-hooks asks for it).
	for _, want := range []string{"", ".husky/_\n"} {
		if want != "" {
			g.host("config", "core.hooksPath", ".husky/_")
		}
		for _, line := range []string{"config core.hooksPath", "config --local --get core.hookspath"} {
			if r := g.run(g.proj, nil, strings.Fields(line)...); r.Stdout != want || r.Stderr != "" {
				t.Errorf("git %s: %+v, want %q", line, r, want)
			}
		}
	}
	before = g.users()
	// No other setting is dropped in silence.
	for _, line := range []string{"config user.name x", "config --unset user.name", "config core.fsmonitor x", "config alias.x !sh", "config set core.pager x",
		"config --file x core.hooksPath x", "config core.hooksPath x y", "config --edit", "config user.name core.hooksPath"} {
		if r := g.run(g.proj, nil, strings.Fields(line)...); r.Code != refused {
			t.Errorf("git %s: %+v", line, r)
		}
	}
	if after := g.users(); after != before {
		t.Errorf("the user's repository, before:\n%s\nafter:\n%s", before, after)
	}
}

// Whatever the sandbox makes of its .git, the proxy's git never looks there: it
// runs nothing of it, and the commands go on with the user's repository.
func TestProxyRunsNothingOfTheSandboxsGitDir(t *testing.T) {
	g := withGitDir(t)
	mark := filepath.Join(g.out, "ran")
	touch := "touch " + mark
	g.lines("$WS $ git version")
	behaviorHost(t, g.proj, "init", "-q") // the image's git, called without the shim
	g.write(g.proj, ".git/config", "[core]\n\trepositoryformatversion = 0\n\tfsmonitor = "+touch+"\n\tpager = "+touch+"\n\tsshCommand = "+touch+
		"\n\thooksPath = "+g.proj+"/.git/hooks\n[diff]\n\texternal = "+touch+"\n[filter \"x\"]\n\tclean = "+touch+"\n\tsmudge = "+touch+
		"\n[alias]\n\tst = !"+touch+"\n[gpg]\n\tprogram = "+touch+"\n[commit]\n\tgpgsign = true\n")
	g.write(g.proj, ".git/info/attributes", "* filter=x\n")
	for _, h := range []string{"pre-commit", "post-commit", "post-checkout", "post-index-change", "reference-transaction"} {
		g.write(g.proj, ".git/hooks/"+h, "#!/bin/sh\n"+touch+"\n")
		os.Chmod(filepath.Join(g.proj, ".git/hooks", h), 0o755)
	}
	config := g.read(g.real, ".git/config")
	g.write(g.proj, "src/a.txt", "changed\n")
	g.lines(`
		$WS $ git status
		$WS $ git diff
		$WS $ git --git-dir=$WS/.git add -A
		$WS $ git commit -q -m 'from the sandbox'
		$WS $ git checkout -q -b topic
		$WS $ git rev-parse --git-path hooks
		$WS/.git $ git log -p
		$WS/.git/hooks $ git status`)
	if behaviorExists(mark) {
		t.Error("the proxy ran a program of the sandbox's")
	}
	if got := g.host("log", "--format=%s %an", "-1"); got != "from the sandbox Agent Smith\n" {
		t.Errorf("the user's last commit: %q", got)
	}
	if got := g.host("show", "--format=", "--name-only", "HEAD"); got != "src/a.txt\n" {
		t.Errorf("it holds %q", got)
	}
	if got := g.read(g.real, ".git/config"); got != config {
		t.Errorf("the user's settings:\n%s", got)
	}
	// Removed, for a tool that takes an empty one amiss, it makes no difference.
	os.RemoveAll(filepath.Join(g.proj, ".git"))
	g.lines("$WS $ git log -1\n$WS $ git --git-dir=$WS/.git log -1")
}

// "go build" asks the repository that it finds for the commit, and stops if git
// doesn't answer (Server.Answers).
func TestGoBuildInAProjectWithGitDir(t *testing.T) {
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go not installed")
	}
	g := withGitDir(t)
	g.write(g.proj, "go.mod", "module example.com/app\n\ngo 1.21\n")
	g.write(g.proj, "main.go", "package main\n\nfunc main() {}\n")
	cache, err := exec.Command(gobin, "env", "GOCACHE").Output()
	if err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.Command(gobin, args...)
		// The user's HOME: go goes on writing there when it has ended.
		cmd.Dir, cmd.Env = g.proj, append(slices.Clone(g.env), "PWD="+g.proj, "HOME="+os.Getenv("HOME"), "GOPATH="+g.out+"/go",
			"GOCACHE="+strings.TrimSpace(string(cache)), "GOTOOLCHAIN=local", "GOFLAGS=")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("go %v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	run("build", "-buildvcs=true", "-o", g.out+"/app", ".")
	if out, head := run("version", "-m", g.out+"/app"), strings.TrimSpace(g.host("rev-parse", "HEAD")); !strings.Contains(out, "vcs.revision="+head) {
		t.Errorf("the program's commit: %s", out)
	}
}
