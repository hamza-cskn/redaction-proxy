package gitexec

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestMain lets this program be the "git" of a sandbox: the shim turns into the
// image's own git, which would be the end of the tests in their own process.
func TestMain(m *testing.M) {
	if filepath.Base(os.Args[0]) == "git" {
		os.Exit(Shim(os.Args[1:], os.Stdout, os.Stderr))
	}
	os.Exit(m.Run())
}

// twoGits is a sandbox as the programs in it see it: "git" is the shim, the next
// one on PATH the image's own, and the proxy answers for the user's repository.
type twoGits struct {
	*projected
	out   string // outside the workspace: the sandbox's home, its caches, its /tmp
	env   []string
	asked []string // what reached the proxy
}

func newTwoGits(t *testing.T, p *projected) *twoGits {
	t.Helper()
	out, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	g := &twoGits{projected: p, out: out}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var c Call
		json.Unmarshal(body, &c)
		g.asked = append(g.asked, strings.Join(c.Args, " "))
		r.Body = io.NopCloser(bytes.NewReader(body))
		p.s.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	self, _ := os.Executable()
	real, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not installed")
	}
	for link, to := range map[string]string{"bin/git": self, "own/git": real} {
		os.MkdirAll(filepath.Dir(filepath.Join(out, link)), 0o755)
		if err := os.Symlink(to, filepath.Join(out, link)); err != nil {
			t.Fatal(err)
		}
	}
	p.write(out, ".gitconfig", "[user]\n\tname = Sandbox\n\temail = sandbox@example.com\n")
	g.env = []string{"PATH=" + out + "/bin:" + out + "/own:/usr/bin:/bin", "HOME=" + out, "GIT_CONFIG_NOSYSTEM=1",
		URLEnv + "=" + srv.URL, WorkTreeEnv + "=" + p.proj}
	return g
}

// run runs a git command in dir, as a program of the sandbox does.
func (g *twoGits) run(dir string, env []string, args ...string) Reply {
	g.t.Helper()
	cmd := exec.Command(filepath.Join(g.out, "bin/git"), args...)
	var out, stderr bytes.Buffer
	cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = dir, append(append([]string{"PWD=" + dir}, g.env...), env...), &out, &stderr
	var exit *exec.ExitError
	if err := cmd.Run(); err != nil && !errors.As(err, &exit) {
		g.t.Fatal(err)
	}
	return Reply{Stdout: out.String(), Stderr: stderr.String(), Code: cmd.ProcessState.ExitCode()}
}

// lines runs the commands of a tool, "<folder> $ git …" each: all have to work.
// $WS is the workspace, $OUT a folder that is none of the user's.
func (g *twoGits) lines(script string) {
	g.t.Helper()
	for line := range strings.Lines(script) {
		if line = strings.TrimSpace(g.expand(line)); line == "" {
			continue
		}
		dir, line, _ := strings.Cut(line, " $ git ")
		if r := g.run(dir, nil, behaviorSplit(line)...); r.Code != 0 {
			g.t.Fatalf("in %s, git %s: %+v", dir, line, r)
		}
	}
}

func (g *twoGits) expand(s string) string {
	return strings.NewReplacer("$WS", g.proj, "$OUT", g.out).Replace(s)
}

// users is all of the user's repository that a command could have changed.
func (g *twoGits) users() string {
	g.t.Helper()
	config, err := os.ReadFile(filepath.Join(g.real, ".git/config"))
	if err != nil {
		g.t.Fatal(err)
	}
	return g.host("for-each-ref") + g.host("status", "--porcelain", "--ignored") + g.host("stash", "list") + string(config)
}

// library makes a repository on a "server" outside the workspace, for the tools
// to clone, and returns its commit.
func (g *twoGits) library() string {
	g.t.Helper()
	src := filepath.Join(g.out, "src")
	g.write(src, "lib.rb", "one\n")
	for _, args := range [][]string{{"init", "-q", "-b", "main"}, {"add", "."}, {"commit", "-q", "-m", "lib"}, {"tag", "v1"},
		{"clone", "-q", "--bare", src, g.out + "/srv/lib.git"}} {
		behaviorHost(g.t, src, args...)
	}
	return strings.TrimSpace(behaviorHost(g.t, src, "rev-parse", "HEAD"))
}

// Which git runs a command. $WS is the workspace. In the sandbox it has a
// repository that its own git made (node_modules/dep), and has made one of its .git
// too. $OUT has a clone, a bare repository, and "in", a link to $WS/src. The
// projects are from the 226 public ones of projects_test.go.
func TestWhoseGit(t *testing.T) {
	const lib = "https://github.com/acme/lib.git"
	const own = "own"
	top, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ws, out := filepath.Join(top, "workspace"), filepath.Join(top, "tmp")
	for _, repo := range []string{ws + "/.git", ws + "/node_modules/dep/.git", out + "/clone/.git", out + "/lib.git"} {
		for _, d := range []string{"objects", "refs"} {
			os.MkdirAll(filepath.Join(repo, d), 0o755)
		}
		os.WriteFile(filepath.Join(repo, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644)
	}
	for _, d := range []string{ws + "/src", ws + "/node_modules/dep/lib", ws + "/linked", out + "/clone/lib"} {
		os.MkdirAll(d, 0o755)
	}
	os.WriteFile(ws+"/linked/.git", []byte("gitdir: "+out+"/clone/.git\n"), 0o644)
	os.Symlink(ws+"/src", out+"/in")
	os.Symlink(out+"/clone", ws+"/away")
	expand := strings.NewReplacer("$WS", ws, "$OUT", out)

	for _, c := range []struct {
		dir, line string
		env       string // "NAME=value …"
		want      string // own, or what the proxy gets: "<folder> $ <command>", "" for the same as here
	}{
		// Bundler, for a gem from git: github/choosealicense.com, mastodon/mastodon,
		// openstreetmap/openstreetmap-website, pglombardo/PasswordPusher.
		{dir: "$WS", line: "-c gc.auto=0 -c maintenance.auto=false clone --bare --no-hardlinks --quiet --no-tags --depth 1 --single-branch -- " + lib + " $OUT/cache/lib-1a2b", want: own},
		{dir: "$WS", line: "-c gc.auto=0 -c maintenance.auto=false clone --no-checkout --quiet $OUT/lib.git $OUT/gems/lib-1a2b", want: own},
		{dir: "$WS", line: "-C $OUT/clone -c gc.auto=0 -c maintenance.auto=false fetch --force --quiet $OUT/lib.git 1a2b", want: own},
		{dir: "$WS", line: "-C $OUT/clone -c gc.auto=0 -c maintenance.auto=false reset --hard 1a2b", want: own},
		{dir: "$WS", line: "-C $OUT/clone submodule update --init --recursive", want: own},
		// pip, and pipenv through it: django/djangoproject.com, outreachy/website.
		{dir: "$WS", line: "clone --filter=blob:none --quiet " + lib + " $OUT/pip-req-build", want: own},
		{dir: "$OUT/clone", line: "checkout -q 1a2b", want: own},
		// Composer, when it can't fetch the zip.
		{dir: "$WS", line: "clone --mirror -- " + lib + " $OUT/cache/vcs/lib", want: own},
		{dir: "$WS", line: "clone -qnb v1 git@github.com:acme/lib.git $OUT/x", want: own},
		{dir: "$WS", line: "clone file://$OUT/lib.git ../tmp/x", want: own},
		{dir: "$WS", line: "clone --no-checkout $OUT/lib.git/ $WS/vendor/acme/lib --dissociate --reference $OUT/lib.git/", want: own},
		// npm, before it fetches a package from git: with the user's keys, the proxy
		// asks nobody that the user's repository doesn't name.
		{dir: "$WS", line: "--no-replace-objects ls-remote " + lib, want: own},
		{dir: "$WS", line: "ls-remote --tags -q " + lib + " v1", want: own},
		// dbt debug takes a git that fails here for none: dbt-labs/jaffle_shop_duckdb.
		{dir: "$WS", line: "--help", want: own},
		{dir: "$WS", line: "", want: own},
		{dir: "$WS", line: "help log", want: own},
		{dir: "$WS", line: "commit --help", want: own},
		{dir: "$WS", line: "clone -h", want: own},
		{dir: "$WS", line: "--exec-path", want: own},
		// Global settings, at the start: go-gitea/gitea.
		{dir: "$WS", line: "config --global --get core.quotepath", want: own},
		{dir: "$WS", line: "config --get --global core.quotepath", want: own},
		{dir: "$WS", line: "config set --global user.name x", want: own},
		{dir: "$WS", line: "config --system --list", want: own},
		// Tests that make a repository of their own: git-bug/git-bug, helix-editor/helix, rust-lang/crates.io.
		{dir: "$WS", line: "init /tmp/repo", want: own},
		{dir: "$WS", line: "init -q -b main --bare $OUT/new.git", want: own},
		{dir: "$WS", line: "-C $OUT init", want: own},
		{dir: "$WS", line: "--git-dir $OUT/clone/.git log", want: own},
		{dir: "$WS", line: "-C $OUT/clone status --porcelain", want: own},
		// A tool's own repository over the user's files (Gemini CLI, OpenCode).
		{dir: "$WS", line: "--git-dir $OUT/clone/.git --work-tree $WS add .", want: own},
		{dir: "$WS", line: "--git-dir=$OUT/clone/.git --work-tree=$WS write-tree", want: own},
		{dir: "$WS", line: "add -A", env: "GIT_DIR=$OUT/clone/.git GIT_WORK_TREE=$WS", want: own},
		{dir: "$WS", line: "init", env: "GIT_DIR=$OUT/shadow", want: own},
		// Go's module cache.
		{dir: "$OUT/lib.git", line: "log -n1", env: "GIT_DIR=$OUT/lib.git", want: own},
		// By the folder, whatever way it was reached.
		{dir: "$OUT", line: "status", want: own},
		{dir: "$OUT", line: "--version", want: own},
		{dir: "$OUT", line: "clone " + lib, want: own},
		{dir: "$OUT", line: "clone " + lib + " $WS/libs/app", want: own},
		{dir: "$OUT", line: "--no-such-option status", want: own},
		{dir: "$WS/away", line: "status", want: own},
		{dir: "$WS/away/lib", line: "-C .. status", want: own},
		{dir: "$WS/node_modules/dep", line: "rev-parse HEAD", want: own},
		{dir: "$WS/node_modules/dep/lib", line: "commit -am x", want: own},
		{dir: "$WS", line: "-C node_modules/dep status", want: own},
		{dir: "$WS", line: "--git-dir=node_modules/dep/.git log", want: own},
		{dir: "$WS", line: "clone node_modules/dep $OUT/x", want: own},
		{dir: "$WS/node_modules", line: "clone dep copy", want: own},
		{dir: "$WS", line: "clone --bare --depth 1 file://$WS/node_modules/dep $OUT/x", want: own},
		{dir: "$WS", line: "ls-remote file://$WS/node_modules/dep", want: own},
		{dir: "$WS", line: "http-backend", env: "GIT_PROJECT_ROOT=./tmp/index-bare", want: own}, // rust-lang/crates.io
		{dir: "$WS", line: "daemon --base-path=$WS/tmp", want: own},
		{dir: "$WS/linked", line: "status", want: own},

		// The user's repository: all as before.
		{dir: "$WS", line: "status"},
		{dir: "$WS/src", line: "log --oneline -- x"},
		{dir: "$WS/src", line: "add -A"},
		{dir: "$WS", line: "commit -m --help"},
		{dir: "$WS", line: "grep -h password"},
		{dir: "$WS", line: "--version", want: "$WS $ version"},
		{dir: "$WS", line: "version"},
		{dir: "$WS", line: "-c color.ui=false --no-pager log"},
		{dir: "$WS", line: "-C src log", want: "$WS/src $ log"},
		{dir: "$WS", line: "-C $OUT/clone -C $WS status", want: "$WS $ status"},
		{dir: "$WS/node_modules", line: "status"},
		{dir: "$OUT", line: "-C $WS status", want: "$WS $ status"},
		{dir: "$OUT/in", line: "status", want: "$WS/src $ status"},
		{dir: "$WS", line: "status", env: "GIT_WORK_TREE=$WS"},
		{dir: "$WS/src", line: "status", env: "GIT_DIR=.git"},
		{dir: "$WS/.git", line: "log"},
		// By its .git: setuptools-scm (ultrajson/ultrajson, Aider-AI/aider), pbr.
		{dir: "$WS", line: "--git-dir $WS/.git describe --tags --long", want: "$WS $ describe --tags --long"},
		{dir: "$WS", line: "--git-dir=.git log -1", want: "$WS $ log -1"},
		{dir: "$OUT", line: "--git-dir $WS/.git describe --tags", want: "$WS $ describe --tags"},
		{dir: "$WS", line: "status", env: "GIT_DIR=$WS/.git"},
		{dir: "$WS/src", line: "--git-dir=$WS/.git --work-tree=$WS status", want: "$WS/src $ status"},
		{dir: "$OUT", line: "--git-dir=$WS/.git --work-tree=$WS add -A", want: "$WS $ add -A"},
		{dir: "$WS", line: "config user.name"},
		{dir: "$WS", line: "config user.name --global"},
		{dir: "$WS", line: "remote -v"},
		// Its remotes, with the user's keys, and what is written into it.
		{dir: "$WS", line: "ls-remote"},
		{dir: "$WS", line: "ls-remote --heads origin"},
		{dir: "$WS", line: "fetch " + lib},
		{dir: "$WS", line: "pull " + lib + " main"},
		{dir: "$WS", line: "push " + lib + " main"},
		// A clone into the workspace is the proxy's: the user gets it too. One of the
		// user's own repository isn't to be had.
		{dir: "$WS", line: "clone " + lib},
		{dir: "$WS", line: "clone " + lib + " libs/app"},
		{dir: "$WS", line: "clone " + lib + " $WS/libs/app"},
		{dir: "$WS", line: "clone " + lib + " $OUT/in/app"},
		{dir: "$WS", line: "clone . $OUT/x"},
		{dir: "$WS", line: "clone $WS $OUT/x"},
		{dir: "$WS", line: "clone file://$WS $OUT/x"},
		{dir: "$WS", line: "clone $OUT/in/.. $OUT/x"},
		{dir: "$WS", line: "clone src $OUT/x"},
		{dir: "$WS", line: "ls-remote node_modules/none"},
		// What it says of these: TestMixFetchesADependency and those behind it.
		{dir: "$WS", line: "init"},
		{dir: "$WS", line: "init sub"},
		{dir: "$WS", line: "init --bare $WS/sub"},
		// Can't be told.
		{dir: "$WS", line: "clone --no-such-option " + lib + " $OUT/x"},
		{dir: "$WS", line: "clone --separate-git-dir=$OUT/g " + lib + " $OUT/x"},
		{dir: "$WS", line: "--no-such-option -C $OUT/clone status"},
		{dir: "$WS", line: "--git-dir"},
		{dir: "$WS", line: "-C=$OUT/clone status"},
		{dir: "$WS", line: "--exec-path=$OUT status"},
		// A repository in the workspace that isn't there: Mix, in deps/<name>.
		{dir: "$WS/src", line: "--git-dir=.git remote add origin " + lib},
		{dir: "$WS", line: "commit -am x", env: "GIT_DIR=$WS/src/no.git", want: "$WS $ --git-dir=$WS/src/no.git commit -am x"},
		// The files of another folder, for the user's repository.
		{dir: "$WS", line: "checkout -f main", env: "GIT_WORK_TREE=$OUT/release", want: "$WS $ --work-tree=$OUT/release checkout -f main"},
		{dir: "$WS", line: "--work-tree $OUT/release log", want: "$WS $ log"},
		{dir: "$WS", line: "--git-dir=$WS/.git --work-tree=$OUT/release checkout -f", want: "$WS $ --work-tree=$OUT/release checkout -f"},
		{dir: "$OUT", line: "--git-dir=$WS/.git checkout -f", want: "$OUT $ --work-tree=$OUT checkout -f"},
		{dir: "$WS/src", line: "--git-dir=$WS/.git status", want: "$WS/src $ --work-tree=$WS/src status"},
	} {
		t.Run(strings.TrimSpace(c.env+" git "+c.line)+" in "+c.dir, func(t *testing.T) {
			env := map[string]string{}
			for _, e := range strings.Fields(expand.Replace(c.env)) {
				name, val, _ := strings.Cut(e, "=")
				env[name] = val
			}
			call, isOwn := route(behaviorSplit(expand.Replace(c.line)), expand.Replace(c.dir), ws, func(n string) string { return env[n] })
			got := own
			if !isOwn {
				got = call.Dir + " $ " + strings.Join(call.Args, " ")
			}
			if c.want == "" {
				c.want = c.dir + " $ " + c.line
			}
			if want := expand.Replace(c.want); got != want {
				t.Errorf("got  %s\nwant %s", got, want)
			}
		})
	}
}

// What Bundler and pip run for a package from git, from a folder of the workspace,
// by their code (Bundler 4.0, pip 26.3; "submodule foreach" is Bundler's too). Each
// goes on in its clone. The proxy hears of the version only.
func TestPackageManagersCloneWithTheSandboxsGit(t *testing.T) {
	const quiet = "-c gc.auto=0 -c maintenance.auto=false "
	for tool, script := range map[string]string{
		"bundler": `
			$WS $ git --version
			$WS $ git ` + quiet + `clone --bare --no-hardlinks --quiet --no-tags --depth 1 --single-branch -- file://$OUT/srv/lib.git $OUT/cache/lib
			$WS $ git -C $OUT/cache/lib ` + quiet + `fetch --force --quiet --no-tags file://$OUT/srv/lib.git refs/heads/main:refs/heads/main
			$WS $ git -C $OUT/cache/lib ` + quiet + `rev-parse --verify main
			$WS $ git -C $OUT/cache/lib ` + quiet + `cat-file -e $REV
			$WS $ git ` + quiet + `clone --no-checkout --quiet $OUT/cache/lib $OUT/pkg
			$WS $ git -C $OUT/pkg ` + quiet + `remote set-url origin $OUT/cache/lib
			$WS $ git -C $OUT/pkg ` + quiet + `fetch --force --quiet $OUT/cache/lib $REV
			$WS $ git -C $OUT/pkg ` + quiet + `reset --hard $REV
			$WS $ git -C $OUT/pkg ` + quiet + `submodule update --init --recursive
			$WS $ git -C $OUT/pkg ` + quiet + `submodule foreach --quiet 'git -C $toplevel submodule deinit --force $sm_path'`,
		"pip": `
			$WS $ git version
			$WS/src $ git clone --filter=blob:none --quiet file://$OUT/srv/lib.git $OUT/pkg
			$OUT/pkg $ git show-ref v1
			$OUT/pkg $ git rev-parse -q --verify $REV^{commit}
			$OUT/pkg $ git fetch -q file://$OUT/srv/lib.git $REV
			$OUT/pkg $ git checkout -q $REV
			$OUT/pkg $ git config --get-regexp 'remote\..*\.url'
			$OUT/pkg $ git rev-parse HEAD
			$OUT/pkg $ git submodule update --init --recursive -q`,
	} {
		t.Run(tool, func(t *testing.T) {
			g := newTwoGits(t, newProjected(t, map[string]string{"src/a.txt": "a\n"}, nil))
			rev, before := g.library(), g.users()
			g.lines(strings.ReplaceAll(script, "$REV", rev))
			if got := g.read(g.out, "pkg/lib.rb"); got != "one\n" {
				t.Errorf("the package: %q", got)
			}
			if got := strings.Join(g.asked, "; "); got != "version" {
				t.Errorf("the proxy was asked: %s", got)
			}
			if after := g.users(); after != before {
				t.Errorf("the user's repository, before:\n%s\nafter:\n%s", before, after)
			}
		})
	}
}

// go-gitea/gitea reads its global settings at start. Git says 1 for one that isn't
// set, and Gitea goes on; any other code stops it. What it sets is the sandbox's.
func TestGlobalSettingsAreTheSandboxs(t *testing.T) {
	g := newTwoGits(t, newProjected(t, map[string]string{"a.txt": "a\n"}, nil))
	before := g.users()
	if r := g.run(g.proj, nil, "config", "--global", "--get", "core.quotepath"); r.Code != 1 || r.Stdout+r.Stderr != "" {
		t.Errorf("one that isn't set: %+v", r)
	}
	if r := g.run(g.proj, nil, "config", "--global", "core.quotepath", "false"); r.Code != 0 {
		t.Errorf("to set it: %+v", r)
	}
	if r := g.run(g.proj, nil, "config", "--global", "--get", "core.quotepath"); r.Stdout != "false\n" {
		t.Errorf("to read it then: %+v", r)
	}
	if r := g.run(g.proj, nil, "--help"); r.Code != 0 || !strings.Contains(r.Stdout, "usage: git") { // dbt debug: dbt-labs/jaffle_shop_duckdb
		t.Errorf("--help: %+v", r)
	}
	if after := g.users(); after != before || len(g.asked) > 0 {
		t.Errorf("the proxy was asked %q; the user's repository:\n%s", g.asked, after)
	}
}

// The tests of git-bug/git-bug and rust-lang/crates.io work in a repository under
// /tmp, from a directory in the workspace.
func TestRepositoryOutsideTheWorkspace(t *testing.T) {
	g := newTwoGits(t, newProjected(t, map[string]string{"a.txt": "a\n"}, nil))
	before := g.users()
	g.lines(`
		$WS $ git init -q -b main $OUT/repo
		$WS $ git -C $OUT/repo commit -q --allow-empty -m theirs
		$WS $ git --git-dir $OUT/repo/.git log -1`)
	if after := g.users(); after != before || len(g.asked) > 0 {
		t.Errorf("the proxy was asked %q; the user's repository:\n%s", g.asked, after)
	}
	// The user's own, from there.
	if r := g.run(g.out, nil, "-C", g.proj, "log", "--format=%s"); r.Stdout != "init\n" || len(g.asked) != 1 {
		t.Errorf("the user's log: %+v, asked %q", r, g.asked)
	}
}

// Tools that keep a repository of their own over the working tree name it with
// GIT_DIR (Gemini CLI's checkpoints) or with an option (OpenCode's snapshots). What
// they commit is the sandbox's. The user's branch has nothing of it.
func TestShadowRepository(t *testing.T) {
	g := newTwoGits(t, newProjected(t, map[string]string{"a.txt": "a\n"}, nil))
	before := g.users()
	g.write(g.proj, "a.txt", "work in progress\n")
	env := []string{"GIT_DIR=" + g.out + "/shadow", "GIT_WORK_TREE=" + g.proj}
	for _, line := range []string{"init -q", "add -A", "commit -q -m checkpoint"} {
		if r := g.run(g.proj, env, behaviorSplit(line)...); r.Code != 0 {
			t.Fatalf("git %s: %+v", line, r)
		}
	}
	if after := g.users(); after != before || len(g.asked) > 0 {
		t.Errorf("the proxy was asked %q; the user's repository:\n%s", g.asked, after)
	}
	g.write(g.proj, "a.txt", "broken\n")
	g.lines("$WS $ git --git-dir $OUT/shadow --work-tree $WS checkout -- .")
	if got := g.read(g.proj, "a.txt"); got != "work in progress\n" {
		t.Errorf("after the undo: %q", got)
	}
}

// An image of the user's (launch -sandbox-base) can be without git. The user's
// repository has the proxy's then, and all else has none.
func TestImageWithoutGit(t *testing.T) {
	g := newTwoGits(t, newProjected(t, map[string]string{"a.txt": "a\n"}, nil))
	empty := []string{"PATH=" + g.out + "/bin"}
	r := g.run(g.proj, empty, "clone", "-q", "https://github.com/acme/lib.git", g.out+"/lib")
	if r.Code != 127 || !strings.Contains(r.Stderr, "-sandbox-dockerfile") || !strings.Contains(r.Stderr, g.proj) {
		t.Errorf("a clone to the cache: %+v", r)
	}
	if r := g.run(g.proj, empty, "log", "--format=%s"); r.Code != 0 || r.Stdout != "init\n" {
		t.Errorf("the user's repository: %+v", r)
	}
}
