package gitexec

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

// clones has the image's git find acme's repositories on github.com, which are in
// $OUT/srv.
func (g *twoGits) clones() {
	g.write(g.out, ".gitconfig", g.read(g.out, ".gitconfig")+"[url \"file://"+g.out+"/srv/\"]\n\tinsteadOf = https://github.com/acme/\n")
}

// making is a sandbox on a repository with this .gitignore, and with a clone of the
// user's own in libs/app.
func making(t *testing.T, ignore string) (g *twoGits, rev string) {
	t.Helper()
	g = newTwoGits(t, newProjected(t, map[string]string{".gitignore": ignore, "src/a.txt": "a\n"}, func(p *projected) {
		p.host("init", "-q", "-b", "main", "libs/app")
		p.write(p.real, "libs/app/b.txt", "b\n")
		behaviorHost(t, filepath.Join(p.real, "libs/app"), "add", ".")
		behaviorHost(t, filepath.Join(p.real, "libs/app"), "commit", "-q", "-m", "the user's")
	}))
	rev = g.library()
	g.clones()
	return g, rev
}

// Mix fetches a dependency from git in deps/<name>, which each project's .gitignore has:
// hexpm/hexpm, plausible/analytics, thechangelog/changelog.com. The lines are those of
// Mix.SCM.Git (Elixir 1.19).
func TestMixFetchesADependency(t *testing.T) {
	g, rev := making(t, "/_build\n/deps\n")
	before := g.users()
	os.MkdirAll(filepath.Join(g.proj, "deps/lib"), 0o755)
	g.lines(strings.ReplaceAll(`
		$WS/deps/lib $ git -c core.hooksPath='' init --quiet
		$WS/deps/lib $ git --git-dir=.git remote add origin https://github.com/acme/lib.git
		$WS/deps/lib $ git --version
		$WS/deps/lib $ git --git-dir=.git config remote.origin.url https://github.com/acme/lib.git
		$WS/deps/lib $ git --git-dir=.git fetch --force --quiet --progress --depth=1 origin $REV
		$WS/deps/lib $ git --git-dir=.git checkout --force --quiet $REV
		$WS/deps/lib $ git -c core.hooksPath='' --git-dir=.git submodule update --init --recursive`, "$REV", rev))
	if got := g.read(g.proj, "deps/lib/lib.rb"); got != "one\n" {
		t.Errorf("the dependency: %q", got)
	}
	if r := g.run(g.proj+"/deps/lib", nil, "--git-dir=.git", "rev-parse", "--verify", "--quiet", "HEAD"); r.Stdout != rev+"\n" {
		t.Errorf("its commit: %+v, want %s", r, rev)
	}
	if after := g.users(); after != before || behaviorExists(filepath.Join(g.real, "deps")) {
		t.Errorf("the user's repository, before:\n%s\nafter:\n%s", before, after)
	}
}

// rust-lang/crates.io keeps its index in tmp/index-bare: script/init-local-index.sh makes
// it, and the server clones it to /tmp, pushes to it and serves it.
func TestIndexInTheWorkspace(t *testing.T) {
	g, _ := making(t, "/tmp\n")
	before := g.users()
	os.MkdirAll(filepath.Join(g.proj, "tmp"), 0o755)
	g.lines(`
		$WS $ git init -q --bare --initial-branch=master tmp/index-bare
		$WS $ git init -q --initial-branch=master tmp/index-tmp`)
	g.write(g.proj, "tmp/index-tmp/config.json", "{}\n")
	g.lines(`
		$WS/tmp/index-tmp $ git add config.json
		$WS/tmp/index-tmp $ git commit -qm 'Initial commit'
		$WS/tmp/index-tmp $ git remote add origin file://$WS/tmp/index-tmp/../index-bare
		$WS/tmp/index-tmp $ git push -q origin master -u`)
	g.write(g.proj, "tmp/index-bare/git-daemon-export-ok", "")
	g.lines(`
		$WS $ git clone --bare --single-branch --depth 1 file://$WS/tmp/index-bare $OUT/index
		$OUT/index $ git fetch --depth 1 origin master
		$OUT/index $ git push --force-with-lease=refs/heads/master:FETCH_HEAD origin HEAD:refs/heads/master
		$WS $ git ls-remote file://$WS/tmp/index-bare`)
	served := []string{"REQUEST_METHOD=GET", "GIT_PROJECT_ROOT=./tmp/index-bare", "PATH_INFO=/info/refs", "QUERY_STRING=service=git-upload-pack", "REMOTE_USER=", "REMOTE_ADDR=127.0.0.1"}
	if r := g.run(g.proj, served, "http-backend"); r.Code != 0 || !strings.Contains(r.Stdout, "refs/heads/master") {
		t.Errorf("served: %+v", r)
	}
	served[1] = "GIT_PROJECT_ROOT=."
	if r := g.run(g.proj, served, "http-backend"); strings.Contains(r.Stdout, "refs/heads") {
		t.Errorf("the user's repository is served: %+v", r)
	}
	if after := g.users(); after != before || behaviorExists(filepath.Join(g.real, "tmp")) {
		t.Errorf("the user's repository, before:\n%s\nafter:\n%s", before, after)
	}
}

// A clone into a folder that git ignores is the sandbox's: the user gets nothing from
// there, and the sandbox saw nothing of the user's clone. elixirschool/school_house
// fetches its texts so ("make" removes content first), CMake the sources of a package.
func TestSandboxClonesIntoAnIgnoredFolder(t *testing.T) {
	const lib = "https://github.com/acme/lib.git"
	for line, at := range map[string]string{
		"clone --branch main --single-branch --depth 1 " + lib + " content": "content",
		"clone " + lib:        "lib",
		"clone --bare " + lib: "lib.git",
		"clone --no-checkout --config advice.detachedHead=false --progress " + lib + " build/lib-src": "build/lib-src",
		"clone --filter=blob:none --quiet " + lib + " .venv/src/lib":                                  ".venv/src/lib",
		"clone --recursive --depth=1 " + lib + " $WS/node_modules/x":                                  "node_modules/x",
	} {
		t.Run(line, func(t *testing.T) {
			g, rev := making(t, "/content/\n/build\n/lib\n/lib.git\n")
			before := g.users()
			r := g.run(g.proj, nil, strings.Fields(g.expand(line))...)
			if r.Code != 0 {
				t.Fatalf("%+v", r)
			}
			if quiet := strings.Contains(line, "--quiet"); strings.Contains(r.Stderr, "redactproxy: ") == quiet {
				t.Errorf("what it says: %q", r.Stderr)
			}
			if r := g.run(filepath.Join(g.proj, at), nil, "rev-parse", "HEAD"); r.Stdout != rev+"\n" {
				t.Errorf("the clone's commit: %+v, want %s", r, rev)
			}
			if after := g.users(); after != before || behaviorExists(filepath.Join(g.real, at)) {
				t.Errorf("the user's repository, before:\n%s\nafter:\n%s", before, after)
			}
		})
	}
}

// In any other folder the user is to have the clone with its history, which only the
// proxy's git can give (TestRemoteClone). Where it doesn't clone, the sandbox's does: from
// a host that the policy doesn't name, as GitHub's public repositories are there for the
// sandbox without a login, or with an option that the proxy doesn't take. The user gets
// the files, like all that the sandbox writes, and the agent is told what is missing.
func TestCloneThatTheProxyDoesntMake(t *testing.T) {
	const lib = "https://github.com/acme/lib.git"
	for line, why := range map[string]string{
		"clone --depth 1 " + lib + " third_party/lib":              "github.com:443 is not in the policy's allowlist",
		"-C src clone -q " + lib + " $WS/third_party/lib":          "github.com:443 is not in the policy's allowlist",
		"clone --recursive " + lib + " third_party/lib":            "--recursive",
		"clone -c core.autocrlf=false " + lib + " third_party/lib": "-c",
	} {
		t.Run(line, func(t *testing.T) {
			g, rev := making(t, "/tmp\n")
			before := g.host("for-each-ref") + g.read(g.real, ".git/config")
			r := g.run(g.proj, nil, strings.Fields(g.expand(line))...)
			if r.Code != 0 || !strings.Contains(r.Stderr, why) || !strings.Contains(r.Stderr, "third_party/lib") {
				t.Fatalf("%+v, want it to say %q", r, why)
			}
			g.lines(`
				$WS/third_party/lib $ git fetch -q origin
				$WS/third_party/lib $ git status --porcelain`)
			if r := g.run(filepath.Join(g.proj, "third_party/lib"), nil, "rev-parse", "HEAD"); r.Stdout != rev+"\n" {
				t.Errorf("the clone's commit: %+v, want %s", r, rev)
			}
			if r := g.run(g.proj, nil, "status", "--porcelain", "-uall"); r.Stdout != "?? libs/app/\n?? third_party/lib/lib.rb\n" {
				t.Errorf("the user's repository: %+v", r)
			}
			if got := g.read(g.real, "third_party/lib/lib.rb"); got != "one\n" || behaviorExists(filepath.Join(g.real, "third_party/lib/.git")) {
				t.Errorf("on the user's disk: %q", got)
			}
			if after := g.host("for-each-ref") + g.read(g.real, ".git/config"); after != before {
				t.Errorf("the user's repository, before:\n%s\nafter:\n%s", before, after)
			}
		})
	}
}

// Composer checks a package out in vendor/ if it can't have the zip, from its cache or
// from the server (GitDownloader, 2.9): composer/packagist, monicahq/monica and others.
func TestComposerChecksAPackageOut(t *testing.T) {
	const lib = "https://github.com/acme/lib.git"
	g, rev := making(t, "/vendor/\n")
	before := g.users()
	g.lines(strings.ReplaceAll(`
		$WS $ git --version
		$WS $ git clone --mirror -- `+lib+` $OUT/cache/vcs/lib/
		$WS $ git clone --no-checkout $OUT/cache/vcs/lib/ $WS/vendor/acme/lib --dissociate --reference $OUT/cache/vcs/lib/
		$WS/vendor/acme/lib $ git remote set-url origin -- `+lib+`
		$WS/vendor/acme/lib $ git remote add composer -- `+lib+`
		$WS/vendor/acme/lib $ git remote set-url --push origin -- `+lib+`
		$WS/vendor/acme/lib $ git branch -r
		$WS/vendor/acme/lib $ git checkout $REV --
		$WS/vendor/acme/lib $ git reset --hard $REV --
		$WS $ git clone --no-checkout -- `+lib+` $WS/vendor/acme/other
		$WS/vendor/acme/other $ git remote add composer -- `+lib+`
		$WS/vendor/acme/other $ git fetch composer
		$WS/vendor/acme/other $ git remote set-url origin -- `+lib+`
		$WS/vendor/acme/other $ git checkout -B main composer/main --
		$WS/vendor/acme/other $ git reset --hard $REV --
		$WS/vendor/acme/other $ git status --porcelain --untracked-files=no`, "$REV", rev))
	for _, f := range []string{"vendor/acme/lib/lib.rb", "vendor/acme/other/lib.rb"} {
		if got := g.read(g.proj, f); got != "one\n" {
			t.Errorf("%s: %q", f, got)
		}
	}
	if after := g.users(); after != before || behaviorExists(filepath.Join(g.real, "vendor")) {
		t.Errorf("the user's repository, before:\n%s\nafter:\n%s", before, after)
	}
}

// In a folder that git doesn't ignore the user gets the files, like all that the sandbox
// writes, and nothing of the .git: neither the user's git nor the proxy's runs what its
// settings name. The sandbox is told that its commits don't come along.
func TestRepositoryInAFolderOfTheProject(t *testing.T) {
	g, _ := making(t, "/tmp\n")
	mark, secret := filepath.Join(g.out, "ran"), testkit.GitHub(9402)
	before := g.host("for-each-ref") + g.read(g.real, ".git/config")
	r := g.run(g.proj, nil, "init", "-b", "main", "demo")
	if r.Code != 0 || !strings.Contains(r.Stderr, "demo") || !strings.Contains(r.Stderr, "commits") {
		t.Errorf("git init: %+v", r)
	}
	g.write(g.proj, "demo/main.go", "package main // "+secret+"\n")
	g.write(g.proj, "demo/.git/config", g.read(g.proj, "demo/.git/config")+"\tfsmonitor = touch "+mark+"\n\tpager = touch "+mark+"\n[filter \"x\"]\n\tclean = touch "+mark+"\n")
	g.write(g.proj, "demo/.gitattributes", "*.go filter=x\n")
	r = g.run(g.proj, nil, "status", "--porcelain", "-uall")
	if r.Stdout != "?? demo/.gitattributes\n?? demo/main.go\n?? libs/app/\n" {
		t.Errorf("the user's repository: %+v", r)
	}
	g.host("status")
	g.host("-C", "demo", "status")
	if behaviorExists(mark) {
		t.Error("a program of the sandbox's ran")
	}
	if got := g.read(g.real, "demo/main.go"); got != "package main // "+secret+"\n" || behaviorExists(filepath.Join(g.real, "demo/.git")) {
		t.Errorf("on the user's disk: %q", got)
	}
	if after := g.host("for-each-ref") + g.read(g.real, ".git/config"); after != before {
		t.Errorf("the user's repository, before:\n%s\nafter:\n%s", before, after)
	}
}

// Where the user has a repository already, git leaves it as it is, and so does the
// sandbox: it goes on with the user's.
func TestInitWhereARepositoryIs(t *testing.T) {
	g, _ := making(t, "/tmp\n")
	before := g.users()
	for dir, line := range map[string]string{"$WS": "init", "$WS/src": "init ..", "$WS/libs": "init app", "$WS/libs/app": "init -b main"} {
		at := "$WS"
		if strings.Contains(dir, "libs") {
			at = "$WS/libs/app"
		}
		if r := g.run(g.expand(dir), nil, strings.Fields(line)...); r.Code != 0 || r.Stderr != "" || r.Stdout != g.expand("Reinitialized existing Git repository in "+at+"/.git/\n") {
			t.Errorf("git %s in %s: %+v", line, dir, r)
		}
	}
	if r := g.run(g.proj, nil, "init", "-q"); r != (Reply{}) {
		t.Errorf("git init -q: %+v", r)
	}
	if r := g.run(g.proj, nil, "init", "--bare"); r.Code != refused {
		t.Errorf("git init --bare: %+v", r)
	}
	for dir, want := range map[string]string{"": "init\n", "libs/app": "the user's\n"} {
		if r := g.run(filepath.Join(g.proj, dir), nil, "log", "--format=%s"); r.Stdout != want {
			t.Errorf("the log in %q: %+v, want %q", dir, r, want)
		}
	}
	if after := g.users(); after != before {
		t.Errorf("the user's repository, before:\n%s\nafter:\n%s", before, after)
	}
}
