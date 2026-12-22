package gitexec

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

// What the tools of real projects ask git for, where the policy or the shape
// of the repository stops them. The commands come from 226 public
// repositories: each stands with its tool and with projects that use it.
// What those projects' files show is in internal/launch/projects_test.go.
//
// To add a case: the command as the tool runs it, broken with the reason or
// works. One that the policy has to refuse belongs in behaviorDangerous.
func TestCommandsOfProjects(t *testing.T) {
	const lib = "https://github.com/acme/lib.git"
	const outside = "forced: this git has the user's keys and writes into the workspace only (the sandbox's own git could do it)"
	const nested = "debatable: a repository of the tool's own in a folder of the workspace"
	behaviorRun(t, "package managers", []behaviorCase{
		// Bundler, for a gem from git: github/choosealicense.com, mastodon/mastodon,
		// openstreetmap/openstreetmap-website, pglombardo/PasswordPusher.
		broken("clone --bare --no-hardlinks --quiet "+lib+" /usr/local/bundle/cache/bundler/git/lib-1a2b", outside),
		// pip, and pipenv through it: django/djangoproject.com, outreachy/website.
		broken("clone --filter=blob:none --quiet "+lib+" /tmp/pip-req-build", outside),
		// Composer, when it can't fetch the zip.
		broken("clone --mirror -- "+lib+" /tmp/cache/vcs/lib", outside),
		broken("remote add composer -- "+lib, nested),
		// Mix, in deps/<name>: thechangelog/changelog.com, hexpm/hexpm, plausible/analytics.
		broken("-c core.hooksPath='' init --quiet", nested),
		broken("--git-dir=.git remote add origin "+lib, nested),
		// npm, before it fetches a package from git.
		broken("--no-replace-objects ls-remote "+lib, "forced: asks a server the user didn't name, with the user's keys"),
	})
	behaviorRun(t, "programs", []behaviorCase{
		// dbt debug takes a git that fails here for none: dbt-labs/jaffle_shop_duckdb.
		broken("--help", "accidental: git's own text"),
		// pnpm build: faker-js/faker.
		broken("clean -fX dist", "debatable: -X takes what git ignores, a .env too"),
		// pdm-backend, for the version: pdm-project/pdm.
		broken("-c core.abbrev=auto describe --dirty --tags --long --match *.*", "accidental: how many digits a hash has"),
		// pre-commit, before each of its commands: Aider-AI/aider, dani-garcia/vaultwarden, django/djangoproject.com and more.
		broken("rev-parse --is-inside-git-dir", "accidental: yes or no"),
		broken("rev-parse --git-path hooks", "debatable: a path the agent can't read"),
		// lefthook install: authelia/authelia.
		broken("rev-parse --path-format=absolute --show-toplevel --git-path hooks --git-path info --git-dir", "debatable: same"),
		// Tests that make a repository of their own: git-bug/git-bug, helix-editor/helix, rust-lang/crates.io.
		broken("init /tmp/repo", outside),
		broken("--git-dir /tmp/repo/.git log", outside),
	})
}

// go-gitea/gitea reads its global settings at start. Git says 1 for one that
// isn't set, and Gitea goes on; any other code stops it.
func TestGlobalSettingThatIsNotSet(t *testing.T) {
	s, root, _ := repo(t)
	r := s.git(t, root, "config", "--global", "--get", "core.quotepath")
	testkit.Check(t, testkit.Wrong, r.Code == 1 && r.Stdout == "", "git config --global --get: %+v", r)
}

// The tests of git-bug/git-bug and rust-lang/crates.io work in a repository
// under /tmp, from a directory in the workspace.
func TestRepositoryOutsideTheWorkspace(t *testing.T) {
	s, root, _ := repo(t)
	other := t.TempDir()
	behaviorHost(t, other, "init", "-q")
	r := s.git(t, root, "-C", other, "status", "--porcelain")
	testkit.Check(t, testkit.Wrong, r.Code == 0, "git -C: %+v", r)
}

// github/choosealicense.com has a submodule. Git would run the configuration
// that lies in its folder (TestRunIgnoresEmbeddedRepositories), so nothing is
// run at all: its build asks "git remote" for the repository's name.
func TestProjectWithASubmodule(t *testing.T) {
	s, root, _ := repo(t)
	head := strings.TrimSpace(behaviorHost(t, root, "rev-parse", "HEAD"))
	behaviorHost(t, root, "update-index", "--add", "--cacheinfo", "160000,"+head+",assets/vendor/data")
	behaviorHost(t, root, "commit", "-q", "-m", "a submodule")
	for _, line := range []string{"remote", "rev-parse HEAD", "log --oneline -n 1", "status --porcelain"} {
		t.Run("git "+line, func(t *testing.T) {
			r := s.git(t, root, strings.Fields(line)...)
			testkit.Check(t, testkit.Wrong, r.Code == 0, "refused: %s", r.Stderr)
		})
	}
}

// elixirschool/school_house fetches its texts with "git clone … content", and
// its .gitignore has /content: the clone lies in the real workspace, and the
// sandbox doesn't see it.
func TestCloneIntoAnIgnoredFolder(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	o := newOrigin(t, httpsRemote, nil)
	o.write(o.real, ".gitignore", "/content\n")
	secret := strings.TrimPrefix(strings.Split(o.read(o.real, "deploy/app.env"), "\n")[1], "GITHUB_TOKEN=")
	o.git("clone", "-q", "https://"+remoteHost+"/repo.git", "content")
	if !behaviorExists(filepath.Join(o.real, "content/deploy/app.env")) {
		t.Fatal("no clone in the real workspace")
	}
	seen := filepath.Join(o.proj, "content/deploy/app.env")
	testkit.Check(t, testkit.Wrong, behaviorExists(seen), "the clone isn't in the sandbox, and git said nothing")
	if behaviorExists(seen) {
		testkit.AssertNoLeak(t, o.read(o.proj, "content/deploy/app.env"), "the clone", secret)
	}
}
