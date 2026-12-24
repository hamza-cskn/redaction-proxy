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
// What those projects' files show is in internal/launch/projects_test.go. What
// has nothing to do with the user's repository never gets here: TestWhoseGit.
//
// To add a case: the command as the tool runs it, broken with the reason or
// works. One that the policy has to refuse belongs in behaviorDangerous.
func TestCommandsOfProjects(t *testing.T) {
	const lib = "https://github.com/acme/lib.git"
	const nested = "debatable: a repository of the tool's own in a folder of the workspace"
	behaviorRun(t, "package managers", []behaviorCase{
		// Composer, when it can't fetch the zip.
		broken("remote add composer -- "+lib, nested),
		// Mix, in deps/<name>: thechangelog/changelog.com, hexpm/hexpm, plausible/analytics.
		broken("-c core.hooksPath='' init --quiet", nested),
		broken("--git-dir=.git remote add origin "+lib, nested),
	})
	behaviorRun(t, "programs", []behaviorCase{
		// pnpm build: faker-js/faker.
		broken("clean -fX dist", "debatable: -X takes what git ignores, a .env too"),
		// pdm-backend, for the version: pdm-project/pdm.
		broken("-c core.abbrev=auto describe --dirty --tags --long --match *.*", "accidental: how many digits a hash has"),
		// pre-commit, before each of its commands: Aider-AI/aider, dani-garcia/vaultwarden, django/djangoproject.com and more.
		works("rev-parse --is-inside-git-dir"),
		works("rev-parse --git-path hooks"),
		// lefthook install: authelia/authelia.
		works("rev-parse --path-format=absolute --show-toplevel --git-path hooks --git-path info --git-dir"),
	})
}

// github/choosealicense.com has a submodule. Git would run the configuration that lies
// in its folder (TestRunIgnoresEmbeddedRepositories), but only a command that looks at
// the workspace's files goes there: what reads the repository alone answers. The site's
// build asks "git remote" for the repository's name (jekyll-github-metadata 2.16) and
// ends if it gets none.
func TestProjectWithASubmodule(t *testing.T) {
	s, root, _ := repo(t)
	head := strings.TrimSpace(behaviorHost(t, root, "rev-parse", "HEAD"))
	behaviorHost(t, root, "remote", "add", "origin", "https://github.com/acme/site")
	behaviorHost(t, root, "tag", "v1.2")
	behaviorHost(t, root, "update-index", "--add", "--cacheinfo", "160000,"+head+",assets/vendor/data")
	behaviorHost(t, root, "commit", "-q", "-m", "a submodule")
	now := strings.TrimSpace(behaviorHost(t, root, "rev-parse", "HEAD"))
	for line, want := range map[string]string{
		"remote --verbose":                        "origin\thttps://github.com/acme/site (fetch)\norigin\thttps://github.com/acme/site (push)\n",
		"remote":                                  "origin\n",
		"remote get-url origin":                   "https://github.com/acme/site\n",
		"config --get remote.origin.url":          "https://github.com/acme/site\n",
		"rev-parse HEAD":                          now + "\n",
		"rev-parse --abbrev-ref HEAD":             "main\n",
		"branch --show-current":                   "main\n",
		"tag --list":                              "v1.2\n",
		"describe --tags --abbrev=0":              "v1.2\n",
		"rev-list --count HEAD~1..HEAD":           "1\n",
		"merge-base HEAD~1 HEAD":                  head + "\n",
		"symbolic-ref --short HEAD":               "main\n",
		"show-ref --hash --verify refs/tags/v1.2": head + "\n",
		"log --format=%H -n 1":                    now + "\n",
		"show -s --format=%s HEAD":                "a submodule\n",
	} {
		if r := s.git(t, root, strings.Fields(line)...); r.Code != 0 || r.Stdout != want {
			t.Errorf("git %s: %+v, want %q", line, r, want)
		}
	}
	// These look at the workspace's files, or at the index that has the submodule.
	for _, line := range []string{"status --porcelain", "diff", "describe --dirty --tags", "ls-files", "add -A", "commit --allow-empty -m x"} {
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
