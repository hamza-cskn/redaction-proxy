package fsproj

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// Files that real projects need in the sandbox and don't find there, or find
// changed later. The projects are 226 public repositories; what the lines of
// their files show is in internal/launch/projects_test.go.

func (r *rig) inSandbox(f string) bool {
	_, err := os.Lstat(filepath.Join(r.proj, f))
	return err == nil
}

// The names of files of settings that projects ignore, but for .env and what
// is made of it, are known as well: their app in the sandbox finds them, with
// something in the place of each secret.
func TestIgnoredFilesOfSecretsOfProjects(t *testing.T) {
	cases := []struct{ project, file, text string }{
		{"DjangoGirls/djangogirls", ".environment", "DJANGO_DEBUG=True\nSECRET_KEY=VALUE\n"},
		{"riverqueue/riverui", ".envrc", "export RIVER_DEBUG=true\nexport RIVER_BASIC_AUTH_PASS=VALUE\n"},
		{"plausible/analytics", ".envrc.local", "export SECRET_KEY_BASE='VALUE'\n"},
		{"w3cj/hono-open-api-starter", ".dev.vars", "DATABASE_AUTH_TOKEN=\"VALUE\"\n"},
		{"n8n-io/n8n", ".secrets", "N8N_ENCRYPTION_KEY=VALUE\n"},
		{"elixirschool/school_house", "config/prod.secret.exs", "import Config\n\nconfig :school_house, SchoolHouseWeb.Endpoint,\n  secret_key_base: \"VALUE\"\n"},
		{"cookiecutter/cookiecutter-django", ".envs/.production/.postgres", "POSTGRES_HOST=postgres\nPOSTGRES_PASSWORD=VALUE\n"},
	}
	files := map[string]string{}
	for i, c := range cases {
		files[c.file] = strings.ReplaceAll(c.text, "VALUE", testkit.Entropy(24, uint64(801+i)))
		files[".gitignore"] += "/" + c.file + "\n"
	}
	r := newRig(t, true, files)
	for i, c := range cases {
		t.Run(c.project, func(t *testing.T) {
			if !r.inSandbox(c.file) {
				t.Fatalf("%s isn't in the sandbox", c.file)
			}
			got := r.readProj(c.file)
			testkit.AssertNoLeak(t, got, c.file, testkit.Entropy(24, uint64(801+i)))
			if first, _, _ := strings.Cut(c.text, "\n"); !strings.Contains(first, "VALUE") && !strings.HasPrefix(got, first+"\n") {
				t.Errorf("%s lost its first line: %q", c.file, got)
			}
		})
	}
}

// The operator fills in a settings file, and git ignores it. One whose name
// says that it holds secrets (.env) is in the sandbox with stand-ins. One
// whose name doesn't is neither there nor named as withheld: the program
// stops, and nobody knows why.
func TestIgnoredSettingsOfProjects(t *testing.T) {
	cases := []struct{ project, file, text string }{
		{"MasterGroosha/telegram-casino-bot", "settings.toml", "[bot]\ntoken = \"VALUE\"\n"},
		{"father-bot/chatgpt_telegram_bot", "config/config.yml", "telegram_token: \"VALUE\"\n"},
		{"netbox-community/netbox", "netbox/netbox/configuration.py", "SECRET_KEY = 'VALUE'\n"},
		{"odan/slim4-skeleton", "config/env.php", "<?php\nreturn ['password' => 'VALUE'];\n"},
		{"paperless-ngx/paperless-ngx", "paperless.conf", "PAPERLESS_SECRET_KEY=VALUE\n"},
		{"typeorm/typeorm", "ormconfig.json", "{\"password\": \"VALUE\"}\n"},
	}
	files, value := map[string]string{".gitignore": ".env\n", ".env": "DB_PASSWORD=" + testkit.Entropy(20, 700) + "\n"}, map[string]string{}
	for i, c := range cases {
		value[c.file] = testkit.Entropy(24, uint64(701+i))
		files[c.file] = strings.ReplaceAll(c.text, "VALUE", value[c.file])
		files[".gitignore"] += "/" + c.file + "\n"
	}
	r := newRig(t, true, files)
	if !r.inSandbox(".env") {
		t.Fatal("an ignored .env isn't in the sandbox")
	}
	for _, c := range cases {
		t.Run(c.project, func(t *testing.T) {
			there := r.inSandbox(c.file)
			testkit.Check(t, testkit.Wrong, there || r.p.Withheld[c.file] != "", "%s isn't in the sandbox, and nothing says so", c.file)
			if there {
				testkit.AssertNoLeak(t, r.readProj(c.file), c.file, value[c.file])
			}
		})
	}
}

// drogonframework/drogon builds the submodule trantor, which its user has
// fetched.
func TestFilesOfASubmodule(t *testing.T) {
	r := newRig(t, true, map[string]string{"CMakeLists.txt": "add_subdirectory(trantor)\n"})
	git := func(dir string, args ...string) string {
		t.Helper()
		out, err := exec.Command("git", append([]string{"-C", filepath.Join(r.real, dir), "-c", "user.name=t", "-c", "user.email=t@example.com"}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	r.writeReal("trantor/CMakeLists.txt", "project(trantor)\n")
	git("trantor", "init", "-q")
	git("trantor", "add", "-A")
	git("trantor", "commit", "-qm", "init")
	git("", "update-index", "--add", "--cacheinfo", "160000,"+git("trantor", "rev-parse", "HEAD")+",trantor")
	git("", "commit", "-qm", "a submodule")
	r.relaunch(nil)
	testkit.Check(t, testkit.Wrong, r.inSandbox("trantor/CMakeLists.txt"), "the submodule's files aren't in the sandbox")
	if r.inSandbox("trantor/.git") {
		t.Error("the submodule's .git is in the sandbox")
	}
}

// On a disk that is mounted for another user every repository is that user's for
// git, one inside the workspace too: a clone of the sandbox's own, which the
// sandbox would never see. The user trusts the workspace, and says so once.
func TestRepositoryInsideSomebodyElses(t *testing.T) {
	// Git compares the folder's own path. In the proxy that is /real; on a Mac
	// the temporary folder lies behind a link.
	tmp, err := filepath.EvalSymlinks(os.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", tmp)
	r := newRig(t, true, map[string]string{"main.go": "package main\n"})
	r.writeReal("vendor/lib/lib.go", "package lib\n")
	r.writeReal("vendor/lib/.gitignore", "out/\n")
	r.writeReal("vendor/lib/out/x.txt", "built\n")
	for _, args := range [][]string{{"init", "-q"}, {"config", "core.ignorecase", "true"}} {
		if out, err := exec.Command("git", append([]string{"-C", filepath.Join(r.real, "vendor/lib")}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	for k, v := range map[string]string{
		"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.DevNull, "GIT_TEST_ASSUME_DIFFERENT_OWNER": "1",
		// As the proxy's git has it (gitIn in cmd/redactproxy): this folder and no other.
		"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "safe.directory", "GIT_CONFIG_VALUE_0": r.real,
	} {
		t.Setenv(k, v)
	}
	r.relaunch(nil)
	for f, want := range map[string]bool{"main.go": true, "vendor/lib/lib.go": true, "vendor/lib/out/x.txt": false} {
		if r.inSandbox(f) != want {
			t.Errorf("%s in the sandbox: %t, want %t", f, !want, want)
		}
	}
	if !r.p.foldsCase(context.Background(), "vendor/lib/") {
		t.Error("its settings aren't read")
	}
}

// Files that are withheld as a whole although the program needs them. That
// a database or an archive is withheld is TestContainersWithheld:
// symfony/demo and SQLPage have a SQLite file each.
func TestWithheldFilesOfProjects(t *testing.T) {
	address := "ayse.kaya@" + "acme-tools.io"
	r := newRig(t, false, map[string]string{
		"locale/tr/django.po": "\"Last-Translator: Ayse <" + address + ">\\n\"\nmsgid \"hello\"\nmsgstr \"merhaba\"\n",
		"locale/tr/django.mo": "\xde\x12\x04\x95\x00\x00\x00\x00Last-Translator: Ayse <" + address + ">\x00merhaba\x00",
		"locale/de/django.mo": "\xde\x12\x04\x95\x00\x00\x00\x00hello\x00hallo\x00",
	})
	if !r.inSandbox("locale/de/django.mo") {
		t.Error("a file of translations without a known value isn't in the sandbox")
	}
	// DjangoGirls/djangogirls, pglombardo/PasswordPusher and
	// searxng/searxng have the translator's address in each .po and .mo.
	testkit.Check(t, testkit.Wrong, r.inSandbox("locale/tr/django.mo"), "translations withheld: %s", r.p.Withheld["locale/tr/django.mo"])

	// fastapi-practices/fastapi_best_architecture loads a table of 37 MB at start.
	big := newRig(t, false, map[string]string{"backend/static/ip2region_v6.xdb": ""})
	if err := os.Truncate(filepath.Join(big.real, "backend/static/ip2region_v6.xdb"), 17<<20); err != nil {
		t.Fatal(err)
	}
	big.relaunch(nil)
	testkit.Check(t, testkit.Wrong, big.inSandbox("backend/static/ip2region_v6.xdb"), "withheld: %s", big.p.Withheld["backend/static/ip2region_v6.xdb"])
}

// lobsters/lobsters makes its master key in the sandbox. The file keeps what
// the sandbox wrote until the proxy learns some other value: then the key
// becomes a marker, and Rails wants 32 hex digits. The real file is right.
func TestKeyMadeInTheSandboxStays(t *testing.T) {
	key := hex.EncodeToString([]byte(testkit.Entropy(16, 720)))
	r := newRig(t, true, map[string]string{".gitignore": "config/master.key\n", "README.md": "hi\n"})
	r.sandboxWrite("config/master.key", key)
	r.sync()
	if got := r.readProj("config/master.key"); got != key {
		t.Fatalf("right after the write: %q", got)
	}
	if _, err := r.st.Register(testkit.Entropy(20, 721), marker.Token, store.Origin{Source: store.SourceResponse, Ref: "api.example.net"}); err != nil {
		t.Fatal(err)
	}
	r.sync()
	r.sync()
	got := r.readProj("config/master.key")
	testkit.Check(t, testkit.Wrong, got == key, "after an unrelated value: %q", got)
	if r.readReal("config/master.key") != key {
		t.Error("the real key changed")
	}
}

// Programs that read the .git themselves find a repository without a commit: JGit
// (gotson/komga, odrotbohm/spring-restbucks) and git take it for one. Those that
// need a commit stop: Grgit (lavalink-devs/Lavalink), libgit2 (orhun/git-cliff). For
// them it would have to be made up, from files with their values hidden.
func TestProgramsThatReadGit(t *testing.T) {
	r := newRig(t, true, map[string]string{"README.md": "hi\n"})
	r.must(r.p.GitDir())
	git := func(args ...string) error {
		return exec.Command("git", append([]string{"--git-dir=" + filepath.Join(r.proj, ".git"), "--work-tree=" + r.proj}, args...)...).Run()
	}
	if err := git("status"); err != nil || !Repository(Has(os.Lstat, filepath.Join(r.proj, ".git"))) {
		t.Errorf("the sandbox's .git is no repository: %v", err)
	}
	testkit.Check(t, testkit.Wrong, git("rev-parse", "--verify", "HEAD") == nil, "the sandbox's .git has no commit")
}

// A line that sets a key, and doesn't say of what, had no type for the store:
// "ENV GPG_KEY E3FF…", the fingerprint in the official images of Python, and the
// project was not opened. It came with a pull as well, and then nothing went from
// one side to the other. (Nor does the sandbox shut the next session with one.)
func TestKeyOfNoKindInAStatement(t *testing.T) {
	image := fmt.Sprintf("FROM debian\nENV GPG_KEY %X\n", sha1.Sum([]byte("a key")))
	cache := "heroku config set CACHE_KEY user-sessions-cache\n"
	r := newRig(t, false, map[string]string{"Dockerfile": image, "main.go": "package main\n"})
	if got := r.readProj("Dockerfile"); got != image {
		t.Errorf("the Dockerfile became %q", got)
	}
	r.writeReal("deploy.md", cache)
	r.writeReal("user.go", "package user\n")
	r.sandboxWrite("agent.md", cache+"setx SSH_KEY "+testkit.Entropy(32, 7201)+"\n")
	if got := r.readProj("deploy.md") + r.readProj("user.go"); got != cache+"package user\n" {
		t.Errorf("the user's files became %q", got)
	}
	if got := r.readReal("agent.md"); !strings.HasPrefix(got, cache) {
		t.Errorf("the sandbox's file became %q", got)
	}
	r.relaunch(nil)
	r.readProj("agent.md")
}
