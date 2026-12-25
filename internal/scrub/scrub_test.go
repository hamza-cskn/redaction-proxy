package scrub

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

func engine(t *testing.T) (*detect.Engine, *store.Store) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "store.bin"), bytes.Repeat([]byte{7}, 32), "c1")
	if err != nil {
		t.Fatal(err)
	}
	return detect.New(st, detect.Config{}), st
}

func write(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, rel)
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func git(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "HOME="+dir, "GIT_AUTHOR_NAME=t",
		"GIT_AUTHOR_EMAIL=t@example.org", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.org")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

// The pre-session scrub (§9): secret files, tracked or not, get scrubbed
// copies for the overlay; other files are left alone, and nothing is changed
// in place (D-33).
func TestWorkspace(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	root := t.TempDir()
	token, npm, prodPw := testkit.GitHub(90), "npm_"+testkit.Entropy(36, 91), "Pr0d-"+testkit.Entropy(14, 92)
	committed, tracked := "Repo-"+testkit.Entropy(14, 93), "Stg-"+testkit.Entropy(14, 96)
	files := map[string]string{
		".gitignore":             ".env*\n.npmrc\n*.p12\n",
		"config.yaml":            "db:\n  password: " + committed + "\n", // tracked, no secret file by name
		"deploy/secrets.yaml":    "password: " + tracked + "\n",          // tracked secret file
		"deploy/old.pem":         "gone\n",                               // tracked, deleted below
		"README.md":              "untracked notes, not a secret file\n",
		".env":                   "GITHUB_TOKEN=" + token + "\nDEBUG=true\n",
		".env.production":        "DB_PASSWORD=" + prodPw + "\n",
		".npmrc":                 "//registry.npmjs.org/:_authToken=" + npm + "\n",
		"services/api/.env":      "API_KEY=" + testkit.Entropy(32, 94) + "\n",
		"certs/client.p12":       "\x30\x82\x01\x00binary-pkcs12-bytes",
		"src/main.go":            "package main\n",
		"docs/.env.example":      "GITHUB_TOKEN=your-token-here\n",
		"node_modules/x/.npmrc":  "registry=https://registry.npmjs.org/\n",
		"vendor/lib/credentials": "user=" + testkit.Entropy(20, 95) + "\n",
	}
	for rel, content := range files {
		write(t, root, rel, content)
	}
	git(t, root, "init", "-q")
	git(t, root, "add", ".gitignore", "config.yaml", "src/main.go", "deploy")
	git(t, root, "commit", "-qm", "init")
	os.Remove(filepath.Join(root, "deploy", "old.pem"))
	delete(files, "deploy/old.pem")

	eng, st := engine(t)
	listed, err := Files(root)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(listed, "config.yaml") || !slices.Contains(listed, ".env") || !slices.Contains(listed, ".npmrc") {
		t.Fatalf("files: %v", listed)
	}
	out, err := Workspace(root, listed, eng)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for rel := range out {
		got = append(got, rel)
	}
	slices.Sort(got)
	want := []string{".env", ".env.production", ".npmrc", "certs/client.p12", "deploy/secrets.yaml", "services/api/.env", "vendor/lib/credentials"}
	if !slices.Equal(got, want) {
		t.Fatalf("scrubbed files %v, want %v", got, want)
	}
	all := ""
	for _, b := range out {
		all += string(b) + "\n"
	}
	testkit.AssertNoLeak(t, all, "scrubbed files", token, npm, prodPw, tracked, "binary-pkcs12")
	if !strings.Contains(string(out[".env"]), "DEBUG=true") || !strings.HasPrefix(string(out[".env"]), "GITHUB_TOKEN=__redacted_") {
		t.Fatalf(".env scrubbed to %q", out[".env"])
	}
	if !marker.Pattern.MatchString(string(out["certs/client.p12"])) {
		t.Fatalf("binary secret file not replaced whole: %q", out["certs/client.p12"])
	}
	// The values are in the store as file secrets the sandbox holds only as
	// markers (D-77), with the file they came from.
	m := marker.FindAll(string(out[".env"]))[0]
	if e, ok := st.Lookup(m.ID); !ok || e.Value != token || e.Source != store.SourceFile || e.Ref != ".env" || e.InSandbox {
		t.Fatalf("registered as %+v", e)
	}
	// Never in place.
	for rel, content := range files {
		if b, _ := os.ReadFile(filepath.Join(root, rel)); string(b) != content {
			t.Fatalf("%s changed on disk", rel)
		}
	}
	if strings.Contains(all, committed) || out["config.yaml"] != nil {
		t.Fatal("a tracked file was scrubbed")
	}
}

func TestSecretFileNames(t *testing.T) {
	for _, p := range []string{".env", ".env.local", "app/.env.staging", "prod.env", "credentials.json", ".npmrc", ".pypirc",
		".netrc", ".pgpass", ".git-credentials", "id_rsa", "id_ed25519", "server.key", "tls.pem", "client.p12", "store.pfx",
		"terraform.tfvars", "prod.tfstate", "secrets.yaml", "secret.yml", "service-account.json", ".aws/credentials",
		".docker/config.json", "kubeconfig", ".kube/config", ".htpasswd", "keystore.jks", ".vault-token",
		"userlist.txt", "docker/pgbouncer/userlist.txt",
		// The settings of a project under other names, each in the ignore list
		// of real ones: DjangoGirls/djangogirls, riverqueue/riverui,
		// w3cj/hono-open-api-starter, n8n-io/n8n, plausible/analytics. The
		// directory is cookiecutter-django's.
		".environment", ".environment.prod", ".envrc", ".envrc.local", ".flaskenv", ".dev.vars", ".dev.vars.staging", ".secrets",
		".secrets.toml", ".env-prod", ".env_local", "config/prod.secret.exs", ".envs/.production/.postgres", "app/.envs/.local/.django",
		// As the disks of a Mac and of Windows find them.
		".Environment", ".Dev.Vars", ".ENV", "app/.Env.Local", ".Kube/Config", "home/.AWS/credentials", ".Docker/config.json", ".config/GH/Hosts.yml"} {
		if !SecretFile(p) {
			t.Errorf("%s not recognized as a secret file", p)
		}
	}
	for _, p := range []string{"README.md", "main.go", "envoy.yaml", ".env.example", ".env.sample", ".env.template",
		".environment-example", ".environment.example", ".env-example", ".env_sample", ".env_rename_me", ".env-multiline", ".envrc.sample", ".envrc-example",
		".dev.vars.example", ".envs/.production/.postgres.example", ".secrets.baseline", "environment", "environment.yml", ".envoy", "dev.vars",
		"secret.exs", "envs/prod.py", "src/envs/a.go",
		"package.json", "id_rsa.pub", "config.json", "secret_test.go", "keys.go", "environment.ts",
		"userlist.txt.example", "users.txt"} {
		if SecretFile(p) {
			t.Errorf("%s recognized as a secret file", p)
		}
	}
}

// A path from a directory that nobody knows can be that of a secret file: "config" of
// .kube/config.
func TestSecretFileSomewhere(t *testing.T) {
	for _, p := range []string{".env", "app/.env", "config", "credentials", "config.json", "hosts.yml", "gh/hosts.yml", ".kube/config", "id_rsa", "Config", "GH/hosts.yml"} {
		if !SecretSomewhere(p) {
			t.Errorf("%s can't be a secret file", p)
		}
	}
	for _, p := range []string{"", "README.md", "app/config", "xconfig", "kube/config", "config.jso", "my-hosts.yml", ".env.example"} {
		if SecretSomewhere(p) {
			t.Errorf("%s can be a secret file", p)
		}
	}
}

// A mounted Maven settings.xml: the password is an XML element's text.
func TestFileXMLElement(t *testing.T) {
	eng, st := engine(t)
	pw := "Mvn-" + testkit.Entropy(14, 97)
	in := "<settings>\n  <servers>\n    <server>\n      <id>corp</id>\n      <username>mvnuser</username>\n      <password>" + pw + "</password>\n    </server>\n  </servers>\n</settings>\n"
	out, err := File("mount:/home/u/.m2/settings.xml", []byte(in), eng)
	if err != nil {
		t.Fatal(err)
	}
	testkit.AssertNoLeak(t, string(out), "the sandbox's copy", pw)
	ms := marker.FindAll(string(out))
	if len(ms) != 1 || ms[0].Type != marker.Password {
		t.Fatalf("markers in %q: %v", out, ms)
	}
	if rec, ok := st.Lookup(ms[0].ID); !ok || rec.Value != pw {
		t.Fatalf("the marker doesn't resolve to the password")
	}
	if want := strings.Replace(in, pw, string(out[ms[0].Start:ms[0].End]), 1); string(out) != want {
		t.Fatalf("the rest of the file changed:\n%s", out)
	}
}

// The container's environment is scrubbed too (D-78).
func TestEnv(t *testing.T) {
	eng, st := engine(t)
	token, awsSecret, dbPw := testkit.GitHub(96), testkit.Entropy(40, 97), "Db-"+testkit.Entropy(12, 98)
	env := []string{"PATH=/usr/bin:/bin", "HOME=/home/agent", "GITHUB_TOKEN=" + token,
		"AWS_SECRET_ACCESS_KEY=" + awsSecret, "DATABASE_URL=postgres://app:" + dbPw + "@db.internal/app", "EMPTY=", "LANG=C.UTF-8"}
	out, err := Env(env, eng)
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(out, "\n")
	testkit.AssertNoLeak(t, all, "scrubbed env", token, awsSecret, dbPw)
	for _, keep := range []string{"PATH=/usr/bin:/bin", "HOME=/home/agent", "EMPTY=", "LANG=C.UTF-8"} {
		if !slices.Contains(out, keep) {
			t.Errorf("%q changed", keep)
		}
	}
	if len(out) != len(env) {
		t.Fatalf("env has %d entries, want %d", len(out), len(env))
	}
	m := marker.FindAll(out[2])
	if e, _ := st.Lookup(m[0].ID); e.Ref != "env:GITHUB_TOKEN" || e.InSandbox || e.Source != store.SourceFile {
		t.Fatalf("registered as %+v", e)
	}
}

// A connection string keeps where to connect, in a secret file and in the
// environment alike: the password alone is a marker.
func TestConnectionString(t *testing.T) {
	eng, st := engine(t)
	b, err := File(".env", []byte("X_CONN=Server=h;Database=d;Password=p\n"), eng)
	if err != nil {
		t.Fatal(err)
	}
	env, err := Env([]string{"X_CONN=Server=h;Database=d;Password=p"}, eng)
	if err != nil {
		t.Fatal(err)
	}
	for _, got := range []string{strings.TrimSuffix(string(b), "\n"), env[0]} {
		ms := marker.FindAll(got)
		if len(ms) != 1 || ms[0].Type != marker.Password || got != "X_CONN=Server=h;Database=d;Password="+got[ms[0].Start:ms[0].End] {
			t.Fatalf("scrubbed: %q", got)
		}
		if e, ok := st.InScope(ms[0].ID); !ok || e.Value != "p" {
			t.Errorf("the marker holds %q", e.Value)
		}
	}
}

func TestWriteOverlay(t *testing.T) {
	dir := t.TempDir()
	if err := WriteOverlay(dir, map[string][]byte{".env": []byte("A=__m__\n"), "svc/api/.env": []byte("B=1\n")}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "svc", "api", ".env"))
	info, _ := os.Stat(filepath.Join(dir, ".env"))
	if err != nil || string(b) != "B=1\n" || info.Mode().Perm() != 0o644 {
		t.Fatalf("overlay: %q %v %v", b, err, info.Mode())
	}
	outside := filepath.Join(filepath.Dir(dir), "escaped")
	for _, bad := range []string{"../escaped", "a/../../escaped", "/abs/path"} {
		if err := WriteOverlay(dir, map[string][]byte{bad: []byte("x")}); err == nil && bad != "/abs/path" {
			t.Errorf("%q written outside the overlay", bad)
		}
	}
	if _, err := os.Stat(outside); err == nil {
		t.Fatal("a file escaped the overlay")
	}
}

// A kubeconfig that gets its token from a plugin (aws eks get-token) names
// the plugin's API version, which kubectl must read: no secret, though it
// looks random to the rules for secret files.
func TestKubeconfigExecAPIVersionKept(t *testing.T) {
	eng, _ := engine(t)
	secret := testkit.Entropy(32, 7)
	in := "users:\n- name: dev\n  user:\n    exec:\n      apiVersion: client.authentication.k8s.io/v1beta1\n      command: aws\n" +
		"      env:\n      - name: apiVersion\n        value: x\n    token: " + secret + "\n---\napiVersion: " + secret + "\n"
	out, err := File("/home/sandbox/.kube/config", []byte(in), eng)
	if err != nil || !strings.Contains(string(out), "apiVersion: client.authentication.k8s.io/v1beta1\n") {
		t.Fatalf("%v\n%s", err, out)
	}
	testkit.AssertNoLeak(t, string(out), "scrubbed kubeconfig", secret)
}
