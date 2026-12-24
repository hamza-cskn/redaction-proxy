package launch

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// memKeys is a keystore in memory: the tests never touch the host's.
type memKeys struct {
	items map[string]string
	sets  int
	err   error
}

func (k *memKeys) Get(a string) (string, error) {
	if k.err != nil {
		return "", k.err
	}
	if v, ok := k.items[a]; ok {
		return v, nil
	}
	return "", ErrNotFound
}

func (k *memKeys) Set(a, v string) error {
	if k.items == nil {
		k.items = map[string]string{}
	}
	k.items[a] = v
	k.sets++
	return nil
}

// The store key is made on the first launch and is the same one after;
// the environment's goes first; a keystore that fails makes no new key,
// which would lock every store out.
func TestStoreKeyFromKeystore(t *testing.T) {
	none := func(string) string { return "" }
	k := &memKeys{}
	first, err := storeKey(none, k)
	if err != nil || len(first) != 32 {
		t.Fatalf("first launch: %x, %v", first, err)
	}
	second, err := storeKey(none, k)
	if err != nil || string(second) != string(first) || k.sets != 1 {
		t.Fatalf("second launch: another key (%v), %d writes", err, k.sets)
	}
	env := strings.Repeat("ab", 32)
	got, err := storeKey(func(string) string { return env }, k)
	if err != nil || hex.EncodeToString(got) != env {
		t.Fatalf("the environment's key didn't win: %v", err)
	}
	if _, err := storeKey(none, nil); !errors.Is(err, ErrNoStoreKey) {
		t.Fatalf("no keystore, no key: %v", err)
	}
	broken := &memKeys{err: errors.New("locked")}
	if _, err := storeKey(none, broken); err == nil || broken.sets != 0 {
		t.Fatalf("a keystore that didn't answer got a new key: %v", err)
	}
	if _, err := storeKey(none, &memKeys{items: map[string]string{StoreKeyAccount: "short"}}); err == nil {
		t.Fatal("a malformed key was taken")
	}
}

// The key file is the user's alone and is never replaced.
func TestKeyFile(t *testing.T) {
	k := KeyFile{Dir: filepath.Join(t.TempDir(), "keys")}
	if _, err := k.Get("store-key"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("empty: %v", err)
	}
	if err := k.Set("store-key", "one"); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(filepath.Join(k.Dir, "store-key")); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	if err := k.Set("store-key", "two"); err == nil {
		t.Fatal("the key was replaced")
	}
	if v, _ := k.Get("store-key"); v != "one" {
		t.Fatalf("got %q", v)
	}
}

// With a key file behind a keyring: a keyring that doesn't answer never
// gets a new key (it may hold the old one); the file does.
func TestKeystoreFallsBackToFile(t *testing.T) {
	ring := &memKeys{err: errors.New("no secret service")}
	k := orFile{First: ring, File: KeyFile{Dir: t.TempDir()}}
	key, err := storeKey(func(string) string { return "" }, k)
	if err != nil || ring.sets != 0 {
		t.Fatalf("%v, %d writes to the keyring", err, ring.sets)
	}
	again, _ := storeKey(func(string) string { return "" }, k)
	if string(again) != string(key) {
		t.Fatal("another key on the second launch")
	}
	ok := &memKeys{}
	if _, err := storeKey(func(string) string { return "" }, orFile{First: ok, File: KeyFile{Dir: t.TempDir()}}); err != nil || ok.sets != 1 {
		t.Fatalf("a working keyring wasn't used: %v", err)
	}
}

// The host's real keystore: only when asked for, never in a normal run.
func TestHostKeystoreReal(t *testing.T) {
	if os.Getenv("REDACTPROXY_TEST_KEYSTORE") == "" {
		t.Skip("set REDACTPROXY_TEST_KEYSTORE=1 to write a test item to this host's keychain")
	}
	k := HostKeystore("darwin", Exec, t.TempDir())
	if err := k.Set("selftest-item", "abc123"); err != nil {
		t.Fatal(err)
	}
	if v, err := k.Get("selftest-item"); err != nil || v != "abc123" {
		t.Fatalf("%q %v", v, err)
	}
}

// What the command line set is kept for the next launch, which may leave
// it out; a flag given again replaces it; -forget starts anew.
func TestSavedRoundTrip(t *testing.T) {
	state := t.TempDir()
	first := Config{StateDir: state, PolicyFile: "/p/policy.json", ProxyImage: "proxy:default", HostPort: 7200,
		Mounts: map[string]string{"/home/sandbox/.npmrc": "/h/.npmrc"}, Env: []string{"NPM_TOKEN"}, SSHKeys: []string{"/h/key"},
		DeclaredDomains: "corp.example", SandboxDockerfile: "/p/tools", SandboxMemory: "16g",
		Given: map[string]bool{"policy-file": true, "port": true, "mount": true, "env": true, "ssh-key": true, "declared-domains": true, "sandbox-dockerfile": true, "sandbox-memory": true}}
	if s, err := remember(&first); err != nil || s.save(state) != nil {
		t.Fatal(err)
	}
	second := Config{StateDir: state, ProxyImage: "proxy:default", HostPort: 7100}
	if _, err := remember(&second); err != nil {
		t.Fatal(err)
	}
	first.Given = nil
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("the second launch differs:\n%+v\n%+v", first, second)
	}
	b, _ := os.ReadFile(filepath.Join(state, savedFile))
	if strings.Contains(string(b), "proxy:default") {
		t.Errorf("a default was saved as if it were given: %s", b)
	}
	third := Config{StateDir: state, Env: []string{"OTHER"}, Given: map[string]bool{"env": true}}
	s, _ := remember(&third)
	s.save(state)
	fourth := Config{StateDir: state}
	remember(&fourth)
	if !slices.Equal(fourth.Env, []string{"OTHER"}) || fourth.PolicyFile != "/p/policy.json" {
		t.Fatalf("a flag given again: %+v", fourth)
	}
	fifth := Config{StateDir: state, Forget: true, PolicyFile: "/missing"}
	if _, err := Launch(context.Background(), Config{Workspace: t.TempDir(), StateDir: state, PolicyFile: "/missing", Given: map[string]bool{"policy-file": true}},
		Deps{Run: (&fakeDocker{}).run, Log: io.Discard, Getenv: func(string) string { return "" }}); err == nil {
		t.Fatal("launched with a policy file that isn't there")
	}
	sixth := Config{StateDir: state}
	remember(&sixth)
	if sixth.PolicyFile != "/p/policy.json" {
		t.Fatalf("a setting that failed its check was saved: %q", sixth.PolicyFile)
	}
	fifth = Config{StateDir: state, Forget: true}
	remember(&fifth)
	if fifth.PolicyFile != "" || len(fifth.Mounts) != 0 || len(fifth.Env) != 0 {
		t.Fatalf("-forget kept %+v", fifth)
	}
}

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

const (
	otherToken = "tok-OTHERCLUSTER-9f8e7d6c5b4a39281706f5e4"
	thisToken  = "tok-THISCLUSTER-0a1b2c3d4e5f60718293a4b5"
	npmToken   = "npm_Zq3mX8vT1kLr5Yw9Bn2Cd6Fg0HjKs4PuAeIo"
	envSecret  = "s3cr3t-Wq8zLm2Xv7Nb4Kd9"
)

// twoClusters is a kubeconfig as kubectl writes it, the current context
// second.
const twoClusters = `apiVersion: v1
clusters:
- cluster:
    server: https://prod.other.example:6443
  name: prod
- cluster:
    insecure-skip-tls-verify: true
    server: https://k8s.dev.example:6443
  name: dev
contexts:
- context:
    cluster: prod
    user: prod-admin
  name: prod
- context:
    cluster: dev
    namespace: default
    user: dev-agent
  name: dev
current-context: dev
kind: Config
preferences: {}
users:
- name: prod-admin
  user:
    token: ` + otherToken + `
- name: dev-agent
  user:
    token: ` + thisToken + `
`

// fakeHome is a home directory with the credential files the launcher
// looks for. No test reads the real one.
func fakeHome(t *testing.T) string {
	home := t.TempDir()
	write(t, home+"/.kube/config", twoClusters)
	write(t, home+"/.npmrc", "registry=https://npm.corp.example/\n//npm.corp.example/:_authToken="+npmToken+"\n")
	write(t, home+"/.netrc", "machine git.corp.example login me password hunter2hunter2\nmachine localhost login x password y\n")
	write(t, home+"/.git-credentials", "https://me:ghp_fakefakefakefakefakefakefakefakefake@github.com\n"+
		"https://bot:glpat-fakefakefakefakefake@gitlab.corp.example:8443/group\nhttp://x:y@localhost:3000\n")
	write(t, home+"/.docker/config.json", `{"auths":{"ghcr.io":{"auth":"dXNlcjpwYXNzd29yZA=="},"https://index.docker.io/v1/":{}},"credsStore":"desktop"}`)
	write(t, home+"/.aws/credentials", "[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\n")
	write(t, home+"/.aws/config", "[default]\nregion = eu-west-1\nendpoint_url = https://s3.corp.example:9000\n")
	write(t, home+"/.config/gh/hosts.yml", "github.com:\n    oauth_token: gho_abcdefghijklmnopqrstuvwxyz0123456789\n    user: me\n")
	write(t, home+"/.m2/settings.xml", `<settings xmlns="http://maven.apache.org/SETTINGS/1.0.0"><mirrors><mirror><url>https://maven.corp.example/repo</url></mirror></mirrors></settings>`)
	write(t, home+"/.pip/pip.conf", "[global]\nindex-url = https://user:pw@pypi.corp.example/simple\ntrusted-host = pypi2.corp.example\n")
	write(t, home+"/.nuget/NuGet/NuGet.Config", `<configuration><packageSources><add key="corp" value="https://nuget.corp.example/v3/index.json" /></packageSources></configuration>`)
	write(t, home+"/.ssh/known_hosts", "git.corp.example ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n")
	return home
}

// The credential files of a home directory, where the sandbox gets them,
// and the hosts each names: nothing of a URL but its host, no loopback
// host, no XML namespace.
func TestDetect(t *testing.T) {
	home := fakeHome(t)
	got := map[string][]string{}
	for _, o := range Detect(home, io.Discard) {
		rel, _ := filepath.Rel(home, o.Host)
		got[rel+" -> "+o.Target] = o.Allow
	}
	want := map[string][]string{
		".kube/config -> /home/sandbox/.kube/config":                           {"k8s.dev.example:6443"},
		".npmrc -> /home/sandbox/.npmrc":                                       {"npm.corp.example"},
		".netrc -> /home/sandbox/.netrc":                                       {"git.corp.example"},
		".git-credentials -> /home/sandbox/.git-credentials":                   {"github.com", "gitlab.corp.example:8443"},
		".docker/config.json -> /home/sandbox/.docker/config.json":             {"ghcr.io"},
		".aws/credentials -> /home/sandbox/.aws/credentials":                   {"*.amazonaws.com"},
		".aws/config -> /home/sandbox/.aws/config":                             {"s3.corp.example:9000"},
		".config/gh/hosts.yml -> /home/sandbox/.config/gh/hosts.yml":           {"github.com", "api.github.com"},
		".m2/settings.xml -> /home/sandbox/.m2/settings.xml":                   {"maven.corp.example"},
		".pip/pip.conf -> /home/sandbox/.config/pip/pip.conf":                  {"pypi.corp.example", "pypi2.corp.example"},
		".nuget/NuGet/NuGet.Config -> /home/sandbox/.nuget/NuGet/NuGet.Config": {"nuget.corp.example"},
		".ssh/known_hosts -> /etc/ssh/ssh_known_hosts":                         nil,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %v\nwant %v", got, want)
	}
	if len(Detect(t.TempDir(), io.Discard)) != 0 {
		t.Fatal("an empty home offered something")
	}
}

// Of the user's kubeconfig the sandbox's side gets the current context,
// its cluster and its user: no other cluster's name, server or token. A
// file where that can't be told for sure is not used at all.
func TestKubeCurrentContext(t *testing.T) {
	out, name, server, ok := kubeCurrentContext([]byte(twoClusters))
	if !ok || name != "dev" || server != "https://k8s.dev.example:6443" {
		t.Fatalf("%q %q %v", name, server, ok)
	}
	for _, s := range []string{otherToken, "prod", "other.example"} {
		if strings.Contains(string(out), s) {
			t.Errorf("the other cluster's %q is in the copy:\n%s", s, out)
		}
	}
	for _, s := range []string{thisToken, "server: https://k8s.dev.example:6443", "current-context: dev", "namespace: default", "insecure-skip-tls-verify: true"} {
		if !strings.Contains(string(out), s) {
			t.Errorf("%q is missing:\n%s", s, out)
		}
	}
	// Name first, indented lists, a folded value: as people write them.
	byHand := "current-context: \"b\"\nclusters:\n  - name: a\n    cluster:\n      server: https://a.example\n  - name: b\n    cluster:\n      server: https://b.example\n      certificate-authority-data: >-\n        QUJD\n        REVG\n" +
		"contexts:\n  - name: a\n    context: {cluster: a, user: a}\n  - name: b\n    context:\n      user: b\n      cluster: b\nusers:\n  - name: a\n    user:\n      token: " + otherToken + "\n  - name: b\n    user:\n      token: " + thisToken + "\n"
	out, _, server, ok = kubeCurrentContext([]byte(byHand))
	if !ok || server != "https://b.example" || strings.Contains(string(out), otherToken) || strings.Contains(string(out), "a.example") ||
		!strings.Contains(string(out), "        REVG\n") {
		t.Fatalf("hand-written: %v %q\n%s", ok, server, out)
	}
	for what, text := range map[string]string{
		"no current context":   strings.Replace(twoClusters, "current-context: dev\n", "", 1),
		"an unknown context":   strings.Replace(twoClusters, "current-context: dev", "current-context: gone", 1),
		"a name twice":         strings.Replace(twoClusters, "  name: prod\n- cluster:", "  name: dev\n- cluster:", 1),
		"flow style":           "current-context: a\nclusters: [{name: a, cluster: {server: https://a.example}}]\ncontexts: [{name: a, context: {cluster: a, user: a}}]\nusers: [{name: a, user: {token: x}}]\n",
		"JSON":                 `{"current-context":"a","clusters":[{"name":"a","cluster":{"server":"https://a.example"}}]}`,
		"a second document":    twoClusters + "---\n" + twoClusters,
		"a flow-style context": strings.Replace(byHand, "current-context: \"b\"", "current-context: a", 1),
		"a section twice":      twoClusters + "users:\n- name: dev-agent\n  user:\n    token: x\n",
	} {
		if out, _, _, ok := kubeCurrentContext([]byte(text)); ok {
			t.Errorf("%s: used:\n%s", what, out)
		}
	}
}

// fakeDocker answers the launcher's docker commands as a working Docker
// would, and keeps them.
type fakeDocker struct {
	cmds                   []string
	dockerfile, entrypoint string
}

func (f *fakeDocker) run(_ context.Context, _ io.Reader, _ []string, name string, args ...string) ([]byte, error) {
	f.cmds = append(f.cmds, name+" "+strings.Join(args, " "))
	if slices.Contains(args, "build") {
		b, _ := os.ReadFile(filepath.Join(args[len(args)-1], "Dockerfile"))
		f.dockerfile = string(b)
		b, _ = os.ReadFile(filepath.Join(args[len(args)-1], "entrypoint.sh"))
		f.entrypoint = string(b)
	}
	if slices.Contains(args, "selftest") {
		return []byte(`{"check":"dns-synthetic","ok":true,"required":true}`), nil
	}
	if strings.HasSuffix(name+" "+strings.Join(args, " "), " ps -q proxy") { // asked once it is up
		return []byte("0123456789ab\n"), nil
	}
	return nil, nil
}

// grepState fails the test if any file under dir holds one of the values.
func grepState(t *testing.T, dir string, values ...string) {
	t.Helper()
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, _ := os.ReadFile(p)
		for _, v := range values {
			if strings.Contains(string(b), v) {
				t.Errorf("%s holds %q in clear", p, v)
			}
		}
		return nil
	})
}

// A launch with -home-credentials, in a project with a .env file, by a
// user with a kubeconfig and an .npmrc: nothing is asked, the files are
// listed, the sandbox has scrubbed copies, the policy allows the hosts they
// name, and the values discover found are in the store only. The second
// launch, with no flag at all, uses them again, says nothing of them and
// uses the same key. No file of the state directory holds a secret in
// clear, and nothing of the kubeconfig's other cluster is there at all.
func TestLaunchWithNoFlags(t *testing.T) {
	home, ws, state := t.TempDir(), filepath.Join(t.TempDir(), "proj"), filepath.Join(t.TempDir(), "state")
	write(t, home+"/.kube/config", twoClusters)
	write(t, home+"/.npmrc", "//npm.corp.example/:_authToken="+npmToken+"\n")
	write(t, ws+"/.env", "DB_PASSWORD="+envSecret+"\nPIN_SECRET=abcd\n")
	docker, keys := &fakeDocker{}, &memKeys{}
	var log strings.Builder
	d := Deps{Run: docker.run, Log: &log, Getenv: func(string) string { return "" }, Keys: keys, Home: home}
	cfg := Config{Workspace: ws, StateDir: state, ProxyImage: "proxy:t", SandboxBase: "base:t", HomeCredentials: true}
	if _, err := Launch(context.Background(), cfg, d); err != nil {
		t.Fatal(err)
	}
	if got := log.String(); !strings.Contains(got, `~/.kube/config (the current context "dev" only)  allow: k8s.dev.example:6443`) ||
		!strings.Contains(got, "~/.npmrc  allow: npm.corp.example") || strings.Contains(got, "prod") || strings.Contains(got, "[y/N]") {
		t.Fatalf("the launch said:\n%s", got)
	}
	check := func() {
		t.Helper()
		var policy struct{ Allow []string }
		b, _ := os.ReadFile(filepath.Join(state, "policy.json"))
		json.Unmarshal(b, &policy)
		for _, h := range []string{"k8s.dev.example:6443", "npm.corp.example", "registry.npmjs.org"} {
			if !slices.Contains(policy.Allow, h) {
				t.Errorf("the policy doesn't allow %s: %v", h, policy.Allow)
			}
		}
		compose, _ := os.ReadFile(filepath.Join(state, "compose.json"))
		for _, s := range []string{homeFiles + "/.kube/config", homeFiles + "/.npmrc", filepath.Join(state, "policy.json")} {
			if !strings.Contains(string(compose), s) {
				t.Errorf("the Compose file has no %s", s)
			}
		}
		kc, _ := filepath.Glob(filepath.Join(state, "mounts", "*-config"))
		if len(kc) != 1 {
			t.Fatalf("kubeconfig copies: %v", kc)
		}
		b, _ = os.ReadFile(kc[0])
		if !strings.Contains(string(b), "https://k8s.dev.example:6443") || !strings.Contains(string(b), "__redacted_") {
			t.Errorf("the sandbox's kubeconfig:\n%s", b)
		}
		grepState(t, state, envSecret, thisToken, npmToken, otherToken, "other.example", "prod-admin")
	}
	check()
	if len(keys.items[StoreKeyAccount]) != 64 {
		t.Fatalf("no store key in the keystore: %v", keys.items)
	}
	// The second launch, without the flag: the same files, nothing said.
	cfg.HomeCredentials = false
	log.Reset()
	if _, err := Launch(context.Background(), cfg, d); err != nil {
		t.Fatal(err)
	}
	check()
	if keys.sets != 1 {
		t.Fatalf("the store key was written %d times", keys.sets)
	}
	if strings.Contains(log.String(), "~/.kube") || strings.Contains(log.String(), "~/.npmrc") {
		t.Errorf("the second launch spoke of the files:\n%s", log.String())
	}
	// A file that names a new host is left out, said once; the others
	// stay in.
	write(t, home+"/.npmrc", "//npm.corp.example/:_authToken="+npmToken+"\n//npm.elsewhere.example/:_authToken="+npmToken+"\n")
	log.Reset()
	if _, err := Launch(context.Background(), cfg, d); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(state, "policy.json"))
	compose, _ := os.ReadFile(filepath.Join(state, "compose.json"))
	if strings.Contains(string(b), "npm.") || strings.Contains(string(compose), ".npmrc") || !strings.Contains(string(b), "k8s.dev.example:6443") ||
		!strings.Contains(log.String(), "Found ~/.npmrc in your home; not given to the sandbox. To let the agent use them: redactproxy launch -home-credentials\n") {
		t.Fatalf("a new host: policy %s\n%s", b, log.String())
	}
}

// Without -home-credentials nothing of the home directory reaches the
// sandbox and the policy is not widened; nothing is asked, one line says
// how to let the files in, once. A yes saved by an earlier launch, when
// launch asked, still counts.
func TestLaunchCredentialFilesNeedAYes(t *testing.T) {
	home, ws, state := t.TempDir(), t.TempDir(), filepath.Join(t.TempDir(), "state")
	write(t, home+"/.kube/config", twoClusters)
	write(t, home+"/.netrc", "machine git.corp.example login me password "+npmToken+"\n")
	var log strings.Builder
	d := Deps{Run: (&fakeDocker{}).run, Log: &log, Getenv: func(string) string { return "" }, Keys: &memKeys{}, Home: home}
	cfg := Config{Workspace: ws, StateDir: state, ProxyImage: "proxy:t", SandboxBase: "base:t"}
	used := func() bool {
		policy, _ := os.ReadFile(filepath.Join(state, "policy.json"))
		compose, _ := os.ReadFile(filepath.Join(state, "compose.json"))
		return strings.Contains(string(policy), "k8s.dev.example") || strings.Contains(string(compose), ".kube")
	}
	for i := range 2 {
		log.Reset()
		if _, err := Launch(context.Background(), cfg, d); err != nil {
			t.Fatal(err)
		}
		if used() {
			t.Fatal("used without a yes")
		}
		hint := strings.Contains(log.String(), "Found ~/.kube/config and 1 more in your home; not given to the sandbox. To let the agent use them: redactproxy launch -home-credentials")
		if hint != (i == 0) {
			t.Errorf("launch %d said:\n%s", i, log.String())
		}
	}
	grepState(t, state, thisToken, otherToken, npmToken)
	// The yes of a launch that asked.
	var s Saved
	b, _ := os.ReadFile(filepath.Join(state, savedFile))
	json.Unmarshal(b, &s)
	s.Files[filepath.Join(home, ".kube/config")] = Answer{Accepted: true, Hosts: []string{"k8s.dev.example:6443"}}
	s.save(state)
	if _, err := Launch(context.Background(), cfg, d); err != nil || !used() {
		t.Fatalf("a saved yes is not used: %v", err)
	}
}

// The policy of a launch without -policy-file is the one in deploy/.
func TestDefaultPolicyIsDeploys(t *testing.T) {
	b, err := os.ReadFile("../../deploy/default-policy.json")
	if err != nil {
		t.Fatal(err)
	}
	var a, c any
	if json.Unmarshal(b, &a) != nil || json.Unmarshal([]byte(DefaultPolicy), &c) != nil || !reflect.DeepEqual(a, c) {
		t.Fatal("DefaultPolicy and deploy/default-policy.json differ")
	}
}

// -env NAME: the sandbox gets the launcher's variable, scrubbed; a
// variable that isn't set is left out.
func TestScrubAllForwardsEnv(t *testing.T) {
	cfg := Config{StateDir: t.TempDir(), Env: []string{"NPM_TOKEN", "REGION", "UNSET"}}
	env := map[string]string{"NPM_TOKEN": npmToken, "REGION": "eu-west-1"}
	sc, err := scrubAll(cfg, make([]byte, 32), "c", proxyCA(t), func(k string) string { return env[k] }, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(sc.env, "\n")
	if strings.Contains(got, npmToken) || !strings.Contains(got, "NPM_TOKEN=__redacted_") || !strings.Contains(got, "REGION=eu-west-1") || strings.Contains(got, "UNSET") {
		t.Fatalf("the sandbox's environment: %q", sc.env)
	}
}

// -declared-domains reaches the proxy, and the launcher's own scrub knows
// the domains too.
func TestDeclaredDomains(t *testing.T) {
	p := project()
	p.DeclaredDomains = "corp.example,internal.example"
	if cmd := svc(composeOf(t, p), "proxy")["command"].([]any); !slices.Contains(cmd, any("-declared-domains=corp.example,internal.example")) {
		t.Fatalf("the proxy's command: %v", cmd)
	}
	dir := t.TempDir()
	write(t, dir+"/env", "API=https://billing.corp.example/v1\n")
	sc, err := scrubAll(Config{StateDir: t.TempDir(), EnvFile: dir + "/env", DeclaredDomains: "corp.example"}, make([]byte, 32), "c", proxyCA(t),
		func(string) string { return "" }, io.Discard)
	if err != nil || strings.Contains(strings.Join(sc.env, "\n"), "billing.corp.example") {
		t.Fatalf("a declared domain's name in the sandbox's environment: %q, %v", sc.env, err)
	}
}

// What the project calls itself reaches the proxy, and the launcher's own scrub knows it too.
func TestProjectNames(t *testing.T) {
	p := project()
	p.ProjectNames = "elixirboilerplate,orders"
	if cmd := svc(composeOf(t, p), "proxy")["command"].([]any); !slices.Contains(cmd, any("-project-names=elixirboilerplate,orders")) {
		t.Fatalf("the proxy's command: %v", cmd)
	}
	for _, names := range [][]string{nil, {"elixirboilerplate"}} {
		dir := t.TempDir()
		write(t, dir+"/app.env", "SESSION_KEY=elixir_boilerplate\n")
		cfg := Config{StateDir: t.TempDir(), Mounts: map[string]string{"/etc/app.env": dir + "/app.env"}, names: names}
		sc, err := scrubAll(cfg, make([]byte, 32), "c", proxyCA(t), func(string) string { return "" }, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(sc.files["/etc/app.env"])
		if err != nil || strings.Contains(string(got), "elixir_boilerplate") != (names != nil) {
			t.Fatalf("with the names %q the sandbox's copy is %q, %v", names, got, err)
		}
	}
}

// A credential file of the home directory is mounted beside it and copied
// in by the entrypoint, so its directory is the user's and the file can be
// written; one elsewhere is mounted in place.
func TestHomeFilesAreCopiedIn(t *testing.T) {
	p := project()
	p.Files["/etc/ssh/ssh_known_hosts"] = p.StateDir + "/mounts/ssh_known_hosts"
	targets := map[string]bool{}
	for _, v := range svc(composeOf(t, p), "sandbox")["volumes"].([]any) {
		m := v.(map[string]any)
		targets[m["target"].(string)] = m["read_only"] == true
	}
	if !targets[homeFiles+"/.kube/config"] || !targets["/etc/ssh/ssh_known_hosts"] {
		t.Fatalf("mounts: %v", targets)
	}
	if _, ok := targets["/home/sandbox/.kube/config"]; ok {
		t.Fatal("a home file is mounted in place")
	}
	if !strings.Contains(sandboxEntrypoint, `cp -R `+homeFiles+`/. "$HOME"/`) {
		t.Fatalf("the entrypoint doesn't copy them:\n%s", sandboxEntrypoint)
	}
	p.Files = map[string]string{homeFiles + "/x": "/x"}
	if _, err := p.Compose(); err == nil {
		t.Fatal("a file over the home files' place was accepted")
	}
}

// -sandbox-dockerfile: the user's lines go into the launcher's layer,
// after the CA and before the user is set; FROM is refused.
func TestSandboxDockerfileExtra(t *testing.T) {
	dir := t.TempDir()
	write(t, dir+"/tools", "RUN apt-get update && apt-get install -y terraform\nENV TF_IN_AUTOMATION=1\n")
	extra, err := sandboxExtra(dir + "/tools")
	if err != nil {
		t.Fatal(err)
	}
	d := SandboxDockerfile("base:1", "proxy:1", 1000, 1000, nil, extra)
	run, ca, user := strings.Index(d, "RUN apt-get update && apt-get install -y terraform\nENV TF_IN_AUTOMATION=1\n"), strings.Index(d, "update-ca-certificates"), strings.LastIndex(d, "USER 1000:1000")
	if run < 0 || run < ca || run > user || strings.Count(d, "FROM") != 2 {
		t.Fatalf("the Dockerfile:\n%s", d)
	}
	for _, text := range []string{"FROM evil:1\nRUN true\n", "RUN true\n  from evil:1 AS x\n"} {
		write(t, dir+"/from", text)
		if _, err := sandboxExtra(dir + "/from"); err == nil {
			t.Errorf("accepted %q", text)
		}
	}
	docker := &fakeDocker{}
	cfg := Config{Workspace: t.TempDir(), StateDir: filepath.Join(t.TempDir(), "s"), ProxyImage: "proxy:t", SandboxBase: "base:t", SandboxDockerfile: dir + "/tools"}
	if _, err := Launch(context.Background(), cfg, Deps{Run: docker.run, Log: io.Discard, Getenv: func(string) string { return "" }, Keys: &memKeys{}}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(docker.dockerfile, "install -y terraform") {
		t.Fatalf("the image was built without the lines:\n%s", docker.dockerfile)
	}
}

// The self-test is one line when every check passed, and each check's line
// when one did not.
func TestSelftestOneLine(t *testing.T) {
	for _, failed := range []bool{false, true} {
		docker := &fakeDocker{}
		run := func(ctx context.Context, in io.Reader, env []string, name string, args ...string) ([]byte, error) {
			if failed && slices.Contains(args, "selftest") {
				return []byte(`{"check":"dns-synthetic","ok":true,"required":true}` + "\n" + `{"check":"tool-trust","ok":false,"detail":"curl: no CA"}`), nil
			}
			return docker.run(ctx, in, env, name, args...)
		}
		var log strings.Builder
		d := Deps{Run: run, Log: &log, Getenv: func(string) string { return "" }, Keys: &memKeys{}}
		if _, err := Launch(context.Background(), Config{Workspace: t.TempDir(), StateDir: t.TempDir(), ProxyImage: "proxy:t", SandboxBase: "base:t"}, d); err != nil {
			t.Fatal(err)
		}
		if got := log.String(); strings.Contains(got, "Self-test passed") == failed || strings.Contains(got, "dns-synthetic") != failed ||
			failed && !strings.Contains(got, "FAILED: curl: no CA") {
			t.Errorf("failed %v:\n%s", failed, got)
		}
	}
}
