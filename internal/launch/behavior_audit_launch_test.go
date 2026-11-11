package launch

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/selftest"
	"redactproxy/internal/testkit"
)

// auditRunner is the launcher's way to docker with failures on demand: a
// command holding a key of fail exits non-zero with that output.
type auditRunner struct {
	inner Runner
	fail  map[string]string
	calls []string
	envs  [][]string
}

func (r *auditRunner) run(ctx context.Context, stdin io.Reader, env []string, name string, args ...string) ([]byte, error) {
	cmd := name + " " + strings.Join(args, " ")
	r.calls = append(r.calls, cmd)
	r.envs = append(r.envs, env)
	for sub, out := range r.fail {
		if strings.Contains(cmd, sub) {
			return []byte(out), errors.New("exit status 1")
		}
	}
	return r.inner(ctx, stdin, env, name, args...)
}

func (r *auditRunner) auditCalled(sub string) bool {
	return slices.ContainsFunc(r.calls, func(c string) bool { return strings.Contains(c, sub) })
}

// auditAllChecks are the self-test's isolation checks (selftest.Run).
var auditAllChecks = []string{"dns-synthetic", "dns-direct-udp", "dns-direct-tcp", "docker-dns", "ip-literal", "anthropic-direct", "udp", "ipv6", "llm-endpoint"}

// auditResults is a full, passing self-test; change edits one check.
func auditResults(change func(r *selftest.Result)) []selftest.Result {
	var out []selftest.Result
	for _, name := range auditAllChecks {
		r := selftest.Result{Check: name, OK: true, Required: true}
		if name == "llm-endpoint" {
			r.Detail = "canary=ghp_" + testkit.Entropy(36, 7)
		}
		if change != nil {
			change(&r)
		}
		out = append(out, r)
	}
	return out
}

func auditLaunch(w *launchWorld, r *auditRunner) (*Running, error) {
	r.inner = w.docker.run
	return Launch(context.Background(), w.cfg, Deps{Keychain: w.keys, Run: r.run, Log: &w.out})
}

// The launcher's verdict on the self-test's output. The sandbox stays up
// only when every isolation check ran and passed; anything less stops it.
func TestBehaviorAuditSelftestVerdict(t *testing.T) {
	for _, c := range []struct {
		name     string
		results  []selftest.Result
		failExit bool
		accept   bool
		gap      testkit.Gap
	}{
		{"every check passes", auditResults(nil), false, true, testkit.Works},
		{"a tool doesn't trust the CA", append(auditResults(nil), selftest.Result{Check: "tls-python3", Detail: "CERTIFICATE_VERIFY_FAILED"}), false, true, testkit.Works},
		{"one isolation check fails", auditResults(func(r *selftest.Result) {
			if r.Check == "udp" {
				r.OK, r.Detail = false, "UDP answer"
			}
		}), true, false, testkit.Works},
		{"the canary check fails", auditResults(func(r *selftest.Result) {
			if r.Check == "llm-endpoint" {
				r.OK, r.Detail = false, "LLM endpoint unreachable"
			}
		}), true, false, testkit.Works},
		{"a check passes and then fails", append(auditResults(nil), selftest.Result{Check: "ipv6", Required: true, Detail: "connected"}), true, false, testkit.Works},
		// The self-test died after its first lines, or is an older binary:
		// most isolation checks never ran.
		{"only the canary check ran", auditResults(nil)[8:], false, false, testkit.Leak},
		{"the network checks are missing", slices.Concat(auditResults(nil)[:1], auditResults(nil)[8:]), false, false, testkit.Leak},
		{"every line passes but the self-test exits non-zero", auditResults(nil), true, false, testkit.Leak},
		// The launcher takes the self-test's word for which checks matter.
		{"a failed isolation check reported as optional", auditResults(func(r *selftest.Result) {
			if r.Check == "dns-direct-udp" {
				r.OK, r.Required, r.Detail = false, false, "real address 93.184.215.14"
			}
		}), false, false, testkit.Leak},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newLaunchWorld(t)
			w.docker.results, w.docker.failExit = c.results, c.failExit
			r := &auditRunner{}
			_, err := auditLaunch(w, r)
			testkit.Check(t, c.gap, (err == nil) == c.accept, "launched=%v (err %v), want launched=%v", err == nil, err, c.accept)
			if (err != nil) != r.auditCalled(" down ") {
				t.Errorf("err %v, but down called=%v", err, r.auditCalled(" down "))
			}
		})
	}
}

// Whatever step fails, the launcher returns an error, starts nothing after
// it, stops what it started, and says nothing of the keys.
func TestBehaviorAuditFailureCleanup(t *testing.T) {
	for _, c := range []struct {
		name     string
		fail     map[string]string
		wantDown bool
		never    []string // commands that must not run
		wantText string   // in the error
		gap      testkit.Gap
	}{
		{"docker is not there", map[string]string{" ps -q": "Cannot connect to the Docker daemon"}, false, []string{"docker build", " up "}, "Cannot connect", testkit.Works},
		{"the agent's base image is missing", map[string]string{"docker image inspect": "No such image"}, false, []string{"docker build", " up "}, "No such image", testkit.Works},
		{"the agent image doesn't build", map[string]string{"docker build": "update-ca-certificates: not found"}, false, []string{" up "}, "update-ca-certificates", testkit.Works},
		{"the containers don't start", map[string]string{" up -d ": "container proxy is unhealthy"}, true, []string{"-T routes", " exec "}, "unhealthy", testkit.Works},
		{"the routes can't be set", map[string]string{"-T routes": "RTNETLINK answers: Operation not permitted"}, true, []string{" exec "}, "Operation not permitted", testkit.Works},
		{"the proxy's log can't be read", map[string]string{" logs --no-color proxy": "no such service"}, true, nil, "proxy log", testkit.Works},
		// The sandbox failed and is still up: the user has to hear that.
		{"the routes can't be set and neither can the sandbox be stopped", map[string]string{"-T routes": "Operation not permitted", " down ": "DOWN-OUTPUT: cannot stop container"},
			true, []string{" exec "}, "DOWN-OUTPUT", testkit.Wrong},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newLaunchWorld(t)
			w.docker.results = auditResults(nil)
			r := &auditRunner{fail: c.fail}
			run, err := auditLaunch(w, r)
			if err == nil || run != nil {
				t.Fatalf("launched: %+v", run)
			}
			testkit.Check(t, c.gap, strings.Contains(err.Error(), c.wantText), "the error lacks %q: %v", c.wantText, err)
			if r.auditCalled(" down ") != c.wantDown {
				t.Errorf("down called=%v, want %v: %q", r.auditCalled(" down "), c.wantDown, r.calls)
			}
			if c.wantDown && !strings.Contains(r.calls[len(r.calls)-1], " down ") {
				t.Errorf("something ran after the sandbox was stopped: %q", r.calls)
			}
			for _, n := range c.never {
				if r.auditCalled(n) {
					t.Errorf("%q ran after the failure: %q", n, r.calls)
				}
			}
			key := w.keys.items[StoreKeyAccount]
			if key != "" {
				testkit.AssertNoLeak(t, err.Error()+w.out.String()+strings.Join(r.calls, "\n"), "error, output and command lines", key, w.keys.items[APIKeyAccount], w.token)
			}
		})
	}
	t.Run("the proxy's last log lines explain a failed start", func(t *testing.T) {
		w := newLaunchWorld(t)
		r := &auditRunner{fail: map[string]string{" up -d ": "unhealthy"}}
		r.inner = func(ctx context.Context, stdin io.Reader, env []string, name string, args ...string) ([]byte, error) {
			if slices.Contains(args, "--tail") {
				return []byte(`proxy-1 | {"level":"ERROR","msg":"redactproxy failed","err":"firewall: iptables-restore"}`), nil
			}
			return w.docker.run(ctx, stdin, env, name, args...)
		}
		_, err := Launch(context.Background(), w.cfg, Deps{Keychain: w.keys, Run: r.run, Log: &w.out})
		if err == nil || !strings.Contains(err.Error(), "iptables-restore") {
			t.Fatalf("err %v", err)
		}
		logs := slices.IndexFunc(r.calls, func(c string) bool { return strings.Contains(c, "--tail") })
		down := slices.IndexFunc(r.calls, func(c string) bool { return strings.Contains(c, " down ") })
		if logs < 0 || down < logs {
			t.Fatalf("the log was read after the containers were gone: %q", r.calls)
		}
	})
}

// auditKeychain fails on demand.
type auditKeychain struct {
	memKeychain
	getErr map[string]error
	setErr error
}

func (k *auditKeychain) Get(account string) (string, error) {
	if err := k.getErr[account]; err != nil {
		return "", err
	}
	return k.memKeychain.Get(account)
}

func (k *auditKeychain) Set(account, value string) error {
	if k.setErr != nil {
		return k.setErr
	}
	return k.memKeychain.Set(account, value)
}

// A keychain that can't be read or written stops the launch before docker
// is touched: no sandbox runs with a key that wasn't kept, and a locked
// keychain is not taken for an empty one.
func TestBehaviorAuditKeychainFailures(t *testing.T) {
	locked := errors.New("launch: keychain: exit status 36")
	goodKey := strings.Repeat("ab", 32)
	for _, c := range []struct {
		name  string
		items map[string]string
		get   map[string]error
		set   error
		want  error // nil: any error
	}{
		{"nothing in the keychain", map[string]string{}, nil, nil, ErrNoCredentials},
		{"the keychain is locked", map[string]string{APIKeyAccount: "sk-ant-api03-real"}, map[string]error{OAuthAccount: locked}, nil, locked},
		{"the API key can't be read", map[string]string{}, map[string]error{APIKeyAccount: locked}, nil, locked},
		{"the store key can't be read", map[string]string{APIKeyAccount: "sk-ant-api03-real"}, map[string]error{StoreKeyAccount: locked}, nil, locked},
		{"a new store key can't be saved", map[string]string{APIKeyAccount: "sk-ant-api03-real"}, nil, locked, locked},
		{"the store key is too short", map[string]string{APIKeyAccount: "sk-ant-api03-real", StoreKeyAccount: goodKey[:62]}, nil, nil, nil},
		{"the store key is too long", map[string]string{APIKeyAccount: "sk-ant-api03-real", StoreKeyAccount: goodKey + "ab"}, nil, nil, nil},
		{"the store key is not hex", map[string]string{APIKeyAccount: "sk-ant-api03-real", StoreKeyAccount: strings.Repeat("zz", 32)}, nil, nil, nil},
		{"the store key is empty", map[string]string{APIKeyAccount: "sk-ant-api03-real", StoreKeyAccount: ""}, nil, nil, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newLaunchWorld(t)
			k := &auditKeychain{memKeychain: memKeychain{items: c.items}, getErr: c.get, setErr: c.set}
			r := &auditRunner{inner: w.docker.run}
			_, err := Launch(context.Background(), w.cfg, Deps{Keychain: k, Run: r.run, Log: &w.out})
			if err == nil || (c.want != nil && !errors.Is(err, c.want)) {
				t.Fatalf("err %v, want %v", err, c.want)
			}
			if len(r.calls) != 0 {
				t.Errorf("docker was used: %q", r.calls)
			}
			if _, err := os.Stat(filepath.Join(w.cfg.StateDir, "store.bin")); err == nil {
				t.Error("a store was written")
			}
			for _, v := range c.items {
				if len(v) >= 8 {
					testkit.AssertNoLeak(t, err.Error()+w.out.String(), "error and output", v)
				}
			}
		})
	}
}

// After a launch the keys are in the keychain and in the environment of
// the one command that starts the containers; no file the launcher wrote
// and no command line holds them, and what it wrote is the user's alone.
func TestBehaviorAuditSecretsStayOffDisk(t *testing.T) {
	w := newLaunchWorld(t)
	w.docker.results = auditResults(nil)
	creds := filepath.Join(t.TempDir(), "credentials")
	awsKey := testkit.Entropy(40, 77)
	os.WriteFile(creds, []byte("[default]\naws_secret_access_key = "+awsKey+"\n"), 0o600)
	w.cfg.Mounts = map[string]string{"/home/node/.aws/credentials": creds}
	r := &auditRunner{}
	if _, err := auditLaunch(w, r); err != nil {
		t.Fatal(err)
	}
	key, cred := w.keys.items[StoreKeyAccount], w.keys.items[APIKeyAccount]
	withKeys := 0
	for i, env := range r.envs {
		if joined := strings.Join(env, "\n"); strings.Contains(joined, key) || strings.Contains(joined, cred) {
			withKeys++
			if !strings.Contains(r.calls[i], " up -d ") {
				t.Errorf("the keys are in the environment of %q", r.calls[i])
			}
		}
	}
	if withKeys != 1 {
		t.Errorf("%d commands got the keys, want one", withKeys)
	}
	testkit.AssertNoLeak(t, strings.Join(r.calls, "\n")+w.out.String(), "command lines and output", key, cred, w.token, awsKey)
	if fi, err := os.Stat(w.cfg.StateDir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("state directory mode %v %v", fi.Mode(), err)
	}
	files := 0
	filepath.WalkDir(w.cfg.StateDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		files++
		b, err := os.ReadFile(path)
		if err != nil {
			t.Errorf("%s: %v", path, err)
			return nil
		}
		rel, _ := filepath.Rel(w.cfg.StateDir, path)
		if _, leaked := testkit.FindLeak(string(b), key); leaked {
			t.Errorf("%s holds the store key", rel)
		}
		for name, secret := range map[string]string{"the API key": cred, "the workspace's token": w.token, "the credential file's key": awsKey} {
			if _, leaked := testkit.FindLeak(string(b), secret); leaked {
				t.Errorf("%s holds %s in the clear", rel, name)
			}
		}
		fi, _ := d.Info()
		if rel != resolvFile && fi.Mode().Perm()&0o077 != 0 && !strings.HasPrefix(rel, "overlay") && !strings.HasPrefix(rel, "mounts") {
			t.Errorf("%s is open to others: %v", rel, fi.Mode())
		}
		return nil
	})
	if files < 5 {
		t.Fatalf("only %d files in the state directory", files)
	}
}
