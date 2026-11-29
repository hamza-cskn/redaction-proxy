package main

import (
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

// The proxy's own start, through run: whatever is wrong with its flags,
// files or addresses, it returns an error at once and serves nothing. The
// cases stay away from the subcommands that reach the keychain, docker or
// the network (launch, login, selftest, firewall, routes): run gives them
// their real dependencies, so they can't be run in a test.
func TestBehaviorStartFailsClosed(t *testing.T) {
	dir := t.TempDir()
	key := write(t, dir, "store.key", strings.Repeat("ab", 32))
	token := testkit.GitHub(51)
	policy := write(t, dir, "policy.json", `{"allow":["github.com"]}`)
	busyTCP, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busyTCP.Close()
	busyUDP, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busyUDP.Close()
	store := func() string { return filepath.Join(t.TempDir(), "store.bin") }
	base := func(extra ...string) []string {
		return append([]string{"-listen=127.0.0.1:0", "-store-key-file=" + key, "-container-id=c1", "-store=" + store()}, extra...)
	}
	for _, c := range []struct {
		name string
		args []string
		want string // in the error
	}{
		{"no flags at all", nil, "store-key-file"},
		{"a store key file that holds a token", base("-store-key-file=" + write(t, dir, "tok", token)), "64 hex"},
		{"a store key of 31 bytes", base("-store-key-file=" + write(t, dir, "k31", strings.Repeat("ab", 31))), "64 hex"},
		{"a store key file that is a directory", base("-store-key-file=" + dir), "store-key-file"},
		{"an empty vendor keys file", base("-vendor-keys-file=" + write(t, dir, "empty", " \n")), "vendor-keys-file is empty"},
		{"no container ID", []string{"-listen=127.0.0.1:0", "-store-key-file=" + key, "-store=" + store()}, "container ID"},
		{"a store that is not a store", base("-store=" + write(t, dir, "junk.bin", "not a store")), ""},
		{"a store written with another key", base("-store=" + func() string {
			p := store()
			if err := approvalsCmd([]string{"-store", p, "-store-key-file", write(t, dir, "other.key", strings.Repeat("cd", 32)), "-container-id", "c1", "deny", "0"}, io.Discard); err == nil {
				t.Fatal("decided a request in an empty store")
			}
			os.WriteFile(p, []byte("RPST"+strings.Repeat("x", 64)), 0o600)
			return p
		}()), ""},
		{"the LLM port is taken", base("-listen=" + busyTCP.Addr().String()), "address already in use"},
		{"the DNS port is taken", base("-dns-listen=" + busyUDP.LocalAddr().String()), "address already in use"},
		{"the gateway's port is taken", base("-gateway-listen="+busyTCP.Addr().String(), "-policy-file="+policy, "-ca-file="+filepath.Join(dir, "ca.bin")), "address already in use"},
		{"a gateway without a policy", base("-gateway-listen=127.0.0.1:0"), "policy-file"},
		{"a gateway whose policy allows everything", base("-gateway-listen=127.0.0.1:0", "-policy-file="+write(t, dir, "star.json", `{"allow":["*"]}`)), "policy-file"},
		{"an upstream CA file without certificates", base("-gateway-listen=127.0.0.1:0", "-policy-file="+policy, "-upstream-ca-file="+write(t, dir, "ca.pem", token)), "no PEM certificate"},
		{"an ssh-agent socket without keys", base("-ssh-agent-socket=" + filepath.Join(dir, "a.sock")), "go together"},
		{"SSH keys without a socket", base("-ssh-key-file=" + key), "go together"},
		{"an SSH key file that is missing", base("-ssh-agent-socket="+filepath.Join(dir, "a.sock"), "-ssh-key-file="+filepath.Join(dir, "absent")), "ssh-key-file"},
		{"an SSH key file that is no key", base("-ssh-agent-socket="+filepath.Join(dir, "s"), "-ssh-key-file="+write(t, dir, "id_bad", token)), "not a private key"},
		{"an ssh-agent socket in a missing directory", base("-ssh-agent-socket="+filepath.Join(dir, "absent", "a.sock"), "-ssh-key-file="+key), ""},
		{"declared secrets that are no list", base("-declared-file=" + write(t, dir, "d.json", `{"k":"`+token+`"}`)), "declared"},
		{"health without a file", []string{"health"}, "usage"},
		{"health with a missing file", []string{"health", filepath.Join(dir, "absent")}, "no such file"},
		{"health with two files", []string{"health", key, key}, "usage"},
		{"unpack without a kind", []string{"unpack"}, "usage"},
		{"unpack of an unknown kind", []string{"unpack", "tar"}, "unknown kind"},
		{"approvals without the key", []string{"approvals", "list"}, "store-key-file"},
		{"approvals without a verb", []string{"approvals", "-store-key-file", key, "-container-id", "c1", "-store", store()}, "usage"},
		{"scrub without its flags", []string{"scrub"}, "required"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var logged strings.Builder
			err := run(slog.New(slog.NewJSONHandler(&logged, nil)), c.args)
			if err == nil {
				t.Fatal("no error")
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("error %q lacks %q", err, c.want)
			}
			testkit.AssertNoLeak(t, err.Error()+logged.String(), "error and log", token, strings.Repeat("ab", 32))
		})
	}
}

// What parse makes of the flags that decide how exposed the proxy is.
func TestBehaviorParseDefaults(t *testing.T) {
	dir := t.TempDir()
	key := write(t, dir, "store.key", strings.Repeat("ab", 32)+"\n")
	apiKey := "sk-ant-" + testkit.Entropy(40, 52)
	var logged strings.Builder
	log := slog.New(slog.NewJSONHandler(&logged, nil))
	cfg, at, err := parse(log, []string{"-store-key-file", key, "-container-id", "c1", "-vendor-keys-file", write(t, dir, "v.json", "  {\"anthropic\":\""+apiKey+"\"}\n\n")})
	if err != nil {
		t.Fatal(err)
	}
	// On its own the proxy listens on loopback only, with no sinkhole, no
	// gateway, no host listener, no projection and no debug logging.
	if at.llm != "127.0.0.1:8080" || at.dns != "" || at.gateway != "" || at.host != "" || at.ready != "" || at.sshAgent != "" {
		t.Errorf("addresses %+v", at)
	}
	if cfg.Policy != nil || cfg.Files != nil || len(cfg.VendorUpstreams) != 0 || len(cfg.SSHKeys) != 0 || cfg.DebugVendor {
		t.Errorf("config %+v", cfg)
	}
	if cfg.VendorKeys["anthropic"] != apiKey || len(cfg.StoreKey) != 32 {
		t.Error("the keys were not read as written, without their whitespace")
	}
	testkit.AssertNoLeak(t, logged.String(), "the log", apiKey, strings.Repeat("ab", 32))

	// Flag parsing stops at the first word that is no flag, and what follows
	// is dropped: here the gateway. The proxy should refuse such a command
	// line rather than start without part of it. (Through parse, not run:
	// run would start the proxy and only a signal stops it.)
	_, at, err = parse(log, []string{"-store-key-file", key, "-container-id", "c1", "serve", "-gateway-listen", "127.0.0.1:0"})
	testkit.Check(t, testkit.Wrong, err != nil, "accepted a command line with a stray word; gateway address %q", at.gateway)

}

// The launcher's command line: what it refuses before anything starts, and
// that every path it passes on is absolute.
func TestBehaviorLaunchFlags(t *testing.T) {
	dir := t.TempDir()
	for _, c := range []struct {
		name   string
		args   []string
		accept bool
		gap    testkit.Gap
	}{
		{"a workspace and a policy", []string{"-workspace", dir, "-policy-file", "p.json"}, true, testkit.Works},
		// The default policy: the public package registries.
		{"no policy", []string{"-workspace", dir}, true, testkit.Works},
		{"no flags", nil, true, testkit.Works},
		{"a variable's name", []string{"-env", "NPM_TOKEN", "-env", "PIP_INDEX_URL"}, true, testkit.Works},
		{"SSH keys", []string{"-policy-file", "p.json", "-ssh-key", "id_ed25519", "-ssh-key", "/k/id_rsa"}, true, testkit.Works},
		{"a known_hosts file", []string{"-policy-file", "p.json", "-ssh-known-hosts", "known_hosts"}, true, testkit.Works},
		{"a declared-secrets file", []string{"-policy-file", "p.json", "-declared-file", "declared.json"}, true, testkit.Works},
		{"an unknown flag", []string{"-workspace", dir, "-policy-file", "p.json", "-privileged"}, false, testkit.Works},
		{"a mount without a colon", []string{"-policy-file", "p.json", "-mount", "/a/b"}, false, testkit.Works},
		{"a mount without a host path", []string{"-policy-file", "p.json", "-mount", ":/home/node/.netrc"}, false, testkit.Works},
		{"a mount without an agent path", []string{"-policy-file", "p.json", "-mount", "/a/b:"}, false, testkit.Works},
		// Refused later, by the Compose file's checks, after the scrub and
		// the image build; the command line could say so at once.
		{"a mount to a relative agent path", []string{"-policy-file", "p.json", "-mount", "/a/b:home/.netrc"}, false, testkit.Wrong},
		{"a mount into the workspace", []string{"-policy-file", "p.json", "-mount", "/a/b:/workspace/.env"}, false, testkit.Wrong},
		{"words after the flags", []string{"-policy-file", "p.json", "up", "-proxy-image", "evil"}, false, testkit.Wrong},
	} {
		t.Run(c.name, func(t *testing.T) {
			cfg, err := launchFlags(c.args)
			started := err == nil
			if started {
				for name, p := range map[string]string{"workspace": cfg.Workspace, "policy": cfg.PolicyFile, "known_hosts": cfg.SSHKnownHosts, "declared": cfg.DeclaredFile} {
					if p != "" && !filepath.IsAbs(p) {
						t.Errorf("the %s path %q is relative", name, p)
					}
				}
				for _, k := range cfg.SSHKeys {
					if !filepath.IsAbs(k) {
						t.Errorf("SSH key %q is relative", k)
					}
				}
				for target, host := range cfg.Mounts {
					if !filepath.IsAbs(host) {
						t.Errorf("mount %s: host path %q is relative", target, host)
					}
				}
			}
			testkit.Check(t, c.gap, (err == nil && started) == c.accept, "started=%v err=%v, want started=%v", started, err, c.accept)
		})
	}
}
