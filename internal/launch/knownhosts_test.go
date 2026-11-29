package launch

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
)

func knownHostsEngine(t *testing.T) (*detect.Engine, *store.Store) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "s"), make([]byte, 32), "c")
	if err != nil {
		t.Fatal(err)
	}
	return detect.New(st, detect.Config{}), st
}

func hostKey(t *testing.T) (ssh.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return k, priv
}

// The sandbox's copy keeps every host key as it is, so ssh's check works;
// a known host name becomes its marker, hashed names stay, comments go.
func TestKnownHostsCopy(t *testing.T) {
	eng, st := knownHostsEngine(t)
	secret := "db7.corp.example.internal"
	mk, err := st.Register(secret, marker.Hostname, store.Origin{Source: store.SourceFile, Ref: "config.yaml"})
	if err != nil {
		t.Fatal(err)
	}
	k1, _ := hostKey(t)
	k2, _ := hostKey(t)
	line1 := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k1)))
	line2 := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k2)))
	hashed := knownhosts.HashHostname("git.example.com")
	in := "# a comment\n\ngit.example.com " + line1 + " a comment\n" + hashed + " " + line2 + "\n" +
		secret + " " + line2 + "\n@cert-authority *.example.com " + line1 + "\n"
	out, err := knownHostsCopy([]byte(in), eng)
	if err != nil {
		t.Fatal(err)
	}
	got := standin.Markers(st, string(out))
	for _, want := range []string{"git.example.com " + line1 + "\n", hashed + " " + line2 + "\n", mk + " " + line2 + "\n",
		"@cert-authority *.example.com " + line1 + "\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	if strings.Contains(got, secret) || strings.Contains(got, "comment") {
		t.Fatalf("a known value or a comment in the copy:\n%s", got)
	}
	// The copy is what ssh reads: every line parses back to its key.
	rest := out
	for n := 0; len(strings.TrimSpace(string(rest))) > 0; n++ {
		_, _, k, _, r, err := ssh.ParseKnownHosts(rest)
		if err != nil || (string(k.Marshal()) != string(k1.Marshal()) && string(k.Marshal()) != string(k2.Marshal())) {
			t.Fatalf("line %d doesn't parse back: %v", n, err)
		}
		rest = r
	}
}

// Anything but host key lines is refused, not copied: a private key given
// by mistake would reach the sandbox in clear.
func TestKnownHostsCopyRefuses(t *testing.T) {
	eng, _ := knownHostsEngine(t)
	k, priv := hostKey(t)
	pk, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	for name, in := range map[string]string{
		"a private key":     string(pem.EncodeToMemory(pk)),
		"a public key only": string(ssh.MarshalAuthorizedKey(k)),
		"a broken line":     "git.example.com ssh-ed25519 AAAA\n",
		"no line":           "# nothing\n\n",
	} {
		if out, err := knownHostsCopy([]byte(in), eng); err == nil {
			t.Errorf("%s: accepted:\n%s", name, out)
		}
	}
}

// The launcher puts the copy where the sandbox's other credential files
// lie, read by ssh as its global file; a -mount on that file is refused.
func TestScrubAllKnownHosts(t *testing.T) {
	state := t.TempDir()
	k, _ := hostKey(t)
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
	src := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(src, []byte("git.example.com "+line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{StateDir: state, SSHKnownHosts: src}
	sc, err := scrubAll(cfg, make([]byte, 32), "c", proxyCA(t), func(string) string { return "" }, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	copyPath := sc.files[knownHostsFile]
	if !strings.HasPrefix(copyPath, filepath.Join(state, "mounts")+"/") {
		t.Fatalf("the copy lies at %q", copyPath)
	}
	if b, err := os.ReadFile(copyPath); err != nil || string(b) != "git.example.com "+line+"\n" {
		t.Fatalf("the copy holds %q (%v)", b, err)
	}
	cfg.Mounts = map[string]string{knownHostsFile: src}
	if _, err := scrubAll(cfg, make([]byte, 32), "c", proxyCA(t), func(string) string { return "" }, io.Discard); err == nil {
		t.Fatal("a -mount on the known_hosts file was accepted")
	}
}
