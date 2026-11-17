package sshagent

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

type testKey struct {
	name string
	priv crypto.Signer
	pem  []byte
}

func keys(t *testing.T) []testKey {
	t.Helper()
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	var out []testKey
	for name, k := range map[string]crypto.Signer{"id_ed25519": ed, "id_ecdsa": ec, "id_rsa": rk} {
		block, err := ssh.MarshalPrivateKey(k, "")
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, testKey{name, k, pem.EncodeToMemory(block)})
	}
	return out
}

func load(t *testing.T, ks []testKey) *Agent {
	t.Helper()
	var files []File
	for _, k := range ks {
		files = append(files, File{Name: k.name, PEM: k.pem})
	}
	a, err := New(files)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// recorder keeps every byte the agent writes to the client.
type recorder struct {
	net.Conn
	mu  sync.Mutex
	out bytes.Buffer
}

func (r *recorder) Write(p []byte) (int, error) {
	r.mu.Lock()
	r.out.Write(p)
	r.mu.Unlock()
	return r.Conn.Write(p)
}

// connect serves a over an in-memory connection and returns a client.
func connect(t *testing.T, a *Agent) (agent.ExtendedAgent, *recorder) {
	t.Helper()
	c, s := net.Pipe()
	rec := &recorder{Conn: s}
	go agent.ServeAgent(a, rec)
	t.Cleanup(func() { c.Close(); s.Close() })
	return agent.NewClient(c), rec
}

// The sandbox lists the keys and gets signatures that verify. A key's
// comment is its number, never its file's name.
func TestListAndSign(t *testing.T) {
	ks := keys(t)
	client, _ := connect(t, load(t, ks))
	listed, err := client.List()
	if err != nil || len(listed) != len(ks) {
		t.Fatalf("listed %d keys, %v", len(listed), err)
	}
	data := []byte("session data to sign")
	for i, k := range ks {
		pub, _ := ssh.NewPublicKey(k.priv.Public())
		var found *agent.Key
		for _, l := range listed {
			if bytes.Equal(l.Blob, pub.Marshal()) {
				found = l
			}
		}
		if found == nil || found.Comment != fmt.Sprintf("ssh_key_%d", i+1) || strings.Contains(found.Comment, k.name) {
			t.Fatalf("%s not listed as its number: %v", k.name, found)
		}
		sig, err := client.Sign(pub, data)
		if err != nil {
			t.Fatalf("%s: %v", k.name, err)
		}
		if err := pub.Verify(data, sig); err != nil {
			t.Fatalf("%s signature: %v", k.name, err)
		}
		if k.name == "id_rsa" {
			sig, err := client.SignWithFlags(pub, data, agent.SignatureFlagRsaSha256)
			if err != nil || sig.Format != ssh.KeyAlgoRSASHA256 || pub.Verify(data, sig) != nil {
				t.Fatalf("rsa-sha2-256: %v %v", sig, err)
			}
		}
	}
	// A key the agent doesn't hold.
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	op, _ := ssh.NewPublicKey(other.Public())
	if _, err := client.Sign(op, data); err == nil {
		t.Fatal("signed with a key it doesn't hold")
	}
}

// The sandbox can't add, remove or lock keys, and nothing it does makes the
// agent send private key material.
func TestReadOnly(t *testing.T) {
	ks := keys(t)
	client, rec := connect(t, load(t, ks))
	_, extra, _ := ed25519.GenerateKey(rand.Reader)
	pub0, _ := ssh.NewPublicKey(ks[0].priv.Public())
	attempts := map[string]func() error{
		"add":        func() error { return client.Add(agent.AddedKey{PrivateKey: extra}) },
		"remove":     func() error { return client.Remove(pub0) },
		"remove all": func() error { return client.RemoveAll() },
		"lock":       func() error { return client.Lock([]byte("pw")) },
		"unlock":     func() error { return client.Unlock([]byte("pw")) },
	}
	for name, f := range attempts {
		if f() == nil {
			t.Errorf("%s succeeded", name)
		}
	}
	if _, err := client.Extension("session-bind@openssh.com", []byte("x")); err == nil {
		t.Error("extension succeeded")
	}
	listed, err := client.List()
	if err != nil || len(listed) != len(ks) {
		t.Fatalf("after the attempts: %d keys, %v", len(listed), err)
	}
	if _, err := client.Sign(pub0, []byte("still works")); err != nil {
		t.Fatal(err)
	}
	// Private material: the ed25519 seed, the RSA prime, the ECDSA scalar.
	rec.mu.Lock()
	wire := rec.out.Bytes()
	rec.mu.Unlock()
	for _, k := range ks {
		var secret []byte
		switch p := k.priv.(type) {
		case ed25519.PrivateKey:
			secret = p.Seed()
		case *rsa.PrivateKey:
			secret = p.Primes[0].Bytes()
		case *ecdsa.PrivateKey:
			b, _ := p.Bytes()
			secret = b
		}
		if bytes.Contains(wire, secret) {
			t.Fatalf("%s private key material sent to the sandbox", k.name)
		}
	}
}

func TestLoadErrors(t *testing.T) {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	enc, _ := ssh.MarshalPrivateKeyWithPassphrase(k, "", []byte("pass"))
	encPEM := pem.EncodeToMemory(enc)
	for name, f := range map[string]File{
		"encrypted": {Name: "id_enc", PEM: encPEM},
		"garbage":   {Name: "id_bad", PEM: []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n")},
		"public":    {Name: "id_pub", PEM: []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl x")},
	} {
		_, err := New([]File{f})
		if err == nil {
			t.Errorf("%s key loaded", name)
			continue
		}
		if !strings.Contains(err.Error(), f.Name) || strings.Contains(err.Error(), "AAAA") {
			t.Errorf("%s: error %q should name the file and hold no key data", name, err)
		}
	}
}

// The socket works with OpenSSH's own tools.
func TestOpenSSHClients(t *testing.T) {
	for _, tool := range []string{"ssh-add", "ssh-keygen"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " not installed")
		}
	}
	ks := keys(t)
	dir, err := os.MkdirTemp("", "sa") // Unix socket paths are short on macOS
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "agent.sock")
	ln, err := Listen(sock)
	if err != nil {
		t.Fatal(err)
	}
	a := load(t, ks)
	go a.Serve(ln)
	t.Cleanup(func() { ln.Close() })
	if fi, err := os.Stat(sock); err != nil || fi.Mode().Perm() != 0o666 {
		t.Fatalf("socket mode %v %v", fi.Mode(), err)
	}
	run := func(stdin io.Reader, name string, args ...string) (string, error) {
		cmd := exec.Command(name, args...)
		cmd.Env = []string{"SSH_AUTH_SOCK=" + sock, "HOME=" + dir, "PATH=" + os.Getenv("PATH")}
		cmd.Stdin = stdin
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	out, err := run(nil, "ssh-add", "-L")
	if err != nil || strings.Count(out, "\n") != len(ks) {
		t.Fatalf("ssh-add -L: %v\n%s", err, out)
	}
	if out, err := run(nil, "ssh-add", "-D"); err == nil {
		t.Errorf("ssh-add -D succeeded: %s", out)
	}
	keyFile := filepath.Join(dir, "extra")
	_, extra, _ := ed25519.GenerateKey(rand.Reader)
	blk, _ := ssh.MarshalPrivateKey(extra, "")
	os.WriteFile(keyFile, pem.EncodeToMemory(blk), 0o600)
	if out, err := run(nil, "ssh-add", keyFile); err == nil {
		t.Errorf("ssh-add <key> succeeded: %s", out)
	}
	// ssh-keygen signs through the agent when given only the public key.
	pub, _ := ssh.NewPublicKey(ks[0].priv.Public())
	pubFile := filepath.Join(dir, "k.pub")
	os.WriteFile(pubFile, ssh.MarshalAuthorizedKey(pub), 0o644)
	msg := filepath.Join(dir, "msg")
	os.WriteFile(msg, []byte("signed through the proxy's agent\n"), 0o644)
	if out, err := run(nil, "ssh-keygen", "-Y", "sign", "-f", pubFile, "-n", "file", msg); err != nil {
		t.Fatalf("ssh-keygen sign: %v\n%s", err, out)
	}
	allowed := filepath.Join(dir, "allowed")
	os.WriteFile(allowed, []byte("t "+string(ssh.MarshalAuthorizedKey(pub))), 0o644)
	m, _ := os.Open(msg)
	defer m.Close()
	if out, err := run(m, "ssh-keygen", "-Y", "verify", "-f", allowed, "-I", "t", "-n", "file", "-s", msg+".sig"); err != nil {
		t.Fatalf("signature from the agent doesn't verify: %v\n%s", err, out)
	}
}

// A socket left behind by an earlier run is replaced; any other file at the
// path is left alone.
func TestListenReplacesStaleSocket(t *testing.T) {
	dir, err := os.MkdirTemp("", "sa")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "agent.sock")
	old, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	old.(*net.UnixListener).SetUnlinkOnClose(false)
	old.Close()
	ln, err := Listen(sock)
	if err != nil {
		t.Fatalf("stale socket not replaced: %v", err)
	}
	ln.Close()
	file := filepath.Join(dir, "not-a-socket")
	os.WriteFile(file, []byte("keep"), 0o600)
	if _, err := Listen(file); err == nil {
		t.Fatal("listened over a regular file")
	}
	if b, _ := os.ReadFile(file); string(b) != "keep" {
		t.Fatal("a regular file was removed")
	}
}
