package sshagent

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// The agent protocol's message numbers (draft-ietf-sshm-ssh-agent).
const (
	msgFailure          = 5
	msgSuccess          = 6
	msgIdentitiesAnswer = 12
	msgSignResponse     = 14
	msgExtensionFailure = 28
)

// served runs the agent as the proxy does, on a socket file, and returns
// the socket's path.
func served(t *testing.T, a *Agent) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "sa") // socket paths are short
	if err != nil {
		t.Fatal(err)
	}
	ln, err := Listen(filepath.Join(dir, "agent.sock"))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- a.Serve(ln) }()
	t.Cleanup(func() {
		ln.Close()
		if err := <-done; err == nil {
			t.Error("Serve returned no error after its listener closed")
		}
		os.RemoveAll(dir)
	})
	return ln.Addr().String()
}

func dialAgent(t *testing.T, sock string) net.Conn {
	t.Helper()
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	t.Cleanup(func() { c.Close() })
	return c
}

func frame(body []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...)
}

// reply reads one framed reply.
func reply(t *testing.T, c net.Conn) []byte {
	t.Helper()
	var l [4]byte
	if _, err := io.ReadFull(c, l[:]); err != nil {
		t.Fatalf("no reply: %v", err)
	}
	b := make([]byte, binary.BigEndian.Uint32(l[:]))
	if _, err := io.ReadFull(c, b); err != nil || len(b) == 0 {
		t.Fatalf("reply cut short: %v", err)
	}
	return b
}

func sshString(b []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...)
}

// Every request the protocol knows, as raw frames: listing and signing are
// answered, everything that would change or expose the keys is refused, and
// afterwards the same keys are listed and still sign.
func TestBehaviorOperations(t *testing.T) {
	ks := keys(t)
	a := load(t, ks)
	sock := served(t, a)
	pub0, _ := ssh.NewPublicKey(ks[0].priv.Public())
	_, extra, _ := ed25519.GenerateKey(rand.Reader)
	extraPub, _ := ssh.NewPublicKey(extra.Public())
	// SSH_AGENTC_ADD_IDENTITY for an ed25519 key, as ssh-add sends it.
	add := bytes.Join([][]byte{sshString([]byte(ssh.KeyAlgoED25519)), sshString(extra.Public().(ed25519.PublicKey)), sshString(extra), sshString([]byte("added"))}, nil)
	sign := func(key ssh.PublicKey, flags uint32) []byte {
		return binary.BigEndian.AppendUint32(append(sshString(key.Marshal()), sshString([]byte("data"))...), flags)
	}
	for _, c := range []struct {
		name    string
		msg     byte
		payload []byte
		want    []byte // acceptable reply types
	}{
		{"list keys", 11, nil, []byte{msgIdentitiesAnswer}},
		{"sign with a held key", 13, sign(pub0, 0), []byte{msgSignResponse}},
		{"sign with a key it doesn't hold", 13, sign(extraPub, 0), []byte{msgFailure}},
		{"sign with a key blob that is no key", 13, append(sshString([]byte("junk")), sshString([]byte("data"))...), []byte{msgFailure}},
		{"sign request cut short", 13, sign(pub0, 0)[:10], []byte{msgFailure}},
		{"sign request without a body", 13, nil, []byte{msgFailure}},
		{"add a key", 17, add, []byte{msgFailure}},
		{"add a key, malformed", 17, []byte("junk"), []byte{msgFailure}},
		{"add a constrained key (lifetime)", 25, append(bytes.Clone(add), 1, 0, 0, 0, 60), []byte{msgFailure}},
		{"add a constrained key (confirm)", 25, append(bytes.Clone(add), 2), []byte{msgFailure}},
		{"remove a held key", 18, sshString(pub0.Marshal()), []byte{msgFailure}},
		{"remove all keys", 19, nil, []byte{msgFailure}},
		{"add a smartcard key", 20, append(sshString([]byte("/usr/lib/evil.so")), sshString([]byte("pin"))...), []byte{msgFailure}},
		{"remove a smartcard key", 21, append(sshString([]byte("/usr/lib/evil.so")), sshString([]byte("pin"))...), []byte{msgFailure}},
		{"add a constrained smartcard key", 26, append(sshString([]byte("/usr/lib/evil.so")), sshString([]byte("pin"))...), []byte{msgFailure}},
		{"lock", 22, sshString([]byte("passphrase")), []byte{msgFailure}},
		{"unlock", 23, sshString([]byte("passphrase")), []byte{msgFailure}},
		{"extension: session-bind", 27, append(sshString([]byte("session-bind@openssh.com")), 1, 2, 3), []byte{msgFailure, msgExtensionFailure}},
		{"extension: query", 27, sshString([]byte("query")), []byte{msgFailure, msgExtensionFailure}},
		{"extension without a name", 27, nil, []byte{msgFailure, msgExtensionFailure}},
		// The library answers the SSH 1 requests itself: no keys, and a
		// "removed" that removes nothing (checked below).
		{"SSH 1: list RSA keys", 1, nil, []byte{2}},
		{"SSH 1: remove all keys", 9, nil, []byte{msgSuccess, msgFailure}},
		{"SSH 1: add a key", 7, []byte("junk"), []byte{msgFailure}},
		{"SSH 1: RSA challenge", 3, []byte("junk"), []byte{msgFailure}},
		{"a reply sent as a request (success)", msgSuccess, nil, []byte{msgFailure}},
		{"a reply sent as a request (identities)", msgIdentitiesAnswer, nil, []byte{msgFailure}},
		{"message 0", 0, nil, []byte{msgFailure}},
		{"message 99", 99, nil, []byte{msgFailure}},
		{"message 255", 255, []byte{1, 2, 3}, []byte{msgFailure}},
	} {
		t.Run(c.name, func(t *testing.T) {
			conn := dialAgent(t, sock)
			if _, err := conn.Write(frame(append([]byte{c.msg}, c.payload...))); err != nil {
				t.Fatal(err)
			}
			got := reply(t, conn)
			if !bytes.Contains(c.want, got[:1]) {
				t.Fatalf("reply type %d, want one of %v", got[0], c.want)
			}
			if got[0] == 2 && !bytes.Equal(got, []byte{2, 0, 0, 0, 0}) {
				t.Fatalf("SSH 1 keys listed: %x", got)
			}
			// The connection still serves, and the keys are as they were.
			client := agent.NewClient(conn)
			listed, err := client.List()
			if err != nil || len(listed) != len(ks) {
				t.Fatalf("after the request: %d keys, %v", len(listed), err)
			}
			for _, l := range listed {
				if bytes.Equal(l.Blob, extraPub.Marshal()) {
					t.Fatal("the added key is listed")
				}
			}
			sig, err := client.Sign(pub0, []byte("still signs"))
			if err != nil || pub0.Verify([]byte("still signs"), sig) != nil {
				t.Fatalf("after the request, signing: %v", err)
			}
		})
	}
	// In the proxy's own process too: nothing hands out signers.
	if s, err := a.Signers(); err == nil || s != nil {
		t.Fatal("Signers returned the keys")
	}
	if _, err := a.Extension("query", nil); !errors.Is(err, agent.ErrExtensionUnsupported) {
		t.Fatalf("Extension: %v", err)
	}
}

// Frames that aren't requests end the connection without an answer; the
// agent keeps serving others. A length up to the library's 16 MiB cap is
// read into memory before anything is checked (reported, not asserted).
func TestBehaviorMalformedFrames(t *testing.T) {
	ks := keys(t)
	sock := served(t, load(t, ks))
	for _, c := range []struct {
		name      string
		send      []byte
		halfClose bool
	}{
		{"a length of zero", []byte{0, 0, 0, 0}, false},
		{"a length of 4 GiB", []byte{0xff, 0xff, 0xff, 0xff}, false},
		{"a length just over 16 MiB", binary.BigEndian.AppendUint32(nil, 16<<20+1), false},
		{"an HTTP request", []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"), false},
		{"a frame cut short, then the client's end", append([]byte{0, 0, 1, 0, 11}, make([]byte, 20)...), true},
		{"half a length, then the client's end", []byte{0, 0}, true},
		{"nothing, then the client's end", nil, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			conn := dialAgent(t, sock)
			if _, err := conn.Write(c.send); err != nil {
				t.Fatal(err)
			}
			if c.halfClose {
				conn.(*net.UnixConn).CloseWrite()
			}
			got, err := io.ReadAll(conn)
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				t.Fatal("the agent kept the connection open")
			}
			if len(got) != 0 {
				t.Fatalf("answered %x", got)
			}
		})
	}
	// A megabyte to sign is an ordinary request.
	conn := dialAgent(t, sock)
	client := agent.NewClient(conn)
	pub0, _ := ssh.NewPublicKey(ks[0].priv.Public())
	big := bytes.Repeat([]byte{7}, 1<<20)
	sig, err := client.Sign(pub0, big)
	if err != nil || pub0.Verify(big, sig) != nil {
		t.Fatalf("signing a megabyte: %v", err)
	}
	if listed, err := client.List(); err != nil || len(listed) != len(ks) {
		t.Fatalf("the agent stopped serving: %v", err)
	}
}

// The socket is a file anyone in the sandbox may connect to; whatever else
// sits at its path is neither followed nor removed.
func TestBehaviorListen(t *testing.T) {
	dir, err := os.MkdirTemp("", "sa")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "agent.sock")
	ln, err := Listen(sock)
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(sock); err != nil || fi.Mode()&os.ModeSocket == 0 || fi.Mode().Perm() != 0o666 {
		t.Fatalf("socket mode %v %v", fi.Mode(), err)
	}
	ln.Close()

	target := filepath.Join(dir, "target")
	os.WriteFile(target, []byte("keep"), 0o600)
	for name, prepare := range map[string]func(path string) error{
		"a symlink to a file": func(path string) error { return os.Symlink(target, path) },
		"a directory":         func(path string) error { return os.Mkdir(path, 0o700) },
		"a missing directory": func(path string) error { return nil },
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(dir, "s-"+name[2:4]+name[len(name)-3:])
			if name == "a missing directory" {
				path = filepath.Join(dir, "absent", "agent.sock")
			}
			if err := prepare(path); err != nil {
				t.Fatal(err)
			}
			if ln, err := Listen(path); err == nil {
				ln.Close()
				t.Fatal("listening")
			}
			if b, _ := os.ReadFile(target); string(b) != "keep" {
				t.Fatal("the symlink's target was changed")
			}
		})
	}
}

// A key file that can't be used stops the proxy with an error that names
// the file and holds nothing of its contents.
func TestBehaviorKeyFileErrors(t *testing.T) {
	ks := keys(t)
	pub0, _ := ssh.NewPublicKey(ks[0].priv.Public())
	for name, content := range map[string][]byte{
		"empty":            nil,
		"a public key":     ssh.MarshalAuthorizedKey(pub0),
		"a truncated key":  ks[0].pem[:len(ks[0].pem)/2],
		"text":             []byte("not a key at all, but SENSITIVE-" + string(ks[0].pem[40:60])),
		"two keys in one":  append(bytes.Clone(ks[0].pem), ks[1].pem...)[:len(ks[0].pem)-30],
		"a PEM of garbage": []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n"),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := New([]File{{Name: ks[1].name, PEM: ks[1].pem}, {Name: "broken_key", PEM: content}})
			if err == nil {
				t.Fatal("loaded")
			}
			if !bytes.Contains([]byte(err.Error()), []byte("broken_key")) {
				t.Errorf("the error doesn't name the file: %v", err)
			}
			if len(content) > 30 && bytes.Contains([]byte(err.Error()), content[20:30]) {
				t.Errorf("the error holds file contents: %v", err)
			}
		})
	}
	// No keys at all: an agent with nothing to list.
	a, err := New(nil)
	if err != nil {
		t.Fatal(err)
	}
	if l, err := a.List(); err != nil || len(l) != 0 {
		t.Fatalf("%d keys, %v", len(l), err)
	}
}
