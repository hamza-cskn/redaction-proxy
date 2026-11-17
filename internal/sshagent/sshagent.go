// Package sshagent is the ssh-agent socket (design §3.3, D-38): the proxy
// holds the SSH keys, and the sandbox can list them and have data signed but
// can't read, add, remove or lock them. The protocol comes from
// golang.org/x/crypto/ssh/agent (D-87).
package sshagent

import (
	"errors"
	"fmt"
	"net"
	"os"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// File is a private key file: its name, for the proxy's errors only, and
// its contents.
type File struct {
	Name string
	PEM  []byte
}

var errReadOnly = errors.New("sshagent: the proxy's agent is read-only")

// Agent signs with keys the sandbox never sees. It implements
// agent.ExtendedAgent.
type Agent struct {
	keyring agent.ExtendedAgent
}

// New loads the keys. An encrypted key can't be used: the proxy has no way
// to ask for its passphrase. The sandbox sees key i's comment as ssh_key_i,
// never its file's name.
func New(files []File) (*Agent, error) {
	kr := agent.NewKeyring().(agent.ExtendedAgent)
	for i, f := range files {
		k, err := ssh.ParseRawPrivateKey(f.PEM)
		if err != nil {
			var missing *ssh.PassphraseMissingError
			if errors.As(err, &missing) {
				return nil, fmt.Errorf("sshagent: %s is encrypted; the proxy needs an unencrypted copy", f.Name)
			}
			return nil, fmt.Errorf("sshagent: %s is not a private key", f.Name)
		}
		if err := kr.Add(agent.AddedKey{PrivateKey: k, Comment: fmt.Sprintf("ssh_key_%d", i+1)}); err != nil {
			return nil, fmt.Errorf("sshagent: %s: %v", f.Name, err)
		}
	}
	return &Agent{keyring: kr}, nil
}

func (a *Agent) List() ([]*agent.Key, error) { return a.keyring.List() }

func (a *Agent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return a.keyring.Sign(key, data)
}

func (a *Agent) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	return a.keyring.SignWithFlags(key, data, flags)
}

func (a *Agent) Add(agent.AddedKey) error       { return errReadOnly }
func (a *Agent) Remove(ssh.PublicKey) error     { return errReadOnly }
func (a *Agent) RemoveAll() error               { return errReadOnly }
func (a *Agent) Lock([]byte) error              { return errReadOnly }
func (a *Agent) Unlock([]byte) error            { return errReadOnly }
func (a *Agent) Signers() ([]ssh.Signer, error) { return nil, errReadOnly }
func (a *Agent) Extension(string, []byte) ([]byte, error) {
	return nil, agent.ErrExtensionUnsupported
}

// Listen creates the socket file at path, replacing a stale one. It is a
// file, never an abstract socket: those belong to the network namespace,
// which the sandbox shares (D-68). Anyone who can reach the file may use it;
// under compose the sandbox and the proxy run as the same user.
func Listen(path string) (net.Listener, error) {
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSocket != 0 {
		if err := os.Remove(path); err != nil {
			// A socket an earlier proxy left as root, in a directory this
			// user can't change.
			return nil, fmt.Errorf("sshagent: the old socket can't be replaced (%v); remove the sandbox's ssh-agent volume: docker volume rm <project>_ssh-agent", err)
		}
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o666); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

// Serve answers agent requests on ln until it is closed.
func (a *Agent) Serve(ln net.Listener) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go func() {
			defer c.Close()
			agent.ServeAgent(a, c)
		}()
	}
}
