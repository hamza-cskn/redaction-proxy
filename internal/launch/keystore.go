package launch

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"redactproxy/internal/statedir"
)

// Keystore keeps the launcher's secrets on the host between launches: the
// store key, created on the first launch.
type Keystore interface {
	Get(account string) (string, error)
	Set(account, value string) error
}

// ErrNotFound: the keystore has no such item.
var ErrNotFound = errors.New("launch: not in the keystore")

const (
	keystoreService = "redactproxy"
	// StoreKeyAccount is the store key's item: one key for all of the
	// user's projects.
	StoreKeyAccount = statedir.KeyFile
)

// MacKeychain is the macOS login keychain, through the security tool.
// Items are generic passwords of service "redactproxy".
type MacKeychain struct {
	Run Runner
}

func (k MacKeychain) Get(account string) (string, error) {
	out, err := k.Run(context.Background(), nil, nil, "security", "find-generic-password", "-s", keystoreService, "-a", account, "-w")
	if err != nil {
		if strings.Contains(string(out), "could not be found") {
			return "", ErrNotFound
		}
		return "", fmt.Errorf("launch: keychain: %v", err) // the output may hold the value
	}
	return strings.TrimRight(string(out), "\n"), nil
}

// Set stores the value through the tool's interactive mode, so it never
// appears on a command line other processes can read.
func (k MacKeychain) Set(account, value string) error {
	if value == "" || strings.ContainsAny(value, " \t\n\"'\\") {
		return errors.New("launch: keychain values must be single words")
	}
	cmd := fmt.Sprintf("add-generic-password -U -s %s -a %s -w %s\n", keystoreService, account, value)
	if out, err := k.Run(context.Background(), strings.NewReader(cmd), nil, "security", "-i"); err != nil {
		return fmt.Errorf("launch: keychain: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// SecretTool is the Linux desktop's secret service (GNOME Keyring,
// KWallet), through libsecret's secret-tool. The value goes in on standard
// input, never on a command line.
type SecretTool struct {
	Run Runner
}

func (k SecretTool) Get(account string) (string, error) {
	out, err := k.Run(context.Background(), nil, nil, "secret-tool", "lookup", "service", keystoreService, "account", account)
	if err != nil {
		// The tool exits 1 without a word for an item it doesn't have.
		if strings.TrimSpace(string(out)) == "" {
			return "", ErrNotFound
		}
		return "", fmt.Errorf("launch: secret-tool: %v", err) // the output may hold the value
	}
	return strings.TrimRight(string(out), "\n"), nil
}

func (k SecretTool) Set(account, value string) error {
	out, err := k.Run(context.Background(), strings.NewReader(value), nil, "secret-tool", "store", "--label", "redactproxy "+account,
		"service", keystoreService, "account", account)
	if err != nil {
		return fmt.Errorf("launch: secret-tool: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// KeyFile keeps each item in a file of Dir that only the user reads: where
// there is no keychain.
type KeyFile struct {
	Dir string
}

func (k KeyFile) Get(account string) (string, error) {
	b, err := os.ReadFile(filepath.Join(k.Dir, account))
	if errors.Is(err, os.ErrNotExist) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if len(b) == 0 {
		return "", ErrNotFound
	}
	return strings.TrimSpace(string(b)), nil
}

// Set never replaces an item: a key that is there opens stores.
func (k KeyFile) Set(account, value string) error {
	file := filepath.Join(k.Dir, account)
	if fi, err := os.Stat(file); err == nil && fi.Size() == 0 {
		os.Remove(file) // no key: what a full disk left of one
	}
	return statedir.WriteNew(file, []byte(value+"\n"), 0o600)
}

// orFile is a keystore with a key file behind it: what First can't give
// or take, the file does (a Linux host whose secret service isn't
// running).
type orFile struct {
	First Keystore
	File  KeyFile
}

func (k orFile) Get(account string) (string, error) {
	if v, err := k.First.Get(account); err == nil {
		return v, nil
	}
	return k.File.Get(account)
}

// Set gives First the item only when First says it has none: a keyring
// that didn't answer may hold the key, and storing would replace it.
func (k orFile) Set(account, value string) error {
	if _, err := k.First.Get(account); errors.Is(err, ErrNotFound) && k.First.Set(account, value) == nil {
		return nil
	}
	return k.File.Set(account, value)
}

// HostKeystore is the host's keystore: the login keychain on macOS, the
// secret service on Linux where secret-tool is installed, and otherwise
// (or when the secret service doesn't answer) a key file in dir.
func HostKeystore(goos string, run Runner, dir string) Keystore {
	file := KeyFile{Dir: dir}
	switch goos {
	case "darwin":
		return MacKeychain{Run: run}
	case "linux":
		if _, err := exec.LookPath("secret-tool"); err == nil {
			return orFile{First: SecretTool{Run: run}, File: file}
		}
	}
	return file
}

// storeKey returns the store key: the launcher's environment has the first
// word, then the keystore, where a new key is put on the first launch.
func storeKey(getenv func(string) string, keys Keystore) ([]byte, error) {
	key, err := keptKey(getenv, keys)
	if !errors.Is(err, ErrNotFound) {
		return key, err
	}
	v := randomHex(32)
	if err := keys.Set(StoreKeyAccount, v); err != nil {
		return nil, err
	}
	return hex.DecodeString(v)
}

// ParseStoreKey reads a store key: 64 hex characters.
func ParseStoreKey(s string) ([]byte, bool) {
	key, err := hex.DecodeString(s)
	return key, err == nil && len(key) == 32
}

// keptKey is storeKey for one that must be there: ErrNotFound if there is none.
func keptKey(getenv func(string) string, keys Keystore) ([]byte, error) {
	v := strings.TrimSpace(getenv(StoreKeyEnv))
	if v != "" {
		key, ok := ParseStoreKey(v)
		if !ok {
			return nil, errors.New("launch: " + StoreKeyEnv + " must be 64 hex characters")
		}
		return key, nil
	}
	if keys == nil {
		return nil, ErrNoStoreKey
	}
	v, err := keys.Get(StoreKeyAccount)
	if err != nil {
		return nil, err
	}
	key, ok := ParseStoreKey(v)
	if !ok {
		return nil, errors.New("launch: the store key in the keystore is not 64 hex characters")
	}
	return key, nil
}
