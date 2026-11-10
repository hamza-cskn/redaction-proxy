package launch

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// Keychain holds the launcher's secrets on the host (§4.1).
type Keychain interface {
	Get(account string) (string, error)
	Set(account, value string) error
}

// ErrNotFound: the keychain has no such item.
var ErrNotFound = errors.New("launch: not in the keychain")

// MacKeychain is the macOS login keychain, through the security tool.
// Items are generic passwords of service "redactproxy".
type MacKeychain struct {
	Run Runner
}

const keychainService = "redactproxy"

func (k MacKeychain) Get(account string) (string, error) {
	out, err := k.Run(context.Background(), nil, nil, "security", "find-generic-password", "-s", keychainService, "-a", account, "-w")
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
	cmd := fmt.Sprintf("add-generic-password -U -s %s -a %s -w %s\n", keychainService, account, value)
	if out, err := k.Run(context.Background(), strings.NewReader(cmd), nil, "security", "-i"); err != nil {
		return fmt.Errorf("launch: keychain: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
