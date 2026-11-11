package launch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// Terminal is the user's terminal during the login.
type Terminal struct {
	Run    func(ctx context.Context, name string, args ...string) error // a command, on the terminal
	Secret func(prompt string) (string, error)                          // a line the user types or pastes, not echoed
}

// A subscription's token, as far as its form tells: Anthropic's prefix, and
// not the one of API keys.
var oauthTokenRE = regexp.MustCompile(`^sk-ant-[A-Za-z0-9_-]{20,}$`)

// Login gives the sandbox a login of its own to the user's Claude
// subscription. It runs Claude Code's token setup ("claude setup-token", a
// one-year token) on the user's terminal, in a container of the agent's
// base image, and keeps the token the user pastes in the keychain. Claude
// Code's own login on the host is not read or changed.
func Login(ctx context.Context, agentBase string, k Keychain, term Terminal, log io.Writer) error {
	fmt.Fprintln(log, "Logging the sandbox in to your Claude subscription. This login is the sandbox's own;")
	fmt.Fprintln(log, "Claude Code's login on this machine stays as it is.")
	if err := term.Run(ctx, "docker", "run", "--rm", "-it", agentBase, "claude", "setup-token"); err != nil {
		return fmt.Errorf("launch: claude setup-token: %w", err)
	}
	token, err := term.Secret("Paste the token shown above (it is not displayed): ")
	if err != nil {
		return err
	}
	token = strings.TrimSpace(token)
	if !oauthTokenRE.MatchString(token) || strings.HasPrefix(token, "sk-ant-api") {
		return errors.New("launch: that is not a subscription token (one word starting with sk-ant-); nothing was saved")
	}
	if err := k.Set(OAuthAccount, token); err != nil {
		return err
	}
	fmt.Fprintln(log, "Saved in the keychain (service redactproxy).")
	return nil
}
