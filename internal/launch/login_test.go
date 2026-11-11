package launch

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

// fakeTerminal is the user at the terminal: the commands run on it, and
// what the user pastes.
type fakeTerminal struct {
	calls   []string
	prompts []string
	paste   string
	runErr  error
}

func (f *fakeTerminal) terminal() Terminal {
	return Terminal{
		Run: func(_ context.Context, name string, args ...string) error {
			f.calls = append(f.calls, name+" "+strings.Join(args, " "))
			return f.runErr
		},
		Secret: func(prompt string) (string, error) {
			f.prompts = append(f.prompts, prompt)
			return f.paste, nil
		},
	}
}

// The login is Claude Code's own token setup, run on the user's terminal in
// a container of the agent's base image. The token goes to the keychain and
// nowhere else.
func TestLogin(t *testing.T) {
	token := "sk-ant-oat01-" + testkit.Entropy(80, 31)
	term := &fakeTerminal{paste: "  " + token + "\n"}
	keys := &memKeychain{items: map[string]string{}}
	var out bytes.Buffer
	if err := Login(context.Background(), "redactproxy-agent-base:latest", keys, term.terminal(), &out); err != nil {
		t.Fatal(err)
	}
	if len(term.calls) != 1 || term.calls[0] != "docker run --rm -it redactproxy-agent-base:latest claude setup-token" {
		t.Fatalf("commands: %q", term.calls)
	}
	if keys.items[OAuthAccount] != token || keys.sets != 1 {
		t.Fatalf("keychain: %d sets", keys.sets)
	}
	testkit.AssertNoLeak(t, out.String()+strings.Join(term.prompts, ""), "login output", token)
}

func TestLoginRejects(t *testing.T) {
	for name, paste := range map[string]string{
		"nothing":    "\n",
		"an API key": "sk-ant-api03-" + testkit.Entropy(80, 32),
		"two words":  "sk-ant-oat01-" + testkit.Entropy(40, 33) + " " + testkit.Entropy(40, 34),
		"other text": "Paste code here if prompted",
		"too short":  "sk-ant-oat01-abc",
	} {
		term := &fakeTerminal{paste: paste}
		keys := &memKeychain{items: map[string]string{}}
		var out bytes.Buffer
		err := Login(context.Background(), "base", keys, term.terminal(), &out)
		if err == nil || keys.sets != 0 {
			t.Errorf("%s: err %v, %d keychain sets", name, err, keys.sets)
		}
		if p := strings.TrimSpace(paste); len(p) > 20 && (strings.Contains(out.String(), p) || (err != nil && strings.Contains(err.Error(), p))) {
			t.Errorf("%s: the pasted text is shown back", name)
		}
	}
	// The token setup failed or was cancelled: nothing is asked or saved.
	term := &fakeTerminal{runErr: errors.New("exit status 130"), paste: "sk-ant-oat01-" + testkit.Entropy(80, 35)}
	keys := &memKeychain{items: map[string]string{}}
	if err := Login(context.Background(), "base", keys, term.terminal(), &bytes.Buffer{}); err == nil || len(term.prompts) != 0 || keys.sets != 0 {
		t.Fatalf("after a failed setup: err %v, prompts %q, %d sets", err, term.prompts, keys.sets)
	}
}
