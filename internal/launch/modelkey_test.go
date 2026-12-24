package launch

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

func (k *memKeys) Delete(a string) error { delete(k.items, a); return k.err }

// locked is a keychain that takes nothing.
type locked struct{ *memKeys }

func (locked) Set(string, string) error { return errors.New("the keyring is locked") }

// askedForKey is the question for the model's key: where one gets it stands
// before one is asked for it.
const askedForKey = `OpenCode needs a key for its model, from one of these. This is where you get one:
  a Claude subscription  type in another window: claude setup-token
  Anthropic              platform.claude.com, under "API keys"
  OpenAI                 platform.openai.com/api-keys
  Google                 aistudio.google.com/apikey
  DeepSeek               platform.deepseek.com/api_keys
  xAI                    console.x.ai
  OpenRouter             openrouter.ai/keys
Paste it and press Enter. It is not shown, and the sandbox never gets it, only a stand-in.
`

// person answers the launcher's questions in turn, and keeps them.
type person struct {
	secrets, lines []string
	fine           bool
	asked          []string
}

func (p *person) deps(d Deps) Deps {
	next := func(from *[]string) string {
		if len(*from) == 0 {
			return ""
		}
		s := (*from)[0]
		*from = (*from)[1:]
		return s
	}
	d.Secret = func(_ context.Context, q string) (string, error) {
		p.asked = append(p.asked, q)
		return next(&p.secrets), nil
	}
	d.Line = func(_ context.Context, q string) string {
		p.asked = append(p.asked, q)
		return next(&p.lines)
	}
	d.Fine = func(_ context.Context, q string) bool {
		p.asked = append(p.asked, q)
		return p.fine
	}
	return d
}

// A key is told by how it begins, however it was pasted; the launcher asks
// whose it is only when that doesn't tell, and says what is wrong with one
// that can't be right, never the key.
func TestReadsAModelKey(t *testing.T) {
	word := testkit.Entropy(40, 7)
	anthropic := "sk-ant-" + "api03-" + word
	for name, c := range map[string]struct {
		typed, line string
		names       []string
		env, key    string
		why         string
		asks        bool
	}{
		"Anthropic":            {typed: anthropic, env: "ANTHROPIC_API_KEY", key: anthropic},
		"a subscription":       {typed: "sk-ant-" + "oat01-" + word, env: "CLAUDE_CODE_OAUTH_TOKEN", key: "sk-ant-" + "oat01-" + word},
		"Google":               {typed: "AIza" + word[:35], env: "GEMINI_API_KEY", key: "AIza" + word[:35]},
		"OpenAI":               {typed: "sk-proj-" + word, env: "OPENAI_API_KEY", key: "sk-proj-" + word},
		"OpenRouter":           {typed: "sk-or-" + "v1-" + word, env: "OPENROUTER_API_KEY", key: "sk-or-" + "v1-" + word},
		"xAI":                  {typed: "xai-" + word, env: "XAI_API_KEY", key: "xai-" + word},
		"spaces around":        {typed: "  " + anthropic + " \r", env: "ANTHROPIC_API_KEY", key: anthropic},
		"quotes":               {typed: `"` + anthropic + `"`, env: "ANTHROPIC_API_KEY", key: anthropic},
		"the line for a shell": {typed: `export DEEPSEEK_API_KEY='sk-` + word + `'`, env: "DEEPSEEK_API_KEY", key: "sk-" + word},
		"a line of .env":       {typed: "OPENAI_API_KEY=sk-" + word, env: "OPENAI_API_KEY", key: "sk-" + word},
		"OpenAI or DeepSeek":   {typed: "sk-" + word, line: "5", env: "DEEPSEEK_API_KEY", key: "sk-" + word, asks: true},
		"nobody knows":         {typed: word, line: "?", why: "Then I can't tell whom to send it to", asks: true},
		"a word":               {typed: "hello", why: "That doesn't look like a key"},
		"a sentence":           {typed: "my key is " + word, why: "That doesn't look like a key"},
		"another line":         {typed: "export AWS_SECRET=" + word, line: "", why: "Then I can't tell whom to send it to", asks: true},
		"not this agent's":     {typed: "sk-proj-" + word, names: agents["claude"].keys, why: "That is a key of OpenAI, which can't be used here"},
	} {
		t.Run(name, func(t *testing.T) {
			p := &person{lines: []string{c.line}}
			names := c.names
			if names == nil {
				names = agents["opencode"].modelKeys()
			}
			env, key, why := p.deps(Deps{}).readModelKey(context.Background(), c.typed, names)
			if env != c.env || key != c.key || !strings.HasPrefix(why, c.why) || (why == "") != (c.why == "") {
				t.Errorf("%s, a key of %d letters, %q; want %s, %d, %q", env, len(key), why, c.env, len(c.key), c.why)
			}
			if (len(p.asked) > 0) != c.asks {
				t.Errorf("asked %q", p.asked)
			}
			if strings.Contains(why+strings.Join(p.asked, ""), word) {
				t.Error("it shows the key")
			}
		})
	}
}

// Without a key in the environment the launch asks once, and goes on with
// what it got: the proxy has the key, the sandbox a marker, and no file of
// the state directory or the launcher's words have it. The keychain keeps it
// if the user says so, and the next launch asks nothing.
func TestLaunchAsksForTheKey(t *testing.T) {
	key := "sk-ant-" + "api03-" + testkit.Entropy(40, 8)
	for _, keep := range []bool{true, false} {
		ws, state := t.TempDir(), filepath.Join(t.TempDir(), "state")
		vault, keys := &memKeys{}, &memKeys{}
		start := func(p *person, env map[string]string) (string, string, error) {
			docker := &fakeDocker{}
			var log strings.Builder
			var given string
			run := func(ctx context.Context, in io.Reader, extra []string, name string, args ...string) ([]byte, error) {
				if slices.Contains(args, "up") {
					given = strings.Join(extra, "\n")
				}
				return docker.run(ctx, in, extra, name, args...)
			}
			_, err := Launch(context.Background(), Config{Workspace: ws, StateDir: state, ProxyImage: "proxy:t", SandboxBase: "base:t"},
				p.deps(Deps{Run: run, Log: &log, Getenv: func(k string) string { return env[k] }, Keys: keys, Vault: vault, Machine: ubuntu}))
			return log.String(), given, err
		}
		p := &person{secrets: []string{"hello", key}, fine: keep}
		log, given, err := start(p, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(given, `"anthropic":"`+key+`"`) || strings.Contains(log, key) || !strings.Contains(log, askedForKey) || strings.Contains(log, "no LLM vendor key") {
			t.Errorf("the proxy got a key: %v; said:\n%s", strings.Contains(given, key), log)
		}
		grepState(t, state, key)
		if len(p.asked) != 3 || !strings.HasPrefix(p.asked[2], "Keep the key of Anthropic in this computer's keychain") {
			t.Errorf("asked %q", p.asked)
		}
		if got := vault.items[modelKeyAccount]; (got == "ANTHROPIC_API_KEY="+key) != keep || (got == "") == keep {
			t.Errorf("keep %v, the keychain has %d letters", keep, len(got))
		}
		if strings.Contains(log, "redactproxy key forget") != keep || strings.Contains(log, "export ANTHROPIC_API_KEY=...") == keep {
			t.Errorf("keep %v said:\n%s", keep, log)
		}
		if !keep {
			continue
		}
		p = &person{}
		if _, given, err := start(p, nil); err != nil || len(p.asked) > 0 || !strings.Contains(given, key) {
			t.Errorf("the next start: %v, asked %q", err, p.asked)
		}
		// One in the environment comes first; the kept one of another maker
		// is there beside it.
		other := "sk-ant-" + "api03-" + testkit.Entropy(40, 9)
		if _, given, _ := start(p, map[string]string{"ANTHROPIC_API_KEY": other}); strings.Contains(given, key) || !strings.Contains(given, other) {
			t.Error("the kept key was used in place of the environment's")
		}
		if _, given, _ := start(p, map[string]string{"XAI_API_KEY": other}); !strings.Contains(given, key) || !strings.Contains(given, other) {
			t.Error("a key of another maker hides the kept one")
		}
		if was, err := ForgetModelKey(vault); !was || err != nil || vault.items[modelKeyAccount] != "" {
			t.Errorf("forget: %v, %v", was, err)
		}
		if was, err := ForgetModelKey(vault); was || err != nil {
			t.Errorf("forget again: %v, %v", was, err)
		}
	}
}

// Nothing typed ends the launch with what to do; a computer without a
// keychain keeps nothing and says how to have the key there next time.
func TestLaunchWithoutAKey(t *testing.T) {
	key := "sk-ant-" + "api03-" + testkit.Entropy(40, 8)
	start := func(p *person, d Deps) (string, error) {
		var log strings.Builder
		d.Run, d.Log, d.Getenv, d.Keys, d.Machine = (&fakeDocker{}).run, &log, func(string) string { return "" }, &memKeys{}, ubuntu
		_, err := Launch(context.Background(), Config{Workspace: t.TempDir(), StateDir: t.TempDir(), ProxyImage: "proxy:t", SandboxBase: "base:t"}, p.deps(d))
		return log.String(), err
	}
	for _, typed := range [][]string{nil, {"a", "b", "c", "d", "e"}} {
		p := &person{secrets: typed}
		if _, err := start(p, Deps{}); err == nil || !strings.HasPrefix(err.Error(), "there is no key, and no model answers without one\n  fix: get one") || len(p.asked) > 4 {
			t.Errorf("typed %q: %v, asked %d times", typed, err, len(p.asked))
		}
	}
	log, err := start(&person{secrets: []string{key}, fine: true}, Deps{})
	if err != nil || !strings.Contains(log, "not kept: this computer has no keychain for it. On a Linux desktop, secret-tool") || !strings.Contains(log, "export ANTHROPIC_API_KEY=...") || strings.Contains(log, key) {
		t.Errorf("no keychain: %v\n%s", err, log)
	}
	log, err = start(&person{secrets: []string{key}, fine: true}, Deps{Vault: locked{&memKeys{err: errors.New("no")}}})
	if err != nil || !strings.Contains(log, "The keychain didn't take it, so it is not kept (the keyring is locked). To be spared this") || strings.Contains(log, key) {
		t.Errorf("a keychain that is locked: %v\n%s", err, log)
	}
	// Keeping it takes a yes: with nobody to give one it is not kept.
	vault := &memKeys{}
	Deps{Log: io.Discard, Vault: vault, Machine: ubuntu}.keepModelKey(context.Background(), "ANTHROPIC_API_KEY", key, false)
	if len(vault.items) > 0 {
		t.Error("the key was kept, and nobody was asked")
	}
}

// The computer's keychains: the key goes in on standard input, never on a
// command line, and out again when it is forgotten. A file is none.
func TestVaults(t *testing.T) {
	dir := t.TempDir()
	const store = `f="$VAULT/item"
case "$1" in
store|-i) cat > "$f"; echo "$*" >> "$VAULT/ran" ;;
lookup|find-generic-password) [ -e "$f" ] || { [ "$1" = lookup ] || echo "The specified item could not be found in the keychain." >&2; exit 1; }
	sed 's/.* -w //' "$f" ;;
clear|delete-generic-password) rm "$f" ;;
esac`
	for _, name := range []string{"secret-tool", "security"} {
		os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+store+"\n"), 0o755)
	}
	t.Setenv("VAULT", dir)
	if v := HostVault(ubuntu, Exec, dir); v != nil && !onPath("secret-tool") {
		t.Error("a keychain without secret-tool")
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	for _, m := range []Machine{ubuntu, mac, wsl} { // in WSL secret-tool goes first, where somebody has it
		goos := m.OS
		v := HostVault(m, Exec, dir)
		if v == nil {
			t.Fatalf("%s has no keychain", goos)
		}
		key := "xai-" + testkit.Entropy(40, 10)
		if err := v.Set(modelKeyAccount, "XAI_API_KEY="+key); err != nil {
			t.Fatal(err)
		}
		if env, got, _ := (Deps{Vault: v}).keptModelKey(); env != "XAI_API_KEY" || got != key {
			t.Errorf("%s: it has a key of %q with %d letters", goos, env, len(got))
		}
		if was, err := ForgetModelKey(v); !was || err != nil {
			t.Errorf("%s: forget: %v, %v", goos, was, err)
		}
		if env, _, _ := (Deps{Vault: v}).keptModelKey(); env != "" {
			t.Errorf("%s still has it", goos)
		}
		if ran, _ := os.ReadFile(dir + "/ran"); strings.Contains(string(ran), key) {
			t.Errorf("%s: the key was on a command line", goos)
		}
	}
	if v := HostVault(Machine{OS: "freebsd"}, Exec, dir); v != nil {
		t.Errorf("another system has %T", v)
	}
}

func onPath(name string) bool { _, err := exec.LookPath(name); return err == nil }
