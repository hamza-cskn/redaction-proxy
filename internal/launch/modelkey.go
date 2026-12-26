package launch

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"

	"redactproxy/internal/vendor"
)

// The model's key comes from the environment. Where none is there, the
// launcher asks for it, once, at a terminal, and keeps it in the computer's
// keychain if the user says so: never in a file of its own, never on screen
// or in a log. From here on it goes the way of one from the environment: to
// the proxy alone, and the sandbox gets a marker for it.

// modelKeyAccount is its item in the keychain: NAME=key, with the name of
// the variable it would be in (vendor.Vendor.Env).
const modelKeyAccount = "model-key"

// Vault is a keychain: a keystore that is no plain file, and forgets.
type Vault interface {
	Keystore
	Delete(account string) error
}

// HostVault is this computer's keychain; nil where there is none. dir is the
// directory in the user's home that holds each project's state.
func HostVault(m Machine, run Runner, dir string) Vault {
	switch m.OS {
	case "darwin":
		return MacKeychain{Run: run}
	case "linux":
		if _, err := exec.LookPath("secret-tool"); err == nil {
			return SecretTool{Run: run}
		}
		if m.WSL != "" {
			k := &WindowsVault{Run: run, Dir: dir}
			_, noShell := exec.LookPath(powershell)
			// One that was kept while powershell.exe was found is still told
			// of, and forgotten.
			if _, err := os.Stat(k.file(modelKeyAccount)); err == nil || noShell == nil {
				return k
			}
		}
	}
	return nil
}

// Delete takes an item out of the login keychain.
func (k MacKeychain) Delete(account string) error {
	out, err := k.Run(context.Background(), nil, nil, "security", "delete-generic-password", "-s", keystoreService, "-a", account)
	if err != nil && !strings.Contains(string(out), "could not be found") {
		return fmt.Errorf("the keychain doesn't give it up: %v", err)
	}
	return nil
}

// Delete takes an item out of the secret service.
func (k SecretTool) Delete(account string) error {
	out, err := k.Run(context.Background(), nil, nil, "secret-tool", "clear", "service", keystoreService, "account", account)
	if err != nil {
		return fmt.Errorf("the keychain doesn't give it up: %v: %s", err, clean(strings.TrimSpace(string(out))))
	}
	return nil
}

// makers are whose keys the vendor face takes, in plain words, where one gets
// a key, and how the keys begin that can be nobody else's.
var makers = []struct {
	env, name, from string
	begins          []string
}{
	{"CLAUDE_CODE_OAUTH_TOKEN", "a Claude subscription", "type in another window: claude setup-token", []string{"sk-ant-oat"}},
	{"ANTHROPIC_API_KEY", "Anthropic", "platform.claude.com, under \"API keys\"", []string{"sk-ant-"}},
	{"OPENAI_API_KEY", "OpenAI", "platform.openai.com/api-keys", []string{"sk-proj-", "sk-svcacct-", "sk-admin-"}},
	{"GEMINI_API_KEY", "Google", "aistudio.google.com/apikey", []string{"AIza"}},
	{"DEEPSEEK_API_KEY", "DeepSeek", "platform.deepseek.com/api_keys", nil},
	{"XAI_API_KEY", "xAI", "console.x.ai", []string{"xai-"}},
	{"OPENROUTER_API_KEY", "OpenRouter", "openrouter.ai/keys", []string{"sk-or-"}},
}

func makerOf(env string) string {
	for _, m := range makers {
		if m.env == env {
			return m.name
		}
	}
	return env
}

// modelKeys are the variables one of which the agent needs.
func (a agent) modelKeys() []string {
	if len(a.keys) > 0 {
		return a.keys
	}
	var all []string
	for _, v := range vendor.Vendors {
		all = append(all, v.Env)
	}
	return all
}

// keptModelKey is the key in the keychain, and the variable it stands for;
// none: "". The error is why one that may be there can't be had.
func (d Deps) keptModelKey() (env, key string, err error) {
	if d.Vault == nil {
		return "", "", nil
	}
	v, err := d.Vault.Get(modelKeyAccount)
	if errors.Is(err, ErrNotFound) {
		return "", "", nil
	}
	if err != nil {
		return "", "", err
	}
	env, key, _ = strings.Cut(v, "=")
	if key == "" || !slices.ContainsFunc(vendor.Vendors, func(v vendor.Vendor) bool { return v.Env == env }) {
		return "", "", nil
	}
	return env, key, nil
}

// hasModelKey reports whether the environment has one of the variables.
func (d Deps) hasModelKey(names []string) bool {
	return slices.ContainsFunc(names, func(n string) bool { return strings.TrimSpace(d.Getenv(n)) != "" })
}

// withModelKey puts the kept key where the environment has none of its
// maker, and asks for one if the agent would start without any.
func (d *Deps) withModelKey(ctx context.Context, a agent) error {
	add := func(env, key string) {
		was := d.Getenv
		d.Getenv = func(name string) string {
			if v := was(name); strings.TrimSpace(v) != "" || name != env {
				return v
			}
			return key
		}
	}
	names := a.modelKeys()
	env, key, unread := d.keptModelKey()
	if env != "" {
		add(env, key)
	}
	if d.hasModelKey(names) {
		return nil
	}
	if unread != nil {
		fmt.Fprintf(d.Log, "The model key that is kept can't be read now (%s). It stays where it is.\n", clean(unread.Error()))
	}
	if d.Secret == nil {
		return nil
	}
	fmt.Fprintf(d.Log, "%s needs a key for its model, from one of these. This is where you get one:\n", a.name)
	for _, m := range makers {
		if slices.Contains(names, m.env) {
			fmt.Fprintf(d.Log, "  %-21s  %s\n", m.name, m.from)
		}
	}
	fmt.Fprint(d.Log, "Paste it and press Enter. It is not shown, and the sandbox never gets it, only a stand-in.\n")
	for tries := 0; ; tries++ {
		typed, err := d.Secret(ctx, "Key: ")
		if err != nil {
			return err
		}
		if typed == "" || tries == 3 {
			return &Trouble{Cause: "there is no key, and no model answers without one", Fix: "get one where the list above says, then start again"}
		}
		var why string
		if env, key, why = d.readModelKey(ctx, typed, names); why == "" {
			break
		}
		fmt.Fprintf(d.Log, "%s. Once more, or Enter alone to stop.\n", why)
	}
	add(env, key)
	d.keepModelKey(ctx, env, key, unread != nil)
	return nil
}

// readModelKey takes a key as people paste it: alone, in quotes, or as the
// line for a shell. why says what is wrong with it, never what it is.
func (d Deps) readModelKey(ctx context.Context, typed string, names []string) (env, key, why string) {
	key = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(typed), "export "))
	if name, v, ok := strings.Cut(key, "="); ok && makerOf(name) != name {
		env, key = name, v
	}
	key = strings.Trim(strings.TrimSpace(key), `"'`)
	if len(key) < 16 || strings.ContainsFunc(key, func(c rune) bool { return c <= ' ' || c > '~' || strings.ContainsRune(`"'\`, c) }) {
		return "", "", "That doesn't look like a key: one word of letters and digits, without spaces"
	}
	if env == "" {
		env = d.whose(ctx, key, names)
	}
	switch {
	case env == "":
		return "", "", "Then I can't tell whom to send it to"
	case !slices.Contains(names, env):
		return "", "", "That is a key of " + makerOf(env) + ", which can't be used here"
	}
	return env, key, ""
}

// whose tells the maker of a key by its first letters, or asks.
func (d Deps) whose(ctx context.Context, key string, names []string) string {
	for _, m := range makers { // a subscription's token begins as Anthropic's keys do, and stands first
		if slices.ContainsFunc(m.begins, func(b string) bool { return strings.HasPrefix(key, b) }) {
			return m.env
		}
	}
	if d.Line == nil {
		return ""
	}
	q, all := "Whose key is it?", []string{}
	for _, m := range makers {
		if slices.Contains(names, m.env) {
			all = append(all, m.env)
			q += fmt.Sprintf(" %d %s", len(all), m.name)
		}
	}
	if n, err := strconv.Atoi(d.Line(ctx, q+". Type the number: ")); err == nil && 0 < n && n <= len(all) {
		return all[n-1]
	}
	return ""
}

// keepModelKey offers to keep a key that was typed; replaces: where one is
// that couldn't be read.
func (d Deps) keepModelKey(ctx context.Context, env, key string, replaces bool) {
	export := "To be spared this next time, type before you start: export " + env + "=... with your key in place of the dots."
	if d.Vault == nil {
		hint := ""
		if m := d.machine(); m.WSL != "" {
			hint = " Windows could keep it, but " + powershell + " isn't found from this Linux."
		} else if m.OS == "linux" {
			hint = " On a Linux desktop, secret-tool gives it one (sudo apt-get install libsecret-tools)."
		}
		fmt.Fprintf(d.Log, "The key of %s is used now and not kept: this computer has no keychain for it.%s\n%s\n", makerOf(env), hint, export)
		return
	}
	where, instead := "in this computer's keychain", ""
	if _, ok := d.Vault.(*WindowsVault); ok {
		where = "on this computer, locked for your Windows account"
	}
	if replaces {
		instead = ", in place of the one that can't be read"
	}
	if d.Fine == nil || !d.Fine(ctx, "Keep the key of "+makerOf(env)+" "+where+instead+", so that it isn't asked for again?") {
		fmt.Fprintf(d.Log, "It is used now and not kept. %s\n", export)
		return
	}
	if err := d.Vault.Set(modelKeyAccount, env+"="+key); err != nil {
		// The error may hold what the tool said, never the key: it goes in
		// on standard input.
		fmt.Fprintf(d.Log, "The keychain didn't take it, so it is not kept (%s). %s\n", clean(err.Error()), export)
		return
	}
	fmt.Fprintln(d.Log, "Kept. To take it out again: redactproxy key forget")
}

// ForgetModelKey takes the kept key out of the keychain, and reports whether
// there was one.
func ForgetModelKey(v Vault) (bool, error) {
	if v == nil {
		return false, nil
	}
	if _, err := v.Get(modelKeyAccount); errors.Is(err, ErrNotFound) {
		return false, nil
	}
	if err := v.Delete(modelKeyAccount); err != nil {
		return false, err
	}
	if _, err := v.Get(modelKeyAccount); !errors.Is(err, ErrNotFound) {
		return false, errors.New("the keychain still has it")
	}
	return true, nil
}
