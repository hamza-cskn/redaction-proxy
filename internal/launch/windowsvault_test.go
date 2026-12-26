package launch

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/testkit"
)

// inWindows puts a powershell.exe on a PATH of its own that locks what comes
// in by writing it backwards in base64, and gives its directory. It notes its
// command lines in "ran". What it does otherwise is in how.
func inWindows(t *testing.T, how string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in is a shell's")
	}
	bin := t.TempDir()
	script := `#!/bin/sh
PATH=/usr/bin:/bin
echo "$*" >> '` + bin + `/ran'
` + how + `
echo "wsl: a warning of its own" >&2
case $* in
*::Protect\(*) printf 'redactproxy:'; rev | base64 | tr -d '\n' ;;
*::Unprotect\(*) printf 'redactproxy:'; base64 -d | rev ;;
esac
`
	if err := os.WriteFile(filepath.Join(bin, powershell), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	return bin
}

// asks starts a launch in WSL whose home is home, as the person p, and
// returns what it said and whether the proxy got key.
func asks(t *testing.T, home, key string, p *person) (log string, got bool) {
	t.Helper()
	var said strings.Builder
	docker := &fakeDocker{}
	run := func(ctx context.Context, in io.Reader, extra []string, name string, args ...string) ([]byte, error) {
		if name == powershell {
			return Exec(ctx, in, extra, name, args...)
		}
		got = got || strings.Contains(strings.Join(extra, "\n"), key)
		return docker.run(ctx, in, extra, name, args...)
	}
	_, err := Launch(context.Background(), Config{Workspace: t.TempDir(), StateDir: filepath.Join(t.TempDir(), "s"), ProxyImage: "proxy:t", SandboxBase: "base:t"},
		p.deps(Deps{Run: run, Log: &said, Getenv: func(string) string { return "" }, Keys: &memKeys{}, Vault: HostVault(wsl, run, home), Machine: wsl}))
	if err != nil {
		t.Fatalf("%v\n%s", err, said.String())
	}
	return said.String(), got
}

func TestWindowsVault(t *testing.T) {
	bin, home := inWindows(t, ""), filepath.Join(t.TempDir(), "state")
	key := "sk-ant-" + "api03-" + testkit.Entropy(40, 21)
	file := filepath.Join(home, "model-key.dpapi")

	// Kept only after a yes.
	p := &person{secrets: []string{key}}
	if log, got := asks(t, home, key, p); !got || !strings.Contains(log, "used now and not kept") {
		t.Errorf("the proxy got it: %v\n%s", got, log)
	}
	if _, err := os.Stat(home); err == nil {
		t.Error("something was written without a yes")
	}
	p = &person{secrets: []string{key}, fine: true}
	log, _ := asks(t, home, key, p)
	if len(p.asked) != 2 || p.asked[1] != "Keep the key of Anthropic on this computer, locked for your Windows account, so that it isn't asked for again?" || strings.Contains(log, key) || !strings.Contains(log, "Kept.") {
		t.Errorf("asked %q\n%s", p.asked, log)
	}
	fi, err := os.Stat(file)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", fi, err)
	}
	grepState(t, home, key)

	// The next start asks nothing.
	p = &person{}
	if log, got := asks(t, home, key, p); !got || len(p.asked) > 0 {
		t.Errorf("the next start got it: %v, asked %q\n%s", got, p.asked, log)
	}
	if ran, _ := os.ReadFile(bin + "/ran"); len(ran) == 0 || strings.Contains(string(ran), key) {
		t.Error("the key was on a command line, or nothing ran")
	}
	// One start asks Windows once, however often it wants the key.
	os.Remove(bin + "/ran")
	v := HostVault(wsl, Exec, home)
	for range 3 {
		if got, err := v.Get(modelKeyAccount); err != nil || got != "ANTHROPIC_API_KEY="+key {
			t.Errorf("%d letters, %v", len(got), err)
		}
	}
	if ran, _ := os.ReadFile(bin + "/ran"); strings.Count(string(ran), "Unprotect") != 1 {
		t.Errorf("ran:\n%s", ran)
	}
	if was, err := ForgetModelKey(v); !was || err != nil {
		t.Errorf("forget: %v, %v", was, err)
	}
	if _, err := os.Stat(file); err == nil {
		t.Error("the file is still there")
	}
	if was, err := ForgetModelKey(v); was || err != nil {
		t.Errorf("forget again: %v, %v", was, err)
	}
	if v := HostVault(ubuntu, Exec, home); v != nil {
		t.Errorf("a Linux that isn't in Windows has %T", v)
	}
}

// Whatever goes wrong, the start asks, says why in one sentence, and what is
// kept stays until the user has a new one kept in its place.
func TestWindowsVaultFails(t *testing.T) {
	defer func(d time.Duration) { windowsWait = d }(windowsWait)
	key := "sk-ant-" + "api03-" + testkit.Entropy(40, 22)
	const kept = "what Windows locked\n"
	for name, x := range map[string]struct{ how, says string }{
		"another user of Windows, or a damaged file": {"cat >/dev/null; printf redactproxy-refused; exit 0", "Windows doesn't open it: its file is damaged, or it was kept by another user of Windows"},
		"an error":       {"cat >/dev/null; echo 'At line:1' >&2; exit 1", "powershell.exe failed"},
		"no word":        {"cat >/dev/null; exit 0", "powershell.exe failed"},
		"it hangs":       {"exec sleep 60", "Windows didn't answer in time"},
		"interop is off": {"", "powershell.exe doesn't start from this Linux"},
		"it is gone":     {"", "powershell.exe isn't found from this Linux"},
	} {
		t.Run(name, func(t *testing.T) {
			windowsWait = 20 * time.Second
			if name == "it hangs" {
				windowsWait = 100 * time.Millisecond
			}
			bin, home := inWindows(t, x.how), t.TempDir()
			file := filepath.Join(home, "model-key.dpapi")
			switch name {
			case "it is gone":
				os.Remove(filepath.Join(bin, powershell))
			case "interop is off": // a Windows program is no program then
				os.WriteFile(filepath.Join(bin, powershell), []byte("MZ\x90\x00"), 0o755)
			}
			os.WriteFile(file, []byte(kept), 0o600)
			p := &person{secrets: []string{key}, fine: true}
			log, got := asks(t, home, key, p)
			if !got || len(p.asked) != 2 || !strings.HasSuffix(p.asked[1], ", in place of the one that can't be read, so that it isn't asked for again?") {
				t.Errorf("the proxy got it: %v, asked %q", got, p.asked)
			}
			if strings.Count(log, "The model key that is kept can't be read now ("+x.says+"). It stays where it is.\n") != 1 || !strings.Contains(log, "so it is not kept (") || strings.Contains(log, key) {
				t.Errorf("said:\n%s", log)
			}
			if b, _ := os.ReadFile(file); string(b) != kept {
				t.Errorf("what was kept is %q now", b)
			}
			// It can still be forgotten.
			if was, err := ForgetModelKey(HostVault(wsl, Exec, home)); !was || err != nil {
				t.Errorf("forget: %v, %v", was, err)
			}
		})
	}

	// Without powershell.exe nothing is offered that can't be done.
	bin := inWindows(t, "")
	os.Remove(filepath.Join(bin, powershell))
	p := &person{secrets: []string{key}, fine: true}
	if log, _ := asks(t, t.TempDir(), key, p); len(p.asked) != 1 || !strings.Contains(log, "Windows could keep it, but powershell.exe isn't found from this Linux.") {
		t.Errorf("asked %q\n%s", p.asked, log)
	}
}

// The real thing, on Windows or in WSL: only when asked for (.github/workflows/ci.yml).
func TestWindowsVaultReal(t *testing.T) {
	if os.Getenv("REDACTPROXY_TEST_WINDOWS") == "" {
		t.Skip("set REDACTPROXY_TEST_WINDOWS=1 where powershell.exe is Windows' own")
	}
	dir := t.TempDir()
	value := "ANTHROPIC_API_KEY=sk-ant-" + "api03-" + testkit.Entropy(95, 23)
	if err := (&WindowsVault{Run: Exec, Dir: dir}).Set("selftest", value); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "selftest.dpapi"))
	if err != nil || len(b) < len(value) || strings.Contains(string(b), value[30:]) {
		t.Fatalf("the locked form has %d letters: %v", len(b), err)
	}
	k := &WindowsVault{Run: Exec, Dir: dir}
	if got, err := k.Get("selftest"); err != nil || got != value {
		t.Fatalf("it came back with %d letters: %v", len(got), err)
	}
	for name, bad := range map[string]string{"cut short": string(b[:len(b)/2/4*4]), "no base64": "%%%"} {
		os.WriteFile(filepath.Join(dir, "selftest.dpapi"), []byte(bad), 0o600)
		if got, err := (&WindowsVault{Run: Exec, Dir: dir}).Get("selftest"); err == nil || !strings.HasPrefix(err.Error(), "Windows doesn't open it") {
			t.Errorf("%s: %d letters, %v", name, len(got), err)
		}
	}
	if err := k.Delete("selftest"); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Get("selftest"); err != ErrNotFound {
		t.Error(err)
	}
}
