package launch

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"redactproxy/internal/statedir"
)

// WindowsVault is the keychain of a Linux in Windows (WSL). Windows locks an
// item for its user's account (DPAPI), and only the locked form is kept, in a
// file of Dir. powershell.exe, which WSL starts, does the locking and the
// opening: the item goes in on standard input and comes out on standard
// output, never on a command line or in the environment.
type WindowsVault struct {
	Run Runner
	Dir string
	// opened is what Windows said of an item: a start asks more than once,
	// and each answer takes PowerShell a second or more.
	opened map[string]opened
}

type opened struct {
	value string
	err   error
}

const (
	powershell = "powershell.exe"
	// answer stands before what the script has to say: other lines may be
	// WSL's or PowerShell's own.
	answer  = "redactproxy:"
	refused = "redactproxy-refused"

	// No cmdlet gets the item: what those get can be in Windows' logs. The two
	// words are put together only when they are said: an error of PowerShell's
	// shows the script itself.
	psBegin = `$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; try { ` +
		`Add-Type -AssemblyName System.Security; $in=@($input) -join ''; `
	psLock = `$out=[Convert]::ToBase64String([Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::UTF8.GetBytes($in),$null,'CurrentUser'))`
	psOpen = `$out=[Text.Encoding]::UTF8.GetString([Security.Cryptography.ProtectedData]::Unprotect([Convert]::FromBase64String($in),$null,'CurrentUser'))`
	psEnd  = `; [Console]::Out.Write('redact'+'proxy:'+$out) } ` +
		`catch [Security.Cryptography.CryptographicException],[FormatException] { [Console]::Out.Write('redactproxy'+'-refused') }`
)

// windowsWait is how long Windows gets to answer.
var windowsWait = 30 * time.Second

// ask runs one of the scripts. Its errors say nothing of what it printed,
// which may be the item.
func (k *WindowsVault) ask(script, in string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), windowsWait)
	defer cancel()
	out, err := k.Run(ctx, strings.NewReader(in+"\n"), nil, powershell, "-NoProfile", "-NonInteractive", "-Command", psBegin+script+psEnd)
	var ended *exec.ExitError
	switch _, said, ok := strings.Cut(string(out), answer); {
	case ctx.Err() != nil:
		return "", errors.New("Windows didn't answer in time")
	case errors.Is(err, exec.ErrNotFound):
		return "", errors.New(powershell + " isn't found from this Linux")
	case err != nil && !errors.As(err, &ended):
		return "", errors.New(powershell + " doesn't start from this Linux")
	case strings.Contains(string(out), refused):
		return "", errors.New("Windows doesn't open it: its file is damaged, or it was kept by another user of Windows")
	case err != nil || !ok || strings.TrimSpace(said) == "":
		return "", errors.New(powershell + " failed")
	default:
		return strings.Fields(said)[0], nil
	}
}

func (k *WindowsVault) file(account string) string { return filepath.Join(k.Dir, account+".dpapi") }

func (k *WindowsVault) Get(account string) (string, error) {
	if was, ok := k.opened[account]; ok {
		return was.value, was.err
	}
	locked, err := os.ReadFile(k.file(account))
	if errors.Is(err, os.ErrNotExist) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	v, err := k.ask(psOpen, strings.TrimSpace(string(locked)))
	k.opened = map[string]opened{account: {v, err}}
	return v, err
}

// Set replaces an item only when Windows has locked the new one.
func (k *WindowsVault) Set(account, value string) error {
	if value == "" || strings.ContainsAny(value, " \t\r\n") {
		return errors.New("launch: keychain values must be single words")
	}
	locked, err := k.ask(psLock, value)
	if err != nil {
		return err
	}
	k.opened = nil
	return statedir.Write(k.file(account), []byte(locked+"\n"), 0o600)
}

func (k *WindowsVault) Delete(account string) error {
	k.opened = nil
	if err := os.Remove(k.file(account)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
