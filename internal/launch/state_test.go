package launch

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"redactproxy/internal/statedir"
)

const madeAnew = "Some of redactproxy's own files for this project were broken, and it makes new ones. Nothing of yours is lost.\n"

// What a full disk left of the first start is no lock on the second: the
// files that hold nothing are made anew, which is said once.
func TestStateCutShort(t *testing.T) {
	for name, left := range map[string]string{
		savedFile: "", savedFile + " in half": `{"port": 71`, statedir.IDFile: "", statedir.IDFile + " in half": "rp-0123\n", caStore: "", caStore + " in half": "RP",
	} {
		t.Run(name, func(t *testing.T) {
			_, home := folders(t)
			cfg := Config{Workspace: filepath.Join(home, "work/proj")}
			state, err := StateDir(cfg.Workspace)
			if err != nil {
				t.Fatal(err)
			}
			write(t, filepath.Join(state, strings.TrimSuffix(name, " in half")), left)
			log, _, err := tryLaunch(t, home, cfg, nil)
			if err != nil || strings.Count(log, madeAnew) != 1 {
				t.Fatalf("%v\n%s", err, log)
			}
			if log, _, err := tryLaunch(t, home, cfg, nil); err != nil || strings.Contains(log, "broken") {
				t.Errorf("the next start: %v\n%s", err, log)
			}
			if _, err := readSaved(state); err != nil {
				t.Errorf("launch.json: %v", err)
			}
		})
	}
	// The key that locks them all, where there is no keychain.
	_, home := folders(t)
	key := filepath.Join(home, statedir.Home, StoreKeyAccount)
	write(t, key, "")
	if log, _, err := tryLaunch(t, home, Config{Workspace: filepath.Join(home, "work/proj")}, nil); err != nil {
		t.Errorf("an empty key file: %v\n%s", err, log)
	}
	if b, _ := os.ReadFile(key); !statedir.Key(statedir.KeyFile, b) {
		t.Errorf("the key file holds %d bytes", len(b))
	}
}

// Settings that a sandbox has run with may have named a policy file. Without
// it the sandbox could reach more, so the user says it: with a command that
// works.
func TestSettingsLost(t *testing.T) {
	_, home := folders(t)
	cfg := Config{Workspace: filepath.Join(home, "work/proj"), HostPort: 7199, Given: map[string]bool{"port": true}}
	if log, _, err := tryLaunch(t, home, cfg, nil); err != nil {
		t.Fatalf("%v\n%s", err, log)
	}
	state, _ := StateDir(cfg.Workspace)
	id, _ := os.ReadFile(filepath.Join(state, statedir.IDFile))
	for _, left := range []string{"", `{"policy_file": "/home/u/str`} {
		write(t, filepath.Join(state, savedFile), left)
		cfg.HostPort, cfg.Given = 0, nil
		_, docker, err := tryLaunch(t, home, cfg, nil)
		if err == nil || !strings.Contains(err.Error(), "fix: redactproxy launch -forget ") || strings.Contains(err.Error(), "JSON") {
			t.Errorf("%q: %v", left, err)
		}
		for _, c := range docker.cmds {
			if strings.Contains(c, " up ") {
				t.Errorf("started all the same: %s", c)
			}
		}
	}
	cfg.Forget = true
	if log, _, err := tryLaunch(t, home, cfg, nil); err != nil {
		t.Errorf("-forget: %v\n%s", err, log)
	}
	// The sandbox's own name comes back from the compose file.
	write(t, filepath.Join(state, statedir.IDFile), "")
	cfg.Forget = false
	if log, _, err := tryLaunch(t, home, cfg, nil); err != nil || !strings.Contains(log, madeAnew) {
		t.Errorf("no container ID: %v\n%s", err, log)
	}
	if now, _ := os.ReadFile(filepath.Join(state, statedir.IDFile)); string(now) != string(id) || len(id) == 0 {
		t.Errorf("the container was %q, and is %q now", id, now)
	}
}

// A store that is damaged is as gone as one locked with another key.
func TestDamagedStore(t *testing.T) {
	_, home := folders(t)
	cfg := Config{Workspace: filepath.Join(home, "work/proj")}
	if log, _, err := tryLaunch(t, home, cfg, nil); err != nil {
		t.Fatalf("%v\n%s", err, log)
	}
	state, _ := StateDir(cfg.Workspace)
	write(t, filepath.Join(state, "store.bin"), "not one")
	if _, _, err := tryLaunch(t, home, cfg, nil); err == nil || !strings.Contains(err.Error(), "can't be read any more\n  fix: redactproxy reset,") {
		t.Errorf("%v", err)
	}
}

// A full disk is one, whatever could not be written.
func TestFullDisk(t *testing.T) {
	for _, no := range []error{syscall.ENOSPC, syscall.EDQUOT} {
		err := Full(fmt.Errorf("ca: create: %w", &fs.PathError{Op: "write", Path: "/home/u/.redactproxy/shop-1a2b3c/.ca.bin-123\x1b[2J", Err: no}))
		if err.Error() != "the disk is full: nothing more can be written to /home/u/.redactproxy/shop-1a2b3c\n  fix: free some space, then type the same again" {
			t.Errorf("%v", err)
		}
	}
	other := errors.New("no")
	if Full(nil) != nil || Full(other) != other {
		t.Error("another error was changed")
	}
}
