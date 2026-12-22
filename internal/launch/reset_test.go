package launch

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Reset removes the sandbox image the launcher built, named after the
// state's container ID, before the state goes; an image already gone is
// no error.
func TestResetRemovesSandboxImage(t *testing.T) {
	for _, c := range []struct {
		name, id, out string
		fail          bool
		wantRm        string
		wantErr       bool
	}{
		{name: "removed", id: "rp-abc123\n", wantRm: "redactproxy-sandbox:rp-abc123"},
		{name: "already gone", id: "rp-abc123\n", out: "Error response from daemon: No such image: redactproxy-sandbox:rp-abc123", fail: true,
			wantRm: "redactproxy-sandbox:rp-abc123"},
		{name: "in use", id: "rp-abc123\n", out: "Error response from daemon: conflict: image is being used", fail: true,
			wantRm: "redactproxy-sandbox:rp-abc123", wantErr: true},
		{name: "no container id"},
		{name: "malformed container id", id: "-bad id\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			state := filepath.Join(t.TempDir(), "state")
			os.MkdirAll(state, 0o700)
			os.WriteFile(filepath.Join(state, "launch.json"), []byte("{}"), 0o600)
			if c.id != "" {
				os.WriteFile(filepath.Join(state, "container-id"), []byte(c.id), 0o600)
			}
			var cmds [][]string
			run := func(_ context.Context, _ io.Reader, _ []string, name string, args ...string) ([]byte, error) {
				cmds = append(cmds, append([]string{name}, args...))
				if len(args) > 0 && args[0] == "image" && c.fail {
					return []byte(c.out), errors.New("exit status 1")
				}
				return nil, nil
			}
			err := Reset(context.Background(), t.TempDir(), state, Deps{Run: run, Log: io.Discard})
			if (err != nil) != c.wantErr {
				t.Fatalf("err %v", err)
			}
			var rm []string
			for _, cmd := range cmds {
				if len(cmd) > 2 && cmd[1] == "image" {
					rm = cmd
				}
			}
			if c.wantRm == "" && rm != nil || c.wantRm != "" && strings.Join(rm, " ") != "docker image rm "+c.wantRm {
				t.Fatalf("commands %q", cmds)
			}
			// The TUIs are asked for first, then all else goes before the image.
			if len(cmds) < 2 || strings.Join(cmds[0][:2], " ") != "docker ps" || strings.Join(cmds[1][:2], " ") != "docker compose" {
				t.Fatalf("compose down didn't run first: %q", cmds)
			}
			if _, err := os.Stat(state); os.IsNotExist(err) == c.wantErr {
				t.Fatalf("state dir removed %v, want %v", os.IsNotExist(err), !c.wantErr)
			}
		})
	}
}
