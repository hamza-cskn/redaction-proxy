package launch

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The folder around the project was deleted and made again, and Docker
// Desktop doesn't see the project until a container has looked at it from
// above. Seen on a Mac with Docker Desktop 4.78.0: the second of two runs of
// tools/first-run/run.sh.
func TestFolderMadeAgain(t *testing.T) {
	for name, c := range map[string]struct {
		on     Machine
		said   string
		helps  bool
		ups    int
		starts bool
	}{
		"mount source path": {mac, "error while creating mount source path '/host_mnt/x': mkdir /host_mnt/x: no such file or directory", true, 2, true},
		"bind source path":  {mac, `invalid mount config for type "bind": bind source path does not exist: /host_mnt/x`, true, 2, true},
		"it doesn't help":   {mac, `invalid mount config for type "bind": bind source path does not exist: /host_mnt/x`, false, 2, false},
		"something else":    {mac, "no such luck", true, 1, false},
		"not on a Mac":      {ubuntu, "error while creating mount source path '/host_mnt/x': mkdir /host_mnt/x: no such file or directory", true, 1, false},
	} {
		t.Run(name, func(t *testing.T) {
			workspace, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			around := filepath.Dir(workspace)
			docker, ups, seen := &fakeDocker{}, 0, false
			run := func(ctx context.Context, in io.Reader, env []string, name string, args ...string) ([]byte, error) {
				b, err := docker.run(ctx, in, env, name, args...)
				switch {
				case slices.Contains(args, "up"):
					if ups++; !seen {
						return []byte("Error response from daemon: " + c.said), errors.New("exit status 1")
					}
				case slices.Contains(args, "/look"):
					// The folder around it can't be mounted either.
					if slices.Contains(args, bindMount(around, "/look", "readonly")) {
						return []byte("no"), errors.New("exit status 125")
					}
					below := "/look/" + filepath.Base(around)
					if !slices.Equal(args[len(args)-3:], []string{"/look", below, below + "/" + filepath.Base(workspace)}) || !slices.Contains(args, "none") {
						t.Errorf("looks with %q", args)
					}
					seen = c.helps
				}
				return b, err
			}
			_, err = Launch(context.Background(), Config{Workspace: workspace, StateDir: t.TempDir(), ProxyImage: "proxy:t", SandboxBase: "base:t"},
				Deps{Run: run, Log: io.Discard, Getenv: func(string) string { return "" }, Keys: &memKeys{}, Machine: c.on})
			if ups != c.ups || (err == nil) != c.starts {
				t.Errorf("%d starts, %v", ups, err)
			}
			if !c.starts && !c.helps && !strings.Contains(err.Error(), "restart Docker Desktop") {
				t.Errorf("said: %v", err)
			}
		})
	}
}
