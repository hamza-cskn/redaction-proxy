package launch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// The launcher waits for the first projection as long as it gets on, and
// says how far it is: a large repository on a slow machine came near the
// 600 seconds there were for it. One that stands still is stopped.
func TestWaitsWhileTheProjectionGetsOn(t *testing.T) {
	defer func(p, l, s time.Duration) { patience, look, show = p, l, s }(patience, look, show)
	patience, look, show = 500*time.Millisecond, 5*time.Millisecond, 50*time.Millisecond
	for _, c := range []struct {
		name  string
		files int // the projection gets through, one each 50 ms
		stuck bool
	}{
		{"longer than its patience", 20, false},
		{"stands still", 3, true},
		{"nothing to say", 0, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			state, docker, stopped := t.TempDir(), &fakeDocker{}, make(chan struct{})
			write(t, state+"/progress", "projecting the workspace: 7 of 9 files\n") // the launch before
			run := func(ctx context.Context, in io.Reader, env []string, name string, args ...string) ([]byte, error) {
				switch {
				case slices.Contains(args, "stop"):
					close(stopped)
					return nil, nil
				case slices.Contains(args, "logs"):
					return []byte("proxy-1  | the last line of the proxy"), nil
				case !slices.Contains(args, "up"):
					return docker.run(ctx, in, env, name, args...)
				}
				if slices.Contains(args, "--wait-timeout") {
					t.Error("Compose has a limit of its own")
				}
				for i := 1; i <= c.files; i++ {
					os.WriteFile(filepath.Join(state, "progress"), []byte(fmt.Sprintf("projecting the workspace: %d of 20 files\n", i)), 0o600)
					time.Sleep(50 * time.Millisecond)
				}
				if !c.stuck {
					return nil, nil
				}
				select {
				case <-stopped:
					return []byte("container proxy-1 exited (143)"), errors.New("exit status 1")
				case <-time.After(10 * time.Second):
					return nil, errors.New("still waiting")
				}
			}
			var log strings.Builder
			_, err := Launch(context.Background(), Config{Workspace: t.TempDir(), StateDir: state, ProxyImage: "proxy:t", SandboxBase: "base:t"},
				Deps{Run: run, Log: &log, Getenv: func(string) string { return "" }, Keys: &memKeys{}})
			if c.stuck {
				b, _ := os.ReadFile(filepath.Join(state, logFile))
				if err == nil || !strings.Contains(err.Error(), "no progress for 500ms") || !strings.Contains(string(b), "the last line of the proxy") {
					t.Errorf("a projection that stands still: %v\n%s", err, b)
				}
				return
			}
			if err != nil {
				t.Error(err)
			}
			if n := strings.Count(log.String(), "of 20 files"); c.files > 0 && (n < 3 || n > c.files) || strings.Contains(log.String(), "7 of 9") {
				t.Errorf("%d lines of progress:\n%s", n, log.String())
			}
		})
	}
	// Docker's own count of failed checks doesn't end the wait before that.
	p := svc(composeOf(t, project()), "proxy")["healthcheck"].(map[string]any)
	if every, err := time.ParseDuration(p["interval"].(string)); err != nil || every*time.Duration(p["retries"].(float64)) < 12*time.Hour {
		t.Errorf("the health check gives up after %v checks, one each %v", p["retries"], p["interval"])
	}
}
