package launch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"redactproxy/internal/fsproj"
)

// patience is how long the launcher waits for the containers without a sign
// that the first projection gets on. How long that takes depends on the
// workspace and the machine; it says how far it is (fsproj.ProgressFile),
// which is looked at every look and shown every show.
var patience, look, show = 10 * time.Minute, time.Second, 10 * time.Second

// errStuck: the first projection stood still.
var errStuck = errors.New("it made no progress")

// up starts the containers and waits until the proxy serves: as long as it
// gets on. When it doesn't, the proxy is stopped, which ends Compose's wait.
func (d docker) up(ctx context.Context, env []string, stateDir string, log io.Writer) (string, error) {
	file := filepath.Join(stateDir, fsproj.ProgressFile)
	os.Remove(file) // of the launch before
	done, stuck := make(chan struct{}), make(chan bool, 1)
	go func() {
		tick := time.NewTicker(look)
		defer tick.Stop()
		said, since, shown := "", time.Now(), time.Now()
		for {
			select {
			case <-done:
				stuck <- false
				return
			case now := <-tick.C:
				if b, _ := os.ReadFile(file); len(b) > 0 && string(b) != said {
					said, since = string(b), now
					if now.Sub(shown) >= show {
						fmt.Fprintf(log, "  %s\n", strings.TrimSpace(said))
						shown = now
					}
				}
				if now.Sub(since) >= patience {
					d.compose(ctx, nil, "stop", "-t", "5", "proxy")
					stuck <- true
					return
				}
			}
		}
	}()
	out, err := d.compose(ctx, env, "up", "-d", "--wait")
	close(done)
	if <-stuck && err != nil {
		err = fmt.Errorf("%w for %v", errStuck, patience)
	}
	return out, err
}
