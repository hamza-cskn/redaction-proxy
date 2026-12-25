//go:build linux || darwin

package launch

import (
	"context"
	"os"
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

// Nothing stops for a directory of another user's, in the project or in a mounted
// one: a container's ./data/postgres did (the second review's finding 2). The
// launcher doesn't name it, as git may ignore it: the proxy knows.
func TestStartWithADirectoryNobodyCanRead(t *testing.T) {
	if !testkit.InChild(t) {
		return
	}
	testkit.AsOrdinaryUser(t)
	ws, dir := t.TempDir(), t.TempDir()
	for i, at := range []string{ws, dir} {
		write(t, at+"/z/.env", "DB_PASSWORD="+testkit.Entropy(20, 9927+uint64(i))+"\n")
		closed := at + "/data/postgres"
		if err := os.MkdirAll(closed, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(closed, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(closed, 0o755) })
	}
	var log strings.Builder
	found, err := Config{Workspace: ws, dirs: map[string]string{"/mnt/data": dir}}.discover(context.Background(), Deps{Log: &log})
	if err != nil || len(found) != 2 || strings.Contains(log.String(), "postgres") {
		t.Errorf("%v, %d found, the log has %q", err, len(found), log.String())
	}
}
