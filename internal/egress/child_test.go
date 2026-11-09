package egress

import (
	"context"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"redactproxy/internal/gateway"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
	"redactproxy/internal/unpack"
)

// The test binary doubles as the unpack child, as the proxy binary does.
func TestMain(m *testing.M) {
	if kind := os.Getenv("EGRESS_UNPACK_CHILD"); kind != "" {
		if err := unpack.Child(kind, os.Stdin, os.Stdout, unpack.Limits{}); err != nil {
			os.Stderr.WriteString(err.Error())
			os.Exit(3)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

var childRuns atomic.Int32

var childProcess = (&unpack.Process{Timeout: 30 * time.Second, Command: func(ctx context.Context, kind string) *exec.Cmd {
	childRuns.Add(1)
	cmd := exec.CommandContext(ctx, os.Args[0])
	cmd.Env = append(os.Environ(), "EGRESS_UNPACK_CHILD="+kind)
	return cmd
}}).Each

// With decoding in a separate process (D-48), archives and pushes are
// scanned the same.
func TestScanningInChildProcess(t *testing.T) {
	w := newWorld(t, gateway.PolicyConfig{Allow: []string{"*.test:*"}}, func(c *Config) { c.Unpack = childProcess })
	scrubbed := testkit.GitHub(80)
	w.store.Register(scrubbed, marker.Token, store.Origin{Source: store.SourceFile})
	dirty := zipOf(map[string]string{"a.txt": strings.Repeat("x", 1000), "b.txt": "token " + scrubbed})
	clean := tarGz(map[string]string{"a.txt": strings.Repeat("y", 1000)})
	up := w.serve(true, func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "application/octet-stream")
		if r.URL.Path == "/dirty" {
			rw.Write(dirty)
		} else {
			rw.Write(clean)
		}
	})
	if resp, _, err := w.get(endpoint("https", "files.test", up, "/dirty"), nil); err != nil || resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("dirty archive: %v %v", resp, err)
	}
	if resp, body, err := w.get(endpoint("https", "files.test", up, "/clean"), nil); err != nil || resp.StatusCode != 200 || body != string(clean) {
		t.Fatalf("clean archive: %v %v", resp, err)
	}
	if childRuns.Load() < 2 {
		t.Fatalf("decoding did not run in the child process (%d runs)", childRuns.Load())
	}
}

func TestGitPushScannedInChildProcess(t *testing.T) {
	g := newGitWorldWith(t, func(c *Config) { c.Unpack = childProcess })
	work := t.TempDir()
	g.git(t, work, "init", "-q", "-b", "main")
	g.git(t, work, "remote", "add", "origin", g.url)
	first := g.commit(t, work, map[string]string{"big.txt": bigFile(""), "README": "hi\n"})
	g.git(t, work, "push", "-q", "origin", "main")
	mk, _ := g.store.Register(testkit.GitHub(81), marker.Token, store.Origin{Source: store.SourceFile})
	g.commit(t, work, map[string]string{"big.txt": bigFile("key " + mk + "\n")})
	if out, err := g.tryGit(work, "push", "-q", "origin", "main"); err == nil {
		t.Fatalf("push with a marker succeeded\n%s", out)
	}
	if g.remoteHead(t) != first {
		t.Fatal("the remote moved")
	}
	if childRuns.Load() == 0 {
		t.Fatal("the push was not unpacked in the child process")
	}
}
