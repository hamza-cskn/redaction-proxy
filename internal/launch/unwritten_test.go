package launch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// What the user reads about files that aren't in the project yet.
func TestWhatIsSaidOfTheUnwritten(t *testing.T) {
	const full, ro = "no space left on device", "read-only file system"
	type files = map[string]string
	for _, c := range []struct {
		u                 Unwritten
		question, stopped string
	}{
		{Unwritten{files: files{"a": full}},
			"1 file isn't written to your project yet: a (no space left on device). Make room, and it is written without your doing; stop now, and it may never be. Stop anyway?",
			"1 file isn't written to your project yet: a (no space left on device). Make room and start again: it is written then."},
		{Unwritten{files: files{"b/c": ro, "a": ro}},
			"2 files aren't written to your project yet: a, b/c (read-only file system). Put that right, and they are written without your doing; stop now, and they may never be. Stop anyway?",
			"2 files aren't written to your project yet: a, b/c (read-only file system). Put that right and start again: they are written then."},
		{Unwritten{files: files{"a": full, "b": "disk quota exceeded", "c": "", "d": full, "e": full}},
			"5 files aren't written to your project yet: a (no space left on device), b (disk quota exceeded), c and 2 more. Make room, and they are written without your doing; stop now, and they may never be. Stop anyway?",
			"5 files aren't written to your project yet: a (no space left on device), b (disk quota exceeded), c and 2 more. Make room and start again: they are written then."},
		{Unwritten{files: files{"a": ""}}, "",
			"1 file isn't written to your project yet: a. The next start writes it."},
		{Unwritten{files: files{"a": full}, unknown: true}, "",
			"1 file isn't written to your project yet: a (no space left on device). The next start looks for what the sandbox has of it."},
		{Unwritten{unknown: true}, "",
			"What the sandbox wrote last may be missing in your project. The next start looks for it."},
	} {
		if c.question != "" && c.u.Question() != c.question {
			t.Errorf("asks %q\nwant %q", c.u.Question(), c.question)
		}
		if got := c.u.Stopped(); got != c.stopped {
			t.Errorf("says %q\nwant %q", got, c.stopped)
		}
	}
}

// What the proxy wrote down last is what counts. If it couldn't, what it said
// before does.
func TestLeftAfterTheStop(t *testing.T) {
	const list = `{"a":{"why":"no space left on device"}}`
	before := Unwritten{files: map[string]string{"a": "x", "b": "x", "mnt/data/a": "x"}}
	for name, c := range map[string]struct {
		lists map[string]string // by the projection's name
		want  string
	}{
		"written down":              {map[string]string{"": list, "mnt/data": `{}`}, "map[a:no space left on device] false"},
		"all is written since":      {map[string]string{"": `{}`}, "map[] false"},
		"not written down":          {map[string]string{"": ``}, "map[a:x b:x mnt/data/a:x] true"},
		"only that of a mount":      {map[string]string{"": `?`, "mnt/data": list}, "map[a:x b:x mnt/data/a:no space left on device] true"},
		"a proxy from before lists": {nil, "map[] false"},
	} {
		state := t.TempDir()
		for name, b := range c.lists {
			at := filepath.Join(state, "left", name, "list.json")
			if err := os.MkdirAll(filepath.Dir(at), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(at, []byte(b), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		r := &Running{stateDir: state}
		if left := r.Left(before); fmt.Sprint(left.files, left.unknown) != c.want {
			t.Errorf("%s: %+v", name, left)
		}
	}
}

// A sandbox that runs on without its proxy has written what no list names, until it is
// stopped: whoever does that breaks them all, and the user is told. One that both sides
// left in order, from another window too, had its last pass, and its lists count.
func TestSandboxOutlivesItsProxy(t *testing.T) {
	_, home := folders(t)
	ws := filepath.Join(home, "work", "proj")
	usual, err := StateDir(ws)
	if err != nil {
		t.Fatal(err)
	}
	const lost = "What the sandbox wrote last may be missing in your project. The next start looks for it."
	const kept = "2 files aren't written to your project yet: a, mnt/data/b. The next start writes them."
	for name, c := range map[string]struct{ proxy, sandbox, says string }{
		"the proxy ended":    {"", "0123456789ab\n", lost},
		"both are up":        {"ba9876543210\n", "0123456789ab\n", kept},
		"both are down":      {"", "", kept},
		"Docker is silent":   {"?", "0123456789ab\n", kept},
		"it says half of it": {"", "?", kept},
	} {
		run := func(_ context.Context, _ io.Reader, _ []string, _ string, args ...string) ([]byte, error) {
			answer := map[string]string{"proxy": c.proxy, "sandbox": c.sandbox, "-aq": "0123456789ab\n"}[args[len(args)-1]]
			if answer == "?" {
				return nil, errors.New("exit status 1")
			}
			return []byte(answer), nil
		}
		for who, stop := range map[string]func() error{
			"the console": (&Running{stateDir: usual, dc: docker{run: run, project: "rp-x"}}).Down,
			"stop": func() error {
				_, err := Stop(context.Background(), ws, Deps{Run: run})
				return err
			},
		} {
			write(t, filepath.Join(usual, "left", "list.json"), `{"a":{}}`)
			write(t, filepath.Join(usual, "left", "mnt", "data", "list.json"), `{"b":{}}`)
			if err := stop(); err != nil {
				t.Fatal(err)
			}
			if says := Left(usual).Stopped(); says != c.says {
				t.Errorf("%s, stopped by %s: %q", name, who, says)
			}
		}
	}
}

// A proxy that doesn't answer, or an older one, says nothing, and holds nothing up.
func TestUnwrittenWithoutAnAnswer(t *testing.T) {
	defer func(d time.Duration) { lastWord = d }(lastWord)
	lastWord = 50 * time.Millisecond
	for name, answer := range map[string]http.HandlerFunc{
		"it hangs":  func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() },
		"an older":  http.NotFound,
		"no answer": func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "?") },
	} {
		srv := httptest.NewServer(answer)
		at, _ := url.Parse(srv.URL)
		port, _ := strconv.Atoi(at.Port())
		start := time.Now()
		if u := (&Running{HostPort: port}).Unwritten(); u.Any() || time.Since(start) > 10*time.Second {
			t.Errorf("%s: %+v after %s", name, u, time.Since(start))
		}
		srv.Close()
	}
}
