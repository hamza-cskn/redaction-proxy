package launch

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"redactproxy/internal/fsproj"
)

func TestProgressLine(t *testing.T) {
	el, rem := 64*time.Second, 130*time.Second
	for _, c := range []struct {
		pr   fsproj.Progress
		ok   bool
		rem  time.Duration
		tty  bool
		want string
	}{
		{fsproj.Progress{Done: 3812, Total: 8400, Bytes: 210e6}, true, rem, true,
			"scanning workspace [#########-----------]  45%  3,812/8,400 files  210 MB  ~2m10s left"},
		{fsproj.Progress{Done: 3812, Total: 8400, Bytes: 210e6}, true, rem, false,
			"scanning workspace: 45%, 3,812/8,400 files, 210 MB (~2m10s left)"},
		{fsproj.Progress{Done: 3812, Total: 8400, Bytes: 210e6}, true, -1, true,
			"scanning workspace [#########-----------]  45%  3,812/8,400 files  210 MB  estimating"},
		// Nothing to project is all done; no division by zero.
		{fsproj.Progress{}, true, 0, true, "scanning workspace [####################] 100%  0/0 files  0 MB  ~0s left"},
		{fsproj.Progress{}, true, 0, false, "scanning workspace: 100%, 0/0 files, 0 MB (~0s left)"},
		// More done than listed: clamped.
		{fsproj.Progress{Done: 12, Total: 10, Bytes: 2.5e9}, true, 0, true,
			"scanning workspace [####################] 100%  10/10 files  2.5 GB  ~0s left"},
		{fsproj.Progress{}, false, -1, true, "starting the proxy  1m04s"},
		{fsproj.Progress{}, false, -1, false, "starting the proxy (1m04s)"},
	} {
		got := progressLine(c.pr, c.ok, el, c.rem, c.tty)
		if got != c.want {
			t.Errorf("%+v ok=%v tty=%v:\n got %q\nwant %q", c.pr, c.ok, c.tty, got, c.want)
		}
		if strings.ContainsAny(got, "\r\n") {
			t.Errorf("a line with a line break: %q", got)
		}
	}
	for _, c := range []struct {
		first, pr fsproj.Progress
		since     time.Duration
		want      time.Duration
	}{
		{fsproj.Progress{Done: 100, Total: 1100}, fsproj.Progress{Done: 600, Total: 1100}, 10 * time.Second, 10 * time.Second},
		{fsproj.Progress{Done: 100, Total: 1100}, fsproj.Progress{Done: 100, Total: 1100}, 10 * time.Second, -1}, // nothing done yet
		{fsproj.Progress{Total: 1100}, fsproj.Progress{Done: 600, Total: 1100}, time.Second, -1},                 // too soon to tell
		{fsproj.Progress{Total: 10}, fsproj.Progress{Done: 12, Total: 10}, 5 * time.Second, 0},                   // more done than listed
	} {
		if got := remaining(c.first, c.pr, c.since); got != c.want {
			t.Errorf("remaining(%+v, %+v, %s) = %s, want %s", c.first, c.pr, c.since, got, c.want)
		}
	}
	if got := took(6 * time.Second); got != "6s" {
		t.Errorf("took: %s", got)
	}
}

func TestReadProgress(t *testing.T) {
	file := filepath.Join(t.TempDir(), progressFile)
	if _, ok := readProgress(file); ok {
		t.Fatal("progress without a file")
	}
	for _, garbage := range []string{"", "not json", `{"done":-1,"total":3}`, `[1,2]`, `{"done":1,` + strings.Repeat(" ", 2000) + `"total":2}`} {
		os.WriteFile(file, []byte(garbage), 0o644)
		if pr, ok := readProgress(file); ok {
			t.Errorf("%.40q read as %+v", garbage, pr)
		}
	}
	os.WriteFile(file, []byte(`{"done":5,"total":9,"bytes":1234}`), 0o644)
	if pr, ok := readProgress(file); !ok || pr != (fsproj.Progress{Done: 5, Total: 9, Bytes: 1234}) {
		t.Errorf("read %+v, %v", pr, ok)
	}
}

// syncBuffer is a buffer the progress goroutine and the test share.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// On a terminal the line is redrawn and ended by stop; elsewhere every line
// is whole. Nothing is written after stop.
func TestShowProgress(t *testing.T) {
	file := filepath.Join(t.TempDir(), progressFile)
	os.WriteFile(file, []byte(`{"done":1,"total":2,"bytes":0}`), 0o644)
	for _, tty := range []bool{true, false} {
		var w syncBuffer
		stop := showProgress(&w, tty, file, time.Millisecond)
		deadline := time.Now().Add(5 * time.Second)
		for strings.Count(w.String(), "scanning") < 3 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		stop()
		out := w.String()
		time.Sleep(10 * time.Millisecond)
		if w.String() != out {
			t.Errorf("tty=%v: written after stop", tty)
		}
		if !strings.Contains(out, "50%") || !strings.HasSuffix(out, "\n") {
			t.Errorf("tty=%v: %q", tty, out)
		}
		if tty && (strings.Count(out, "\n") != 1 || !strings.HasPrefix(out, "\r")) {
			t.Errorf("tty: not one redrawn line: %q", out)
		}
		if !tty && strings.ContainsAny(out, "\r\x1b") {
			t.Errorf("not a terminal, yet: %q", out)
		}
	}
	// A wait that ends before anything is shown leaves nothing behind.
	var w syncBuffer
	showProgress(&w, true, file, time.Hour)()
	if w.String() != "" {
		t.Errorf("%q", w.String())
	}
}
