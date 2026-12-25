package audit

import (
	"bytes"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// A disk that is full takes half of a line, and so does a computer that goes
// off. Neither half stays: the next line would stand behind it, and the
// trail would look like one that somebody changed.
func TestHalfALine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	var said bytes.Buffer
	open := func() *Log {
		l, err := Open(path, slog.New(slog.NewTextHandler(&said, nil)))
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	whole := func(l *Log, want int) {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if n, err := Verify(bytes.NewReader(b)); err != nil || n != want || l.size != int64(len(b)) {
			t.Errorf("%d lines (%v), want %d; %d of %d bytes counted", n, err, want, l.size, len(b))
		}
	}
	l := open()
	l.Record(Event{Event: SessionStart})
	whole(l, 1)
	// No file may be larger than what this one has and a few bytes more.
	signal.Ignore(syscall.SIGXFSZ)
	defer signal.Reset(syscall.SIGXFSZ)
	var was syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &was); err != nil {
		t.Skip(err)
	}
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: uint64(l.size) + 20, Max: was.Max}); err != nil {
		t.Skip(err)
	}
	l.Record(Event{Event: Blocked})
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &was); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(said.String(), "audit line not written") {
		t.Errorf("the line that didn't fit was written: %s", &said)
	}
	whole(l, 1)
	l.Record(Event{Event: Allowed})
	whole(l, 2)
	l.Close()
	// The computer goes off.
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(`{"seq":3,"time":"20`)
	f.Close()
	l = open()
	defer l.Close()
	whole(l, 2)
	l.Record(Event{Event: SessionStop})
	whole(l, 3)
}
