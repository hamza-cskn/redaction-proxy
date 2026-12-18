package audit

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func lines(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
}

func verifyFile(t *testing.T, path string) (int, error) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	return Verify(f)
}

// Each line holds its number and the hash of the line before it; a
// second session goes on with the chain of the first.
func TestChain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.ndjson")
	l, err := Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	l.Record(Event{Event: SessionStart})
	l.Record(Event{Event: Blocked, Host: "github.com", Port: 443, Reason: "not allowlisted"})
	l.Close()
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode: %v %v", fi.Mode(), err)
	}
	l, err = Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	l.Record(Event{Event: SessionStop})
	l.Close()

	ls := lines(t, path)
	if len(ls) != 3 {
		t.Fatalf("%d lines: %q", len(ls), ls)
	}
	prev := ""
	for i, s := range ls {
		var e Event
		if err := json.Unmarshal([]byte(s), &e); err != nil {
			t.Fatal(err)
		}
		if e.Seq != uint64(i+1) || e.Prev != prev || e.Time.IsZero() {
			t.Errorf("line %d: %+v", i+1, e)
		}
		prev = Hash([]byte(s))
	}
	if n, err := verifyFile(t, path); err != nil || n != 3 {
		t.Fatalf("Verify: %d %v", n, err)
	}
}

// A line changed, taken out or moved breaks the chain at that line.
func TestVerifyFindsTampering(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.ndjson")
	l, err := Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"a.example.com", "b.example.com", "c.example.com", "d.example.com"} {
		l.Record(Event{Event: Allowed, Host: h, Port: 443, Entry: "*.example.com"})
	}
	l.Close()
	orig := lines(t, path)
	for name, c := range map[string]struct {
		edit []string
		line string
	}{
		"edited":  {[]string{orig[0], strings.Replace(orig[1], "b.example.com", "x.example.com", 1), orig[2], orig[3]}, "line 3"},
		"deleted": {[]string{orig[0], orig[2], orig[3]}, "line 2"},
		"swapped": {[]string{orig[0], orig[2], orig[1], orig[3]}, "line 2"},
		"garbage": {[]string{orig[0], "{", orig[2], orig[3]}, "line 2"},
	} {
		os.WriteFile(path, []byte(strings.Join(c.edit, "\n")+"\n"), 0o600)
		if _, err := verifyFile(t, path); err == nil || !strings.HasPrefix(err.Error(), c.line+":") {
			t.Errorf("%s: %v, want %s", name, err, c.line)
		}
	}
}

// A host or an entry is written as Hide gives it, with nothing but the
// signs of a name, cut to a length.
func TestHostCleaned(t *testing.T) {
	var out bytes.Buffer
	path := filepath.Join(t.TempDir(), "audit.ndjson")
	l, err := Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	l.Hide = func(s string) string {
		return strings.ReplaceAll(s, "db.secret.corp", "__redacted_hostname_00000000000000000000000000000000__")
	}
	l.Record(Event{Event: PolicyAllow, Entry: "db.secret.corp:5432", By: ByUser})
	l.Record(Event{Event: Blocked, Host: "a\nb\"c" + strings.Repeat("x", 300), Port: 80})
	l.Close()
	b, _ := os.ReadFile(path)
	out.Write(b)
	s := out.String()
	if strings.Contains(s, "db.secret.corp") || !strings.Contains(s, `"entry":"__redacted_hostname_00000000000000000000000000000000__:5432"`) {
		t.Errorf("entry not hidden: %s", s)
	}
	var e Event
	json.Unmarshal([]byte(lines(t, path)[1]), &e)
	if e.Host != "a?b?c"+strings.Repeat("x", maxName-5) {
		t.Errorf("host %q", e.Host)
	}
}

func TestNilLog(t *testing.T) {
	var l *Log
	l.Record(Event{Event: SessionStart})
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
}
