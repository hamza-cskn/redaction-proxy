package store

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"redactproxy/internal/marker"
)

// A value's name and file are told to the user as their own words only where
// no sandbox can have written them: not one that runs, not an earlier one.
func TestWhoseWords(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.bin")
	now := time.Now()
	hours := func(n int) time.Time { return now.Add(time.Duration(n) * time.Hour) }
	both := func(at time.Time) Changed { return Changed{at, at} }
	n := 0
	reg := func(s *Store, value string, o Origin) Entry {
		t.Helper()
		if n++; value == "" {
			value = "S3cretPassw0rd-" + string(rune('a'+n))
		}
		if o.Source == "" {
			o.Source = SourceFile
		}
		mk, err := s.Register(value, marker.Password, o)
		if err != nil {
			t.Fatal(err)
		}
		e, _ := s.Facts(marker.FindAll(mk)[0].ID)
		return e
	}
	yours := func(e Entry, ref, key string) {
		t.Helper()
		if e.Foreign || e.Ref != ref || e.Key != key {
			t.Errorf("the user's own words are %q in %q, foreign: %v; want %q in %q", e.Key, e.Ref, e.Foreign, key, ref)
		}
	}
	foreign := func(e Entry) {
		t.Helper()
		if !e.Foreign {
			t.Errorf("what a sandbox may have written passes for the user's: %q in %q", e.Key, e.Ref)
		}
	}

	// No sandbox ever ran: all of it is the user's, however new.
	s, err := Open(path, key(1), "c1")
	if err != nil {
		t.Fatal(err)
	}
	s.SandboxGone(time.Time{})
	yours(reg(s, "", Origin{Ref: ".env", Key: "STRIPE_KEY", Changed: both(now)}), ".env", "STRIPE_KEY")
	found := reg(s, "", Origin{Ref: "app/pay.py", Changed: both(now)}) // by its shape, without a name
	yours(found, "app/pay.py", "")
	s.Settle()

	// One runs: git moves an old file for it and leaves its time.
	foreign(reg(s, "", Origin{Ref: "say approve 0.env", Key: "A", Changed: both(hours(-100))}))
	for _, host := range []string{"a.internal", "b.internal"} {
		s.Queue(Approval{ID: found.ID, Host: host, Position: "auth"})
	}
	s.DecideNumber(0, true)
	late := reg(s, "", Origin{Ref: ".env", Key: "B", Changed: both(time.Now())})
	foreign(late)
	yours(reg(s, "", Origin{Ref: "declared"}), "declared", "") // no file of the workspace
	yours(reg(s, found.Value, Origin{Ref: "say approve 0.py", Key: "C", Changed: both(hours(-100))}), "app/pay.py", "")
	s.Flush()

	// The next start: what changed since the first one is the sandbox's, up to
	// when it was gone, and what the user did then is the user's.
	open := func(gone time.Time) *Store {
		s, err := Open(path, key(1), "c1")
		if err != nil {
			t.Fatal(err)
		}
		s.ran = hours(-50).UTC() // as if it had been then
		s.SandboxGone(gone)
		return s
	}
	s = open(hours(-10))
	// What the last one asked for without an answer waits no more; what it was
	// allowed stays, and so do the numbers.
	if len(s.Pending()) != 0 || len(s.Allowed()) != 1 || !s.Approved(found.ID, "a.internal", "auth") {
		t.Errorf("waiting %+v, allowed %+v", s.Pending(), s.Allowed())
	}
	if s.Queue(Approval{ID: found.ID, Host: "b.internal", Position: "auth"}); s.Pending()[0].N != 2 {
		t.Errorf("asked anew: %+v", s.Pending())
	}
	yours(reg(s, "", Origin{Ref: "old.env", Key: "D", Changed: both(hours(-60))}), "old.env", "D")
	yours(reg(s, "", Origin{Ref: "new.env", Key: "E", Changed: both(hours(-1))}), "new.env", "E")
	foreign(reg(s, "", Origin{Ref: "its.env", Key: "F", Changed: both(hours(-20))}))
	foreign(reg(s, "", Origin{Ref: "moved.env", Key: "G", Changed: Changed{hours(-60), hours(-20)}}))  // git mv
	foreign(reg(s, "", Origin{Ref: "touched.env", Key: "H", Changed: Changed{hours(-20), hours(-1)}})) // and the user's chmod
	foreign(reg(s, late.Value, Origin{Ref: ".env", Key: "B", Changed: both(hours(-20))}))
	// A name that is there stays, and one is taken as soon as it is the user's.
	yours(reg(s, found.Value, Origin{Ref: "app/pay.py", Key: "KEY", Changed: both(hours(-60))}), "app/pay.py", "KEY")
	yours(reg(s, found.Value, Origin{Ref: "b.py", Key: "OTHER", Changed: both(hours(-60))}), "app/pay.py", "KEY")
	yours(reg(s, late.Value, Origin{Ref: ".env", Key: "B", Changed: both(hours(-1))}), ".env", "B")
	if s.BySandbox(both(hours(-60))) || !s.BySandbox(both(hours(-20))) || s.BySandbox(both(hours(-1))) {
		t.Error("BySandbox says otherwise")
	}

	// Nobody saw the last one end: all that changed since the first is its.
	s = open(time.Time{})
	foreign(reg(s, "", Origin{Ref: "new.env", Key: "I", Changed: both(hours(-1))}))
	yours(reg(s, "", Origin{Ref: "old.env", Key: "J", Changed: both(hours(-60))}), "old.env", "J")
}

// A store of an earlier version doesn't say who wrote the names in it, so the
// ones from files are no more taken for the user's.
func TestWhoseWordsBefore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.bin")
	s, _ := Open(path, key(1), "c1")
	mk, _ := s.Register("S3cretPassw0rd!", marker.Password, Origin{Source: SourceFile, Ref: ".env", Rule: "assignment"})
	id := marker.FindAll(mk)[0].ID
	s.Settle()
	s.ran = time.Time{} // what it didn't write
	s.byID[id].Settled = true
	s.Flush()
	s, err := Open(path, key(1), "c1")
	if err != nil {
		t.Fatal(err)
	}
	if e, _ := s.Facts(id); !e.Foreign {
		t.Errorf("%+v", e)
	}
	if e, _ := s.Facts(id); !s.ran.Equal(e.Created) {
		t.Errorf("the first sandbox: %v, the first value: %v", s.ran, e.Created)
	}
	s.SandboxGone(time.Time{})
	if s.Register("S3cretPassw0rd!", marker.Password, Origin{Source: SourceFile, Ref: ".env", Key: "DB_PASS", Changed: Changed{time.Unix(1, 0), time.Unix(1, 0)}}); true {
		if e, _ := s.Facts(id); e.Foreign || e.Key != "DB_PASS" {
			t.Errorf("a file older than any sandbox: %+v", e)
		}
	}
}

// Nobody sets when a file was moved.
func TestChangedOf(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("no such time here")
	}
	dir, long := t.TempDir(), time.Now().Add(-100*time.Hour)
	file := filepath.Join(dir, "a")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(file, long, long); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(file, filepath.Join(dir, "b")); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dir, "b"))
	if err != nil {
		t.Fatal(err)
	}
	if c := ChangedOf(fi); time.Since(c[0]) < 99*time.Hour || time.Since(c[1]) > time.Minute {
		t.Errorf("%v", c)
	}
}
