package store

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/testkit"
)

var behaviorSandbox = Origin{Source: SourceSandbox, InSandbox: true}

func behaviorOpen(t *testing.T, path string, k byte) *Store {
	t.Helper()
	s, err := Open(path, key(k), "c1")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// What makes two values the same value in the store: the exact bytes, and
// nothing else. The type is not part of the identity; the first one stays.
func TestBehaviorValueIdentity(t *testing.T) {
	v := "Value-" + testkit.Entropy(12, 1)
	t.Run("the first type stays", func(t *testing.T) {
		s := behaviorOpen(t, filepath.Join(t.TempDir(), "s"), 1)
		first, _ := s.Register(v, marker.IP, behaviorSandbox)
		second, err := s.Register(v, marker.Password, behaviorSandbox)
		testkit.Check(t, testkit.Works, err == nil && second == first && len(s.Entries()) == 1 && strings.Contains(first, "_ip_"),
			"first %q, second %q (%v)", first, second, err)
	})
	// Seen first as personal data, later as a password: it stays personal
	// and is never restored. The safe side.
	t.Run("personal first, secret later: stays personal", func(t *testing.T) {
		s := behaviorOpen(t, filepath.Join(t.TempDir(), "s"), 1)
		s.Register(v, marker.Email, behaviorSandbox)
		mk, _ := s.Register(v, marker.Password, behaviorSandbox)
		e, _ := s.Lookup(marker.FindAll(mk)[0].ID)
		testkit.Check(t, testkit.Works, e.Type.Personal(), "type %q", e.Type)
	})
	// Seen first as a password, later recognized as personal data (an
	// email address used as a password, then listed as an address): it
	// stays a password, so tool calls restore it. Debatable; the safer
	// reading of "personal data is never put back" is that personal wins.
	t.Run("secret first, personal later: should become personal", func(t *testing.T) {
		s := behaviorOpen(t, filepath.Join(t.TempDir(), "s"), 1)
		s.Register(v, marker.Password, behaviorSandbox)
		mk, _ := s.Register(v, marker.Email, behaviorSandbox)
		e, _ := s.Lookup(marker.FindAll(mk)[0].ID)
		testkit.Check(t, testkit.Wrong, e.Type.Personal(), "type stays %q", e.Type)
	})
	t.Run("case and whitespace make other values", func(t *testing.T) {
		s := behaviorOpen(t, filepath.Join(t.TempDir(), "s"), 1)
		forms := []string{v, strings.ToUpper(v), strings.ToLower(v), v + " ", v + "\n", v + "\r\n", " " + v, v + "\t"}
		seen := map[string]bool{}
		for _, f := range forms {
			mk, err := s.Register(f, marker.Password, behaviorSandbox)
			if err != nil {
				t.Fatal(err)
			}
			seen[mk] = true
			if e, _ := s.Lookup(marker.FindAll(mk)[0].ID); e.Value != f {
				t.Errorf("%q came back as %q", f, e.Value)
			}
		}
		testkit.Check(t, testkit.Works, len(seen) == len(forms), "%d markers for %d forms", len(seen), len(forms))
	})
	t.Run("the sandbox flag only ever turns on", func(t *testing.T) {
		s := behaviorOpen(t, filepath.Join(t.TempDir(), "s"), 1)
		mk, _ := s.Register(v, marker.Password, behaviorSandbox)
		s.Register(v, marker.Password, Origin{Source: SourceFile})
		e, _ := s.Lookup(marker.FindAll(mk)[0].ID)
		testkit.Check(t, testkit.Works, e.InSandbox && e.Source == SourceSandbox, "entry %+v", e.InSandbox)
	})
}

func TestBehaviorValueSizes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s")
	s := behaviorOpen(t, path, 1)
	t.Run("empty", func(t *testing.T) {
		_, err := s.Register("", marker.Password, behaviorSandbox)
		testkit.Check(t, testkit.Works, err != nil && len(s.Entries()) == 0, "err %v", err)
	})
	t.Run("one byte, any byte", func(t *testing.T) {
		for _, v := range []string{"x", " ", "\x00", "\xff"} {
			mk, err := s.Register(v, marker.Password, behaviorSandbox)
			e, _ := s.Lookup(marker.FindAll(mk + marker.Format("x", strings.Repeat("0", 32)))[0].ID)
			testkit.Check(t, testkit.Works, err == nil && e.Value == v, "%q: %v, stored %q", v, err, e.Value)
		}
	})
	t.Run("1 MB survives a reopen", func(t *testing.T) {
		big := strings.Repeat(testkit.Entropy(1024, 7), 1024)
		mk, err := s.Register(big, marker.PrivateKey, behaviorSandbox)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Flush(); err != nil {
			t.Fatal(err)
		}
		e, ok := behaviorOpen(t, path, 1).Lookup(marker.FindAll(mk)[0].ID)
		testkit.Check(t, testkit.Works, ok && e.Value == big, "found %v, %d bytes", ok, len(e.Value))
	})
	// Bytes that aren't UTF-8 are a value like any other in memory, but the
	// file is JSON: they come back as U+FFFD, under an ID that no longer
	// belongs to the value. Wanted: what was registered is what a reopened
	// store restores.
	t.Run("bytes that aren't UTF-8 survive a reopen", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "s")
		st := behaviorOpen(t, p, 1)
		v := "key-\xff\xfe-" + testkit.Entropy(8, 2)
		mk, _ := st.Register(v, marker.Password, behaviorSandbox)
		if err := st.Flush(); err != nil {
			t.Fatal(err)
		}
		e, _ := behaviorOpen(t, p, 1).Lookup(marker.FindAll(mk)[0].ID)
		testkit.Check(t, testkit.Wrong, e.Value == v, "%q came back as %q", v, e.Value)
	})
}

func TestBehaviorReopen(t *testing.T) {
	v := "Value-" + testkit.Entropy(12, 3)
	path := filepath.Join(t.TempDir(), "s")
	s := behaviorOpen(t, path, 1)
	mk, _ := s.Register(v, marker.Password, behaviorSandbox)
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	good, _ := os.ReadFile(path)

	t.Run("same key: same marker, nothing new", func(t *testing.T) {
		s2 := behaviorOpen(t, path, 1)
		ver := s2.Version()
		again, err := s2.Register(v, marker.Password, behaviorSandbox)
		testkit.Check(t, testkit.Works, err == nil && again == mk && s2.Version() == ver, "%q then %q (%v)", mk, again, err)
	})
	t.Run("another key on the same file: refused", func(t *testing.T) {
		_, err := Open(path, key(2), "c1")
		testkit.Check(t, testkit.Works, err != nil, "opened")
	})
	// Markers are only comparable under one key.
	t.Run("another key, another file: another marker for the same value", func(t *testing.T) {
		other, _ := behaviorOpen(t, filepath.Join(t.TempDir(), "s"), 2).Register(v, marker.Password, behaviorSandbox)
		testkit.Check(t, testkit.Works, other != mk, "the same marker under two keys")
	})
	t.Run("values registered but not flushed are gone", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "s")
		st := behaviorOpen(t, p, 1)
		m, _ := st.Register(v, marker.Password, behaviorSandbox)
		reopened := behaviorOpen(t, p, 1)
		testkit.Check(t, testkit.Works, !reopened.Registered(marker.FindAll(m)[0].ID), "found without a flush")
	})
	// A damaged file is refused whole, never read in part, never a panic.
	t.Run("truncated at every length", func(t *testing.T) {
		opened := 0
		p := filepath.Join(t.TempDir(), "s")
		for n := 0; n < len(good); n++ {
			os.WriteFile(p, good[:n], 0o600)
			if _, err := Open(p, key(1), "c1"); err == nil {
				opened++
			}
		}
		testkit.Check(t, testkit.Works, opened == 0, "%d truncated files opened", opened)
	})
	t.Run("one bit flipped at every byte", func(t *testing.T) {
		opened := 0
		p := filepath.Join(t.TempDir(), "s")
		for i := range good {
			bad := append([]byte(nil), good...)
			bad[i] ^= 0x01
			os.WriteFile(p, bad, 0o600)
			if _, err := Open(p, key(1), "c1"); err == nil {
				opened++
			}
		}
		testkit.Check(t, testkit.Works, opened == 0, "%d corrupted files opened", opened)
	})
	t.Run("bytes appended", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "s")
		os.WriteFile(p, append(append([]byte(nil), good...), 0), 0o600)
		_, err := Open(p, key(1), "c1")
		testkit.Check(t, testkit.Works, err != nil, "opened")
	})
	t.Run("a refused file is left as it was", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "s")
		os.WriteFile(p, good[:len(good)/2], 0o600)
		Open(p, key(1), "c1")
		after, _ := os.ReadFile(p)
		testkit.Check(t, testkit.Works, string(after) == string(good[:len(good)/2]), "the file changed")
	})
}

// Run with -race: many goroutines register overlapping values while others
// read and flush.
func TestBehaviorConcurrentRegister(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s")
	s := behaviorOpen(t, path, 1)
	const workers, values = 16, 200
	v0 := s.Version()
	markers := make([][]string, workers)
	var wg sync.WaitGroup
	for g := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			markers[g] = make([]string, values)
			for i := range values {
				typ := marker.Password
				if (g+i)%2 == 0 {
					typ = marker.Token
				}
				mk, err := s.Register(fmt.Sprintf("value-%04d", i), typ, Origin{Source: SourceSandbox, InSandbox: g%2 == 0})
				if err != nil {
					t.Error(err)
					return
				}
				markers[g][i] = mk
				switch i % 50 {
				case 0:
					s.Entries()
				case 1:
					if err := s.Flush(); err != nil {
						t.Error(err)
					}
				default:
					s.Lookup(marker.FindAll(mk)[0].ID)
					s.Version()
				}
			}
		}()
	}
	wg.Wait()
	same := true
	for g := 1; g < workers; g++ {
		for i := range values {
			same = same && markers[g][i] == markers[0][i]
		}
	}
	testkit.Check(t, testkit.Works, same, "goroutines got different markers for one value")
	testkit.Check(t, testkit.Works, len(s.Entries()) == values && s.Version() == v0+values,
		"%d entries, version moved by %d, want %d", len(s.Entries()), s.Version()-v0, values)
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	testkit.Check(t, testkit.Works, len(behaviorOpen(t, path, 1).Entries()) == values, "the reopened store differs")
}
