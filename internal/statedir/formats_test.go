package statedir_test

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"redactproxy/internal/ca"
	"redactproxy/internal/marker"
	"redactproxy/internal/statedir"
	"redactproxy/internal/store"
)

// The store and the CA as this program writes them tell their directory, each
// alone: with a new format they have to go on doing so.
func TestTellsWhatTheProxyWrites(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	for name, write := range map[string]func(path string) error{
		"store.bin": func(path string) error {
			st, err := store.Open(path, key, "c1")
			if err == nil {
				_, err = st.Register("a value", marker.Password, store.Origin{Source: store.SourceFile, Ref: "test"})
			}
			if err == nil {
				err = st.Flush()
			}
			return err
		},
		"ca.bin": func(path string) error { _, err := ca.LoadOrCreate(path, key); return err },
	} {
		dir := t.TempDir()
		if err := write(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
		if got := statedir.Holds(os.DirFS(dir), "."); got != "." {
			b, _ := os.ReadFile(filepath.Join(dir, name))
			t.Errorf("%s doesn't tell: it begins with %q", name, b[:min(len(b), 12)])
		}
	}
}
