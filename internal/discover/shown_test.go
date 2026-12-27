package discover

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestCountShown(t *testing.T) {
	root := t.TempDir()
	for _, f := range []string{"demo/seeds/a.sql", "demo/seeds/eu/b.sql", "demo/readme.md", "e2e/eu/users.sql", "e2e/us/users.sql", "e2e/us/orders.sql",
		"node_modules/x/demo/seeds/c.sql", "a.sql"} {
		if err := os.MkdirAll(filepath.Join(root, filepath.Dir(f)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, f), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := CountShown(root, []string{"demo/seeds/", "e2e/*/users.sql", "*.sql", "nothing/", "**"})
	if want := []int{2, 2, 1, 0, 0}; err != nil || !slices.Equal(got, want) {
		t.Errorf("CountShown = %v, %v, want %v", got, err, want)
	}
}
