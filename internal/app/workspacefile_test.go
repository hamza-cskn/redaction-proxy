package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/store"
)

// The console reads a settings file of the workspace, when it says whether the
// same file names the place that a secret would go to, and nothing else.
func TestWorkspaceFile(t *testing.T) {
	outside := t.TempDir()
	dir := filepath.Join(outside, "ws")
	for file, text := range map[string]string{
		"ws/.env": "SMTP_HOST=smtp.mail.example", "ws/conf/app.yml": "a: b", "ws/dump.sql": strings.Repeat("x", 1<<20+1), "other/.env": "A=b",
	} {
		file = filepath.Join(outside, file)
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	at := time.Now().Add(-time.Hour)
	if err := os.Chtimes(filepath.Join(dir, ".env"), at, at); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../other/.env", filepath.Join(dir, "link")); err != nil {
		t.Skip(err)
	}
	read := workspaceFile(dir)
	fi, _ := os.Stat(filepath.Join(dir, ".env"))
	if text, changed, err := read(".env"); err != nil || string(text) != "SMTP_HOST=smtp.mail.example" || changed != store.ChangedOf(fi) || changed == (store.Changed{}) {
		t.Errorf("%q, %v, %v", text, changed, err)
	}
	if text, _, err := read("conf/app.yml"); err != nil || string(text) != "a: b" {
		t.Errorf("%q, %v", text, err)
	}
	for _, name := range []string{"", ".", "conf", "none", "dump.sql", "link", "../other/.env", filepath.Join(outside, "other/.env"), "env:A"} {
		if text, _, err := read(name); err == nil || text != nil {
			t.Errorf("%q was read: %.20q", name, text)
		}
	}
}
