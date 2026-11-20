package main

import (
	"bytes"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// What discover -out writes is what the proxy's -declared-file reads.
func TestDiscoverOutIsADeclaredFile(t *testing.T) {
	ws, dir := t.TempDir(), t.TempDir()
	write(t, ws, ".env", "DB_PASSWORD=hunter22-pw\nAPI_TOKEN=\"quoted token \\\" one\"\nAPP_NAME=shop\n")
	out := filepath.Join(dir, "declared.json")
	var stdout bytes.Buffer
	if err := discoverCmd([]string{"-workspace", ws, "-out", out}, &stdout, nil); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stdout.String(), "hunter22-pw") {
		t.Fatalf("a value was printed: %s", stdout.String())
	}
	if fi, err := os.Stat(out); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", fi, err)
	}
	key := write(t, dir, "store.key", strings.Repeat("ab", 32))
	cfg, _, err := parse(slog.New(slog.NewTextHandler(io.Discard, nil)), []string{"-store-key-file", key, "-declared-file", out})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(cfg.Declared, "hunter22-pw") || len(cfg.Declared) != 2 {
		t.Fatalf("declared: %d values", len(cfg.Declared))
	}
	if err := discoverCmd([]string{"-workspace", ws, "-out", out}, io.Discard, nil); err == nil {
		t.Fatal("an existing file was overwritten")
	}
}
