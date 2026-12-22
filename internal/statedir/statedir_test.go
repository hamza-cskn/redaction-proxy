package statedir

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"testing/fstest"
)

// Each file the launcher writes tells the directory it lies in, whatever
// that is called; a project's own file of the same name doesn't.
func TestHolds(t *testing.T) {
	hex := strings.Repeat("0123456789abcdef", 4)
	files := fstest.MapFS{}
	for name, text := range map[string]string{
		"proj/main.go":                          "package main\n",
		"old/container-id":                      "rp-0123456789ab\n",
		"old/trash/20261222T101112/app/.env":    "A=1\n",
		"copy/store.bin":                        "RPSTORE1\x00\x01\x02",
		"copy/ui-password":                      hex[:48] + "\n",
		"ca/ca.bin":                             "RPCA0001\x00\x01\x02",
		"shout/CONTAINER-ID":                    "rp-0123456789ab\n",
		"home/.redactproxy/rp-x-123456/audit":   "{}\n",
		"home/.RedactProxy/policy.json":         "{}\n",
		"backup/store-key":                      hex + "\n",
		"backup/notes.txt":                      "x\n",
		"docker/container-id":                   "f00dcafe0123\n",
		"model/store.bin":                       "\x89HDF\r\n",
		"certs/ca.bin":                          "0\x82\x01\x0a",
		"shop/store-key":                        "aisle 4\n",
		"docs/redactproxy/container-id/read.md": "rp-0123456789ab\n",
	} {
		files[name] = &fstest.MapFile{Data: []byte(text)}
	}
	for f, want := range map[string]string{
		"proj/main.go":                        "",
		"old/container-id":                    "old",
		"old/trash/20261222T101112/app/.env":  "old",
		"old":                                 "old",
		"copy/ui-password":                    "copy",
		"ca/ca.bin":                           "ca",
		"home/.redactproxy/rp-x-123456/audit": "home/.redactproxy",
		"home/.RedactProxy/policy.json":       "home/.RedactProxy",
		"home":                                "",
		// The key's file alone, not what lies beside it.
		"backup/store-key": "backup/store-key",
		"backup/notes.txt": "",
		// A project's own files.
		"docker/container-id":                   "",
		"model/store.bin":                       "",
		"certs/ca.bin":                          "",
		"shop/store-key":                        "",
		"docs/redactproxy/container-id/read.md": "",
		"gone/away":                             "",
	} {
		if got := Holds(files, f); got != want {
			t.Errorf("%s: %q, want %q", f, got, want)
		}
	}
	// The directory itself, as a workspace.
	if sub, _ := files.Sub("old"); Holds(sub, "trash/20261222T101112/app/.env") != "." {
		t.Error("a state directory given as the root isn't told")
	}
	// A filesystem that folds case finds the file under its own name; one
	// that doesn't has another name for it. Mark takes both.
	if !Mark("CONTAINER-ID", []byte("rp-0123456789ab\n")) || !Mark("Store.bin", []byte("RPSTORE1")) || Mark("container-id", []byte("rp-0123456789ab and more")) {
		t.Error("a mark by its name")
	}
}

// What has the name but is no file is not read: opening a FIFO waits for a
// writer.
func TestHoldsReadsFilesOnly(t *testing.T) {
	dir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dir, IDFile), 0o600); err != nil {
		t.Skip(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "store.bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := Holds(os.DirFS(dir), "x"); got != "" {
		t.Errorf("%q", got)
	}
}
