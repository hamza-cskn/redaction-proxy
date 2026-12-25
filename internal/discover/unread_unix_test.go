//go:build linux || darwin

package discover

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"redactproxy/internal/detect"
	"redactproxy/internal/testkit"
)

// The data of a database in a container (./data/postgres) belongs to another user. The
// launcher ended there with "permission denied", as for a file it can't read or one
// that a reader panics on (the second review's finding 2).
func TestWhatCannotBeRead(t *testing.T) {
	if !testkit.InChild(t) {
		return
	}
	testkit.AsOrdinaryUser(t)
	defer func(was func(string, []byte) []Finding) { readers["json"] = was }(readers["json"])
	readers["json"] = func(rel string, b []byte) []Finding {
		if strings.Contains(string(b), "none of ours") {
			return []Finding{{Value: string(b[len(b)+1:])}}
		}
		return settings(rel, b)
	}
	root := t.TempDir()
	pw := testkit.Entropy(20, 9925)
	const named = "ayse.yilmaz" + "@" + "corp-tools.io"
	const closed = "data/postgres-" + named
	for f, c := range map[string]string{
		closed + "/.env": "", "data/redis/.env": "A_PASSWORD=" + pw + "a\n", "mine/.env": "", "mine/x-" + named: "",
		"net/appsettings.json": `{"none of ours": 1}`, "other/appsettings.json": `{"DbPassword": "` + pw + `b"}`, ".env": "A_PASSWORD=" + pw + "c\n",
	} {
		at := filepath.Join(root, f)
		if err := errors.Join(os.MkdirAll(filepath.Dir(at), 0o755), os.WriteFile(at, []byte(c), 0o644)); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{closed, "mine/.env"} {
		if err := os.Chmod(filepath.Join(root, f), 0); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { os.Chmod(filepath.Join(root, closed), 0o755) })
	found, unread, err := Search(root)
	var values, left []string
	for _, f := range found {
		values = append(values, strings.TrimPrefix(f.Value, pw)+" "+f.Source)
	}
	for _, u := range unread {
		why := "?"
		var failed *detect.Failed
		if u.Err == error(syscall.EACCES) {
			why = "forbidden"
		} else if errors.As(u.Err, &failed) {
			why = "failed"
		}
		left = append(left, u.Path+" "+why)
	}
	if want := []string{"c .env", "a data/redis/.env", "b other/appsettings.json"}; err != nil || !slices.Equal(values, want) {
		t.Errorf("found %q, want %q; %v", values, want, err)
	}
	if want := []string{closed + " forbidden", "mine/.env forbidden", "net/appsettings.json failed"}; !slices.Equal(left, want) {
		t.Errorf("left out %q, want %q", left, want)
	}
	if names, err := Names(root); err != nil || !slices.Equal(names, []string{closed, "mine/x-" + named}) {
		t.Errorf("names %q, %v", names, err)
	}
	// Without the project itself there is nothing to go on with.
	if err := os.Chmod(root, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(root, 0o755) })
	if _, err := Dir(root); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("a project that can't be read: %v", err)
	}
	if _, err := Names(root); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("a project that can't be read, for its names: %v", err)
	}
}
