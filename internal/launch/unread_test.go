package launch

import (
	"io/fs"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"redactproxy/internal/detect"
	"redactproxy/internal/discover"
	"redactproxy/internal/testkit"
)

// A file that only the search before the start fails on goes into the sandbox, so the
// user is told. What can't be opened doesn't, and git may ignore it. One that is too long
// doesn't either, but nobody would know why its values are in clear elsewhere.
func TestUnreadBeforeTheStart(t *testing.T) {
	failed := func() (err error) {
		defer detect.Caught(&err)
		panic("in a reader")
	}()
	var log strings.Builder
	Deps{Log: &log}.unread("/mnt/data", []discover.Unread{{Path: "a/.env", Err: failed}, {Path: "db", Err: fs.ErrPermission}, {Path: "b/.env", Err: discover.ErrLong}})
	want := `^warning: /mnt/data/a/\.env can't be searched before the start \(a reader failed at launch/unread_test\.go:[0-9]+: a string\): what is secret in it may show in other files\.` +
		"\n" + `warning: /mnt/data/b/\.env can't be searched before the start \(longer than 16 MiB\): what is secret in it may show in other files\.` + "\n$"
	if !regexp.MustCompile(want).MatchString(log.String()) {
		t.Errorf("%q, want %s", log.String(), want)
	}
}

// What the user lets in by name isn't left out without a word if a reader fails on it:
// the start ends, and says which one it is.
func TestWhatIsLetInAndCannotBeSearched(t *testing.T) {
	const failsOn = "no reader gets through this"
	pw := testkit.Entropy(20, 9945)
	file := filepath.Join(t.TempDir(), "notes.txt")
	write(t, file, "password: "+pw+"\n"+failsOn+"\n")
	for what, c := range map[string]struct {
		cfg   Config
		named string
	}{
		"a file":     {cfg: Config{Mounts: map[string]string{"/home/sandbox/notes.txt": file}}, named: "launch: " + file},
		"a variable": {cfg: Config{Env: []string{"FINE", "NOTES"}}, named: "scrub: NOTES"},
	} {
		for why, fails := range map[string]func(text string) []detect.Finding{
			`store: invalid type ""`:                                     func(text string) []detect.Finding { return []detect.Finding{{End: 1, Value: text[:1]}} },
			`a reader failed at launch/unread_test\.go:[0-9]+: a string`: func(text string) []detect.Finding { panic(text) },
		} {
			c.cfg.StateDir = t.TempDir()
			c.cfg.also = func(text string) []detect.Finding {
				if strings.Contains(text, failsOn) {
					return fails(text)
				}
				return nil
			}
			getenv := func(name string) string { return map[string]string{"FINE": "fine", "NOTES": pw + " " + failsOn}[name] }
			_, err := scrubAll(c.cfg, make([]byte, 32), "c", proxyCA(t), getenv, &strings.Builder{})
			want := "^" + regexp.QuoteMeta(c.named+" can't be searched for secrets, and the sandbox may not have it as it is: ") + why + "$"
			if err == nil || !regexp.MustCompile(want).MatchString(err.Error()) {
				t.Errorf("%s: %v, want %s", what, err, want)
			}
		}
	}
}
