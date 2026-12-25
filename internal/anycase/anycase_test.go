package anycase

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIs(t *testing.T) {
	for _, c := range []struct {
		name string
		is   bool // one of the names below
	}{
		{"config", true}, {"CONFIG", true}, {"Config", true}, {"con\ufb01g", true}, {"CON\ufb01G.Worktree", true}, {"con\u200cfig", true},
		{"config.", true}, {"config ", true}, {"config. .", true}, {"config::$DATA", true}, {"config:x", true}, {"config.worktree", true},
		{"hoo\u212as", true}, {"hook\u017f", true}, {".pnpm-\ufb06ore", true}, {".pnpm-\ufb05ore", true}, {"\ufeff.GIT", true},
		{"gradle-wrapper\u200d.JAR", true},
		{"", false}, {"configs", false}, {"onfig", false}, {".config", false}, {"config.x", false}, {"hook", false}, {".g\u0131t", false}, {".g\u0130t", false},
		{"\uff0egit", false}, {"gradle\u2010wrapper.jar", false}, {":config", false},
	} {
		if got := Is(c.name, "config", "config.worktree", "hooks", ".pnpm-store", ".git", "gradle-wrapper.jar"); got != c.is {
			t.Errorf("%+q: %v, want %v", c.name, got, c.is)
		}
	}
}

// pairs are names that are one file's on a Mac's disk, APFS as Apple formats it,
// or are not (macOS 26).
var pairs = []struct {
	a, b string
	one  bool
}{
	{"Readme.md", "README.MD", true}, {"config", "con\ufb01g", true}, {"hooks", "hoo\u212aS", true}, {"hooks", "hook\u017f", true},
	{"stra\u00dfe", "STRASSE", true}, {"stra\u00dfe", "stra\u1e9ee", true}, {"o\ufb03ce", "OFFICE", true}, {"o\ufb04", "offl", true},
	{"\ufb02y", "FLY", true}, {"la\ufb05", "last", true}, {"la\ufb06", "last", true},
	{"\u00c9t\u00e9", "\u00e9T\u00c9", true}, {"\u03a3", "\u03c2", true}, {"\u03c3", "\u03c2", true}, {"\u2126", "\u03c9", true}, {"\u212b", "\u00e5", true},
	{"\u0131x", "ix", false}, {"\u0131x", "Ix", false}, {"\u0130zin.md", "izin.md", false}, {"a.md", "a\u200c.md", false}, {"a.md", "a.md.", false},
}

func TestFold(t *testing.T) {
	for _, p := range pairs {
		if got := Fold(p.a) == Fold(p.b); got != p.one {
			t.Errorf("%+q and %+q: one name: %v, want %v", p.a, p.b, got, p.one)
		}
	}
	for s, want := range map[string]string{"a/B.txt": "a/b.txt", "": "", "\u212aEY/con\ufb01g": "key/config"} {
		if got := Fold(s); got != want {
			t.Errorf("%+q: %+q, want %+q", s, got, want)
		}
	}
}

// On a disk that doesn't tell case apart itself: the pairs are what it says.
func TestFoldOnThisDisk(t *testing.T) {
	dir := t.TempDir()
	found := func(made, asked string) bool {
		at := filepath.Join(dir, made)
		if err := os.WriteFile(at, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		defer os.Remove(at)
		_, err := os.Lstat(filepath.Join(dir, asked))
		return err == nil
	}
	if !found("Readme.md", "README.MD") {
		t.Skip("this disk tells case apart")
	}
	for _, p := range pairs {
		if got := found(p.a, p.b); got != p.one {
			t.Errorf("%+q is found by %+q: %v", p.a, p.b, got)
		}
	}
}
