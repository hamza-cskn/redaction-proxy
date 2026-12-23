package gitexec

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"redactproxy/internal/fsproj"
)

// The user's own ./gradlew runs gradle-wrapper.jar, and no diff shows what that
// does. The projection takes none from the sandbox that Gradle hasn't published.
// But git writes one as well: "git mv" gives that name to any file, and a
// checkout has the one of its commit. So behind a command only those stay that
// Gradle published, and those that stood on this disk before a command: the user
// put them there, and maybe has a build of his own.
//
// So it is with a directory that the user's git takes for a repository, and with
// the config and hooks in it, which say what git runs there: the projection makes
// none (fsproj.Repository), but "git mv" puts two halves together, and a branch
// has a whole one.
type wrappers struct {
	mu    sync.Mutex
	own   map[[sha256.Size]byte]bool
	known map[string][]string // by repository, the paths of those that git may not have
}

// publishedJar reports whether b is one of Gradle's. The tests have their own.
var publishedJar = fsproj.PublishedWrapper

// jar is a file on the disk that the user's ./gradlew or git runs, or runs what
// it names.
type jar struct {
	repo string // the directory that git takes for a repository; "": a wrapper
	link string // where it leads: what is there can change later
	mode fs.FileMode
	b    []byte
}

func (j jar) sum() [sha256.Size]byte { return sha256.Sum256(append([]byte(j.link+"\x00"), j.b...)) }

// jars returns these files in the repository in root by their path, and the
// directories in it that are repositories themselves. Git lists where it writes.
// The others, of a directory that a .gitignore names, are looked for once, or now
// (all).
func (s *Server) jars(ctx context.Context, root string, all bool) (jars map[string]jar, repos map[string]bool) {
	isJar := func(p string) bool { return strings.EqualFold(filepath.Base(p), fsproj.WrapperJar) } // some disks don't tell the case
	w := &s.wrappers
	if _, looked := w.known[root]; all || !looked {
		var found []string
		filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			switch {
			case err != nil:
			case d.IsDir() && d.Name() == ".git":
				return filepath.SkipDir
			case fsproj.Named(d.Name(), "HEAD"):
				found = append(found, filepath.Dir(p)) // a repository, perhaps
			case !d.IsDir() && isJar(p):
				found = append(found, p)
			}
			return nil
		})
		w.known[root] = found
	}
	jars, repos = map[string]jar{}, map[string]bool{}
	add := func(p, repo string) {
		j := jar{repo: repo}
		j.link, _ = os.Readlink(p)
		if fi, err := os.Stat(p); err == nil {
			j.mode = fi.Mode().Perm()
		}
		var err error
		if j.b, err = os.ReadFile(p); err == nil || j.link != "" { // where it leads can be made later
			jars[p] = j
		}
	}
	look := func(dir string) {
		if repos[dir] || !fsproj.Repository(fsproj.Has(os.Lstat, dir)) {
			return
		}
		repos[dir] = true
		for _, name := range fsproj.RunByGit {
			filepath.WalkDir(filepath.Join(dir, name), func(p string, d fs.DirEntry, err error) error {
				switch {
				case err != nil:
				case d.IsDir() && name != "hooks": // no config
					return filepath.SkipDir
				case !d.IsDir() && filepath.Ext(p) != ".sample": // git runs no hook of that name
					add(p, dir)
				}
				return nil
			})
		}
	}
	for _, p := range w.known[root] {
		if isJar(p) {
			add(p, "")
		} else {
			look(p)
		}
	}
	out, _ := s.command(ctx, root, []string{"ls-files", "-z"}).Output()
	looked := map[string]bool{}
	for _, f := range strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00") {
		if isJar(f) {
			add(filepath.Join(root, f), "")
		}
		for at := f; !looked[at]; at = path.Dir(at) {
			looked[at] = true
			if fsproj.Named(path.Base(at), fsproj.InRepository...) {
				look(filepath.Join(root, path.Dir(at)))
			}
		}
	}
	return jars, repos
}

// guardJars is run, which has git write files below root, and takes back those of
// jars that can't stay. all is set for a command that writes files which git
// doesn't list.
func (s *Server) guardJars(ctx context.Context, root string, all bool, run func() error, stderr io.Writer) error {
	ctx = context.WithoutCancel(ctx) // git may have written until then
	w := &s.wrappers
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.own == nil {
		w.own, w.known = map[[sha256.Size]byte]bool{}, map[string][]string{}
	}
	before, repos := s.jars(ctx, root, all)
	for _, j := range before {
		w.own[j.sum()] = true
	}
	err := run()
	after, _ := s.jars(ctx, root, all)
	for _, p := range slices.Sorted(maps.Keys(after)) {
		j, why := after[p], "a Gradle wrapper jar that is not in the list of published ones; not written. The user can check it out on the host"
		if w.own[j.sum()] || j.link == "" && publishedJar(j.b) {
			continue
		}
		if j.repo != "" && !repos[j.repo] { // there was none: it doesn't become one
			if errors.Is(os.Remove(filepath.Join(j.repo, "HEAD")), fs.ErrNotExist) {
				continue // this was said
			}
			p, why = j.repo, "a folder that git takes for a repository, where the user's own git would run what its config and hooks name; "+
				"its HEAD is not written. The user can look at them, and check it out on the host"
		} else {
			os.Remove(p)
			if old := before[p]; old.link != "" {
				os.Symlink(old.link, p)
			} else if old.b != nil {
				os.WriteFile(p, old.b, old.mode)
			}
			if j.repo != "" {
				why = "the user's own git would run what this file names, as it takes the folder for a repository; " +
					"not written. The user can look at it, and check it out on the host"
			}
		}
		rel, _ := filepath.Rel(root, p)
		fmt.Fprintf(stderr, "redactproxy: %s: %s\n", rel, why)
		s.cfg.Log.Warn("what git wrote was taken back", "why", why)
	}
	return err
}
