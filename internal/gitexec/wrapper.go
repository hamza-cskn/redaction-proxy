package gitexec

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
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
type wrappers struct {
	mu    sync.Mutex
	own   map[[sha256.Size]byte]bool
	known map[string][]string // by repository, the paths of those that git may not have
}

// publishedJar reports whether b is one of Gradle's. The tests have their own.
var publishedJar = fsproj.PublishedWrapper

// jar is a wrapper on the disk.
type jar struct {
	link string // where it leads: what is there can change later
	b    []byte
}

func (j jar) sum() [sha256.Size]byte { return sha256.Sum256(append([]byte(j.link+"\x00"), j.b...)) }

// jars returns the wrappers in the repository in root by their path. Git lists
// those that it writes. The others, of a directory that a .gitignore names, are
// looked for once, or now (all).
func (s *Server) jars(ctx context.Context, root string, all bool) map[string]jar {
	w := &s.wrappers
	if _, looked := w.known[root]; all || !looked {
		var found []string
		filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			switch {
			case err != nil:
			case d.IsDir() && d.Name() == ".git":
				return filepath.SkipDir
			case !d.IsDir() && strings.EqualFold(d.Name(), fsproj.WrapperJar): // some disks don't tell the case
				found = append(found, p)
			}
			return nil
		})
		w.known[root] = found
	}
	paths := w.known[root]
	out, _ := s.command(ctx, root, []string{"ls-files", "-z", "--", ":(icase,glob)**/" + fsproj.WrapperJar}).Output()
	for _, p := range strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00") {
		paths = append(paths[:len(paths):len(paths)], filepath.Join(root, p))
	}
	jars := map[string]jar{}
	for _, p := range paths {
		if b, err := os.ReadFile(p); err == nil {
			link, _ := os.Readlink(p)
			jars[p] = jar{link: link, b: b}
		}
	}
	return jars
}

// guardJars is run, which has git write files below root, and takes back the
// wrappers that can't stay. all is set for a command that writes files which git
// doesn't list.
func (s *Server) guardJars(ctx context.Context, root string, all bool, run func() error, stderr io.Writer) error {
	ctx = context.WithoutCancel(ctx) // git may have written until then
	w := &s.wrappers
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.own == nil {
		w.own, w.known = map[[sha256.Size]byte]bool{}, map[string][]string{}
	}
	before := s.jars(ctx, root, all)
	for _, j := range before {
		w.own[j.sum()] = true
	}
	err := run()
	for p, j := range s.jars(ctx, root, all) {
		if w.own[j.sum()] || j.link == "" && publishedJar(j.b) {
			continue
		}
		os.Remove(p)
		if old := before[p]; old.link != "" {
			os.Symlink(old.link, p)
		} else if old.b != nil {
			os.WriteFile(p, old.b, 0o644)
		}
		rel, _ := filepath.Rel(root, p)
		fmt.Fprintf(stderr, "redactproxy: %s: a Gradle wrapper jar that is not in the list of published ones; not written. The user can check it out on the host\n", rel)
		s.cfg.Log.Warn("a Gradle wrapper that git wrote was taken back: it is not in the list of published ones")
	}
	return err
}
