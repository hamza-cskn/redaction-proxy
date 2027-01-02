package launch

import (
	"bytes"
	"context"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"

	"redactproxy/internal/database"
	"redactproxy/internal/fsproj"
	"redactproxy/internal/scrub"
	"redactproxy/internal/store"
)

// The proxy tells which databases the project's files name, once it has read
// them all: minutes after the start in a large project. The launcher asks about
// them with its other questions, so it reads the files for that alone, in the
// proxy's way (fsproj.Databases), before anything is made.

// maxNamed is how many files the launcher reads for it at most. A workspace
// with more is asked about what the first ones name.
const maxNamed = 100000

// namedDatabase is a database that a file names, and when that file changed.
type namedDatabase struct {
	database.Named
	changed store.Changed
}

// namedDatabases returns the databases that the workspace's files name, each
// once, with the first file that does. also are files that git ignores and
// the sandbox may get: the settings files that the start asks about, whose
// database is the one that the program uses.
func namedDatabases(ctx context.Context, workspace string, also []string) (out []namedDatabase) {
	root, err := os.OpenRoot(workspace)
	if err != nil {
		return nil
	}
	defer root.Close()
	// What is behind a link is read as text of nobody's.
	read := func(f string) ([]byte, fs.FileInfo) {
		fi, err := root.Lstat(f)
		if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxSettingsFile {
			return nil, nil
		}
		b, err := root.ReadFile(f)
		if err != nil || bytes.IndexByte(b, 0) >= 0 || !utf8.Valid(b) { // text only, as the proxy reads it
			return nil, nil
		}
		return b, fi
	}
	// A large project has tens of thousands of files, and this is before every start.
	files := workspaceFiles(ctx, workspace)
	for _, f := range also {
		if !slices.Contains(files, f) {
			files = append(files, f)
		}
	}
	type found struct {
		names   []database.Named
		changed store.Changed
	}
	of := make([]found, len(files))
	var next atomic.Int64
	var wg sync.WaitGroup
	for range min(runtime.GOMAXPROCS(0), 8) {
		wg.Go(func() {
			for i := int(next.Add(1)) - 1; i < len(files) && ctx.Err() == nil; i = int(next.Add(1)) - 1 {
				f := files[i]
				b, fi := read(f)
				if fi == nil {
					continue
				}
				env := func() string { b, _ := read(path.Join(path.Dir(f), ".env")); return string(b) }
				of[i] = found{fsproj.Databases(f, b, env), store.ChangedOf(fi)}
			}
		})
	}
	wg.Wait()
	seen := map[database.Address]bool{}
	for _, f := range of {
		for _, n := range f.names {
			if !seen[n.Address] {
				seen[n.Address] = true
				out = append(out, namedDatabase{n, f.changed})
			}
		}
	}
	return out
}

// workspaceFiles are the files of the workspace that the sandbox gets, by
// path, sorted: what git doesn't ignore and the secret files that it does, or
// every file where there is no git.
func workspaceFiles(ctx context.Context, workspace string) (files []string) {
	if fi, err := os.Lstat(filepath.Join(workspace, ".git")); err == nil && fi.IsDir() {
		out, err := hostGit(ctx, workspace, nil, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
		if err == nil {
			files = strings.Split(string(out), "\x00")
			out, _ = hostGit(ctx, workspace, nil, "ls-files", "-z", "--others", "--ignored", "--exclude-standard", "--directory")
			for f := range strings.SplitSeq(string(out), "\x00") {
				if scrub.SecretFile(f) {
					files = append(files, f)
				}
			}
			files = slices.DeleteFunc(files, func(f string) bool { return f == "" || strings.HasSuffix(f, "/") })
			slices.Sort(files)
			files = slices.Compact(files)
			return files[:min(len(files), maxNamed)]
		}
	}
	filepath.WalkDir(workspace, func(p string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
		case d.IsDir() && (d.Name() == ".git" || d.Name() == "node_modules"):
			return fs.SkipDir
		case len(files) >= maxNamed:
			return fs.SkipAll
		case d.Type().IsRegular():
			if rel, err := filepath.Rel(workspace, p); err == nil {
				files = append(files, filepath.ToSlash(rel))
			}
		}
		return nil
	})
	slices.Sort(files)
	return files
}
