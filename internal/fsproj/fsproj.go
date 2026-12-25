// Package fsproj is the proxy's filesystem face (brief §5.3): the sandbox
// sees a scrubbed projection of the workspace, never the workspace itself.
//
// Inward, every projected file is redacted, its name too, and the real .git,
// ignored paths and encoded containers are withheld. Outward, a file the
// sandbox changed goes back to the real disk by a line merge: lines the
// sandbox kept are copied from the real file byte for byte, and only lines
// it wrote are looked at. Those may not hold a dictionary value in clear
// (that is a leak or a guess: the write is refused and an alarm raised), and
// a marker in them becomes its value only if the file holds that value
// (invariant 4): the value was in the file when it was projected, the file
// is an untracked secret file, or the value is an identifier the repository
// already contains. Any other marker stays a marker on the real disk. Text
// too large for a marker is only in the real file, and stays there (cut.go).
//
// Every real-side path is opened through an os.Root: nothing the sandbox
// names can lead out of the workspace, through ".." or a symlink.
package fsproj

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"redactproxy/internal/alarm"
	"redactproxy/internal/anycase"
	"redactproxy/internal/database"
	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/scrub"
	"redactproxy/internal/standin"
	"redactproxy/internal/statedir"
	"redactproxy/internal/store"
)

// Config configures a projector.
type Config struct {
	Real  string // the real workspace
	Proj  string // the projection the sandbox mounts
	State string // the proxy's state directory: trash/ and conflicts/
	// Name is empty for the workspace. For a directory projected beside it
	// (launch -mount), it is the path the sandbox knows it by: its files
	// are named under it in events, origins, the trash and the conflicts.
	Name string
	// Databases is told which databases the files name, before the first sandbox of all;
	// nil: nobody asks.
	Databases func([]database.Named)
	// Git runs git in the real workspace, and no program that a repository's
	// settings name; nil when it is not a repository.
	Git     func(ctx context.Context, args ...string) ([]byte, error)
	Engine  *detect.Engine
	Store   *store.Store
	Alarms  *alarm.Bus
	Log     *slog.Logger
	MaxFile int64         // larger files are withheld; default 16 MiB
	Every   time.Duration // the sync interval; default 1s
}

// Projector keeps the projection and the workspace in step. Sync is not
// safe for concurrent use; Run calls it in one goroutine.
type Projector struct {
	cfg     Config
	real    *os.Root
	proj    *os.Root
	mu      sync.Mutex
	byReal  map[string]*entry // real path → entry
	byProj  map[string]*entry // projected path → entry
	local   map[string]bool   // projected paths that stay in the sandbox
	held    map[string]bool   // identifier marker IDs the repository contains
	clear   map[string]bool   // marker IDs of stale values: whether the sandbox reads them (readInClear)
	lists   map[string]bool   // files named as PgBouncer's list of users (findLists), by anycase.Fold; false: not any more
	version uint64            // the store's version at the last re-scrub
	moves   uint64            // and Store.Moves when all files were settled
	// names is what guesses took in the code, during the first projection
	// alone (learnNames).
	names map[string]marker.Type
	// deleted: the text behind the cuts of files the sandbox deleted, by
	// projected path. An editor may delete a file to write it anew.
	deleted map[string]map[string]string
	quiet   time.Duration // how long a change that can't be taken is left alone (refused)
	said    time.Time     // when step last said how far it is
	due     chan struct{} // that time is over for one
	// waiting has the new files of the sandbox's that may not be finished, or
	// could not be written, by projected path (stays, sandboxNew).
	waiting map[string]*entry
	// unfinished has the changes that the last pass let wait, by the projection's
	// file. left is what the list says of the files that the sandbox alone has
	// (noteLeft), and leftErr why it could not be written. first: the session
	// before wrote it, and Initial goes by it; aside are the files it has set
	// aside until then, and why.
	unfinished map[string]*entry
	left       map[string]leftover
	leftErr    error
	first      bool
	aside      map[string]string
	late       []string // written in this pass, and not in one before
	// undone is what failed in this pass and why, by real path, undoneBefore what
	// did in the one before (tellUndone).
	undone, undoneBefore map[string][2]string
	// failures are the files that a reader fails on (search).
	failures map[string]failure
	// told has the events of this pass: the file, the kind and the marker.
	// toldBefore those of the passes before it for what is undone since then.
	told, toldBefore map[[3]string]bool
	// coverOwner is what covers begin with, and whose they are: of all values
	// in the store at its version coversAt (covers).
	coverOwner map[string][]store.Entry
	coversAt   uint64
	// What the covers that stand after some bytes begin with, and what those
	// before some end with (piece).
	coversAfter, coversBefore map[uint64]map[string]bool
	// lines is what the sandbox has seen of the lines with a value (noteLines);
	// nil during the first projection. unasked: not in all files (askAll).
	lines   lines
	unasked bool
	// inURLs are the lines in which URLs have a password that needs escapes, by the
	// marker ID of what a program reads there (noteURLs).
	inURLs map[string][]urlLine
	// byGit is what git did for the sandbox, until a pass has taken it over
	// (WhileGit).
	byGit       *gitsWork
	forVersions time.Duration // forVersions, but for tests
	// kept are the directories of the projection that outlived the last
	// launch, until the sandbox starts (keptDirs).
	kept []string
	// own are the proxy's own directories in the workspace (workspaceSet).
	own []string
	// repos are the directories that git takes for repositories, or did (repoOf),
	// and whether the user knows that something stays out of one (staysOut).
	repos map[string]bool
	// folds says of the repositories asked so far whether case tells names apart
	// (foldsCase), noCase whether it does on the user's disk (anyCase).
	folds  map[string]bool
	noCase *bool
	// disk has the names on the user's disk of the files that the sandbox has by
	// another one, gits those that the repository has, and calls the sandbox's names
	// by git's. gitHad is what git listed in the last pass, if the disk can have
	// other names for it (named).
	disk, gits, calls map[string]string
	gitHad            map[string]fileInfo
	// Withheld lists the real paths that were not projected and why.
	Withheld map[string]string
}

type kind int

const (
	kindText kind = iota
	kindBinary
	kindLink
)

// entry is one projected file.
type entry struct {
	real, proj string
	kind       kind
	mode       fs.FileMode
	r0, p0     []byte          // real and projected content at the last sync, as a text
	enc        encoding        // how that stands in the two files
	ends       []int           // where in r0 the text each line of p0 stands for ends; nil: p0 is r0
	vals       []value         // where in r0 the values are that p0 has markers of
	rKey, pKey statKey         // their stat at the last sync
	holders    map[string]bool // marker IDs the file held when projected
	secret     bool            // an untracked secret file: it holds every value
	tracked    bool
	json       bool // a JSON document: the store has its values without their escapes
	// written: real-form lines the sandbox wrote, with the IDs of the values
	// the proxy put in them. Values found there later that aren't among
	// them are values the sandbox wrote in clear.
	written    map[string]map[string]bool
	told       map[string]bool // the large values the user was told of: line after line holds a part of one
	quarantine bool            // stopped: a conflict the user has to look at
	// cuts: the text behind each cut the file held when projected, as it
	// stands in the file.
	cuts map[string]string
	// The sandbox's version that can't be taken, and since when (refused).
	waitKey  statKey
	waitFrom time.Time
	behind   bool // not redacted with the grown dictionary yet (rescrub)
	// seen is the store's version whose values were looked for in the file
	// when it was projected, its name included (CatchUp).
	seen uint64
}

type statKey struct {
	size  int64
	mtime time.Time
	mode  fs.FileMode
	// racy: the file was written just before this stat. A second write of
	// the same size within the file system's timestamp step would leave
	// the same stat, so this key vouches for nothing.
	racy bool
}

// racyWindow is longer than any file system's timestamp step (FAT: 2s).
const racyWindow = 3 * time.Second

func keyOf(fi fs.FileInfo) statKey {
	return statKey{fi.Size(), fi.ModTime(), fi.Mode(), fi.Mode().IsRegular() && time.Since(fi.ModTime()) < racyWindow}
}

// is reports whether fi is surely the file k was taken from, unchanged.
func (k statKey) is(fi fs.FileInfo) bool { return !k.racy && k == keyOf(fi) }

// New opens both trees. The projection is emptied: it is rebuilt from the
// workspace at every start.
func New(cfg Config) (*Projector, error) {
	if cfg.MaxFile <= 0 {
		cfg.MaxFile = 16 << 20
	}
	if cfg.Every <= 0 {
		cfg.Every = time.Second
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	real, err := os.OpenRoot(cfg.Real)
	if err != nil {
		return nil, fmt.Errorf("fsproj: workspace: %w", err)
	}
	proj, err := os.OpenRoot(cfg.Proj)
	if err != nil {
		return nil, fmt.Errorf("fsproj: projection: %w", err)
	}
	return &Projector{cfg: cfg, real: real, proj: proj, byReal: map[string]*entry{}, byProj: map[string]*entry{},
		forVersions: forVersions, undone: map[string][2]string{}, failures: map[string]failure{}, told: map[[3]string]bool{}, folds: map[string]bool{}, repos: map[string]bool{},
		local: map[string]bool{}, held: map[string]bool{}, deleted: map[string]map[string]string{},
		quiet: racyWindow, due: make(chan struct{}, 1), waiting: map[string]*entry{}, coverOwner: map[string][]store.Entry{},
		coversAfter: map[uint64]map[string]bool{}, coversBefore: map[uint64]map[string]bool{}, Withheld: map[string]string{}}, nil
}

// Close releases both trees.
func (p *Projector) Close() {
	p.real.Close()
	p.proj.Close()
}

// identifier types: they reference each other across files, so a file may
// receive one the repository already contains (§6).
func identifier(t marker.Type) bool {
	return t == marker.IP || t == marker.Hostname || t == marker.Email
}

// Initial empties the projection and projects the workspace. What the sandbox
// installed there stays (keptDirs), and so does what nobody could take yet (left).
func (p *Projector) Initial(ctx context.Context) (err error) {
	defer detect.Caught(&err)
	set, err := p.workspaceSet(ctx)
	if err != nil {
		return err
	}
	p.first, p.aside = true, map[string]string{}
	if err := p.readLeft(set); err != nil {
		return err
	}
	if err := p.empty(set); err != nil {
		return err
	}
	if _, err := p.findLists(set); err != nil {
		return err
	}
	p.names = map[string]marker.Type{}
	back := p.cfg.Store.Recall()
	defer back()
	for i, f := range sortedKeys(set) {
		p.step("projecting %s", i, len(set))
		if err := p.project(f, set[f]); err != nil {
			var u *undone
			if !errors.As(err, &u) {
				return err
			} else if u.what == notKept {
				return p.cantSetAside(f, err)
			}
			p.fails(notShown, f, err) // the first pass tries again
		}
	}
	p.step("projecting %s", len(set), len(set))
	found := p.keptPlaces()
	back()
	p.learnNames()
	for _, f := range sortedKeys(p.Withheld) {
		p.cfg.Log.Info("not projected", "path", f, "reason", p.Withheld[f])
	}
	if err := CatchUp(p); err != nil {
		return err
	}
	p.tellKept(found)
	p.lines = lines{}
	for _, e := range p.byReal {
		p.noteLines(e)
	}
	p.askAll()
	if p.cfg.Databases != nil && !p.cfg.Store.Ran() {
		p.cfg.Databases(p.databases())
	}
	p.cfg.Store.Settle()
	p.tellUndone()
	if err := p.takeLeft(ctx); err != nil {
		return err
	}
	if err := p.cfg.Store.Flush(); err != nil {
		return err
	}
	p.cfg.Log.Info("workspace projected", "files", len(p.byReal), "withheld", len(p.Withheld))
	return nil
}

// learnNames tells the store which of the values that only a guess found the
// code has as names: time.Local, named in a comment, or String? from a line
// of documentation. And which of the others are a word that it has as one: a
// password sunshine, and a variable of that name. Such a value is hidden where it was found, and the code
// stays code. It is done before the sandbox starts: afterwards the sandbox
// could put a password into the code, by its marker, and read it there.
func (p *Projector) learnNames() {
	names, words, files := p.names, map[string]bool{}, sortedKeys(p.byReal)
	p.names = nil
	for i, f := range files {
		p.step("reading the names in %s", i, len(files))
		if e := p.byReal[f]; e.kind == kindText {
			if err := alone(func() error { p.cfg.Engine.NamesIn(e.real, string(e.r0), names, words); return nil }); err != nil {
				p.cfg.Log.Error("the names in a file are not known", "path", f, "err", err) // more stays hidden
			}
		}
	}
	left := map[string]bool{}
	for _, id := range append(p.cfg.Store.Names(names, store.Origin{Source: store.SourceFile, Rule: "name"}), p.cfg.Store.Words(sortedKeys(words))...) {
		left[id] = true
	}
	for i, f := range files {
		p.step("checking %s again", i, len(files))
		e := p.byReal[f]
		for id := range e.holders {
			if left[id] {
				p.rescrub(e)
				break
			}
		}
		// Its name, too: what the code imports is called so.
		named := slices.ContainsFunc(standin.FindAll(p.cfg.Store, e.proj), func(m marker.Match) bool { return left[m.ID] })
		if was, ne := e.proj, p.byReal[f]; named && ne != nil && ne.proj == was {
			if err := alone(func() error { return p.reproject(ne) }); err != nil {
				p.hide(ne, err)
			} else if ne = p.byReal[f]; ne == nil || ne.proj != was {
				p.unproject(was)
			}
		}
	}
	p.step("checking %s again", len(files), len(files))
}

// Run syncs until ctx is done: on every change inotify reports, shortly
// after it (a burst of writes is one sync), and every ten intervals in any
// case. Without inotify it polls every interval.
func (p *Projector) Run(ctx context.Context) error {
	changed := make(chan struct{}, 1)
	every := p.cfg.Every
	if watch(ctx, []string{p.cfg.Real, p.cfg.Proj}, changed) {
		every *= 10
		p.cfg.Log.Info("watching the workspace and the projection")
	}
	t := time.NewTicker(every)
	defer t.Stop()
	sync := func() {
		if err := p.Sync(ctx); err != nil {
			p.cfg.Log.Error("sync failed", "err", err)
		}
		if p.unshown() { // each try leaves events of its own, and would be the reason for the next one
			select {
			case <-time.After(150 * time.Millisecond):
			case <-ctx.Done():
			}
			select {
			case <-changed:
			default:
			}
		}
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-changed:
			select {
			case <-time.After(150 * time.Millisecond):
			case <-ctx.Done():
				return nil
			}
			select { // events from our own writes, during the pause
			case <-changed:
			default:
			}
			sync()
		case <-p.due:
			sync()
		case <-t.C:
			sync()
		}
	}
}

// fileInfo says how a real path is known to git.
type fileInfo struct {
	tracked bool
	secret  bool   // an untracked secret file
	repo    string // of a tracked one: "", or the repository's directory inside the workspace, with its slash
}

// listed lists the real paths workspaceSet chooses from: tracked files,
// untracked files that aren't ignored, and ignored secret files.
func (p *Projector) listed(ctx context.Context) (map[string]fileInfo, error) {
	set := map[string]fileInfo{}
	if p.cfg.Git == nil {
		err := fs.WalkDir(p.real.FS(), ".", func(f string, d fs.DirEntry, err error) error {
			if err != nil && f != "." && !isGone(err) {
				p.keepKnown(set, f, err)
				return nil
			} else if err != nil {
				return err
			}
			if d.IsDir() {
				if gitName(d.Name()) || p.skips(d.Name()) {
					return fs.SkipDir
				}
				return nil
			}
			set[f] = fileInfo{secret: scrub.SecretFile(f)}
			return nil
		})
		return set, err
	}
	// dir is "" for the workspace's repository, or the path (with its
	// slash) of a repository inside it: git lists that one as a directory,
	// and its own git lists its files (a clone the agent asked the proxy
	// for, internal/gitexec).
	list := func(dir string, args ...string) ([]string, error) {
		out, err := p.gitIn(ctx, dir, append([]string{"ls-files", "-z"}, args...)...)
		if err != nil {
			return nil, err
		}
		var fs []string
		for _, f := range strings.Split(string(out), "\x00") {
			if f != "" && !hasGitDir(dir+f) {
				fs = append(fs, dir+f)
			}
		}
		return fs, nil
	}
	var add func(dir string, depth int) error
	add = func(dir string, depth int) error {
		tracked, err := list(dir, "--cached")
		if err != nil {
			return fmt.Errorf("fsproj: git ls-files: %w", err)
		}
		for _, f := range tracked {
			set[f] = fileInfo{tracked: true, repo: dir}
		}
		untracked, err := list(dir, "--others", "--exclude-standard")
		if err != nil {
			return err
		}
		for _, f := range untracked {
			if strings.HasSuffix(f, "/") {
				if !p.skipped(f) && depth < 8 {
					if err := add(f, depth+1); err != nil {
						p.keepKnown(set, strings.TrimSuffix(f, "/"), err)
					}
				}
			} else if !p.skipped(f) {
				set[f] = fileInfo{secret: scrub.SecretFile(f)}
			}
		}
		ignored, err := list(dir, "--others", "--ignored", "--exclude-standard")
		if err != nil {
			return err
		}
		for _, f := range ignored {
			if scrub.SecretFile(f) && !p.skipped(f) && !strings.HasSuffix(f, "/") {
				set[f] = fileInfo{secret: true}
			}
		}
		return nil
	}
	if err := add("", 0); err != nil {
		return nil, err
	}
	// git lists deleted tracked files until the change is staged.
	missing := map[string]string{} // and whose
	for f, info := range set {
		if _, err := p.real.Lstat(f); isGone(err) {
			delete(set, f)
			missing[f] = info.repo
		} else if err != nil && p.byReal[f] == nil {
			delete(set, f)
			p.fails(notShown, f, err)
		}
	}
	return set, p.otherCase(ctx, missing, set)
}

// gitIn runs git in dir, a repository inside the workspace with its slash, or in
// the workspace's own for "". One inside can be another user's for git too, and on
// a disk that is mounted for somebody else each is, a clone of the sandbox's as
// well. The user trusts the workspace (launch.Folder), and to list what is in it
// opens nothing more: this git runs no program that a repository's settings name
// (Config.Git), and internal/gitexec, which works in those repositories, refuses
// one that names any.
func (p *Projector) gitIn(ctx context.Context, dir string, args ...string) ([]byte, error) {
	if dir != "" {
		args = append([]string{"-c", "safe.directory=" + path.Join(p.cfg.Real, dir), "-C", "./" + dir}, args...)
	}
	return p.cfg.Git(ctx, args...)
}

// otherCase adds to set the files, of those missing, that are there under a name
// in another case. Git takes both names for one file's where it was told so
// (core.ignorecase), as on the disks of a Mac and of Windows, and lists the old
// one alone when it was changed. Where the disk itself finds the file by that,
// nothing is missing (asOnDisk).
func (p *Projector) otherCase(ctx context.Context, missing map[string]string, set map[string]fileInfo) error {
	dirs := map[string]map[string][]string{} // the names in a directory, by anycase.Fold
	in := func(dir string) (map[string][]string, error) {
		if dirs[dir] == nil {
			all, err := fs.ReadDir(p.real.FS(), dir)
			if err != nil && !isGone(err) {
				return nil, err // its files aren't gone
			}
			dirs[dir] = map[string][]string{}
			for _, d := range all {
				n := anycase.Fold(d.Name())
				dirs[dir][n] = append(dirs[dir][n], d.Name())
			}
		}
		return dirs[dir], nil
	}
	var find func(at, rest string) (string, error)
	find = func(at, rest string) (string, error) {
		name, rest, more := strings.Cut(rest, "/")
		names, err := in(at)
		if err != nil {
			return "", err
		}
		for _, n := range names[anycase.Fold(name)] {
			if n = path.Join(at, n); !more {
				return n, nil
			} else if now, err := find(n, rest); now != "" || err != nil {
				return now, err
			}
		}
		return "", nil
	}
	for f, repo := range missing {
		if !p.foldsCase(ctx, repo) {
			continue
		}
		now, err := find(".", f)
		if err != nil {
			return err
		}
		if _, listed := set[now]; now != "" && !listed {
			set[now] = fileInfo{tracked: true}
		}
	}
	return nil
}

// foldsCase reports whether the git of repo, "" or a directory in the workspace
// with its slash, takes names that differ in case for one.
func (p *Projector) foldsCase(ctx context.Context, repo string) bool {
	is, asked := p.folds[repo]
	if !asked {
		out, err := p.gitIn(ctx, repo, "config", "--type=bool", "core.ignorecase")
		var ee interface{ ExitCode() int }
		if is = strings.TrimSpace(string(out)) == "true"; err == nil || errors.As(err, &ee) && ee.ExitCode() == 1 { // or it isn't set
			p.folds[repo] = is
		}
	}
	return is
}

// hasGitDir reports whether a component of f names .git.
func hasGitDir(f string) bool {
	return slices.ContainsFunc(strings.Split(f, "/"), gitName)
}

// gitName reports whether a path component is .git on some disk. git~1 is its
// short name on Windows'.
func gitName(c string) bool {
	return anycase.Is(c, ".git", "git~1")
}

// inGit reports whether writing the real path would write into a .git: by
// its name, or because the filesystem takes a directory on the way for the
// .git beside it (case folding, normalisation), or because the way leads
// through a link, which could point there.
func (p *Projector) inGit(real string) bool {
	if hasGitDir(real) {
		return true
	}
	parts := strings.Split(real, "/")
	for i := range parts {
		dir := path.Join(parts[:i+1]...)
		fi, err := p.real.Lstat(dir)
		if err != nil {
			return false // the rest doesn't exist yet
		}
		if fi.Mode()&fs.ModeSymlink != 0 && i < len(parts)-1 {
			return true
		}
		if git, err := p.real.Lstat(path.Join(path.Dir(dir), ".git")); err == nil && os.SameFile(fi, git) {
			return true
		}
	}
	return false
}

// skipDirs are dependency and cache directories, never scanned or projected
// unless git tracks the file: third-party code is full of key- and IP-shaped
// strings, and taking those for secrets would make the sandbox's own copies
// of them alarm. The sandbox's own copies stay in the sandbox.
var skipDirs = map[string]bool{
	"node_modules": true, "bower_components": true, ".npm": true, ".pnpm-store": true, ".yarn": true,
	".cache": true, ".parcel-cache": true, ".turbo": true, ".next": true, ".nuxt": true, ".svelte-kit": true,
	".astro": true, ".angular": true, ".gradle": true, ".terraform": true,
	"__pycache__": true, ".venv": true, "venv": true, ".tox": true, ".nox": true,
	".mypy_cache": true, ".pytest_cache": true, ".ruff_cache": true,
}

// skips reports whether a directory of this name is one of skipDirs on the
// user's disk. Where that takes Node_Modules for node_modules, both are.
func (p *Projector) skips(name string) bool {
	return skipDirs[name] || anycase.Is(name, skipNames...) && p.anyCase()
}

var skipNames = slices.Collect(maps.Keys(skipDirs))

// skipped reports whether f lies in one of these.
func (p *Projector) skipped(f string) bool {
	dirs := strings.Split(f, "/")
	return slices.ContainsFunc(dirs[:len(dirs)-1], p.skips)
}

// Containers a text scrubber can't see into (§5.3), by their magic.
var containers = []struct {
	name  string
	magic []byte
	at    int
}{
	{"zip archive", []byte("PK\x03\x04"), 0},
	{"gzip data", []byte{0x1f, 0x8b}, 0},
	{"xz data", []byte("\xfd7zXZ\x00"), 0},
	{"bzip2 data", []byte("BZh"), 0},
	{"zstd data", []byte{0x28, 0xb5, 0x2f, 0xfd}, 0},
	{"7z archive", []byte("7z\xbc\xaf\x27\x1c"), 0},
	{"SQLite database", []byte("SQLite format 3\x00"), 0},
	{"tar archive", []byte("ustar"), 257},
}

func container(b []byte) string {
	for _, c := range containers {
		if len(b) >= c.at+len(c.magic) && bytes.Equal(b[c.at:c.at+len(c.magic)], c.magic) {
			return c.name
		}
	}
	return ""
}

// profile: secret files are scanned with the stricter rules.
func (p *Projector) profile(real string) detect.Profile {
	if _, list := p.lists[anycase.Fold(real)]; list {
		return detect.ProfileSecretHeavy
	}
	return p.nextProfile(real)
}

// Secret reports whether a file of this name is read by the stricter rules. A
// list of users is known by its name alone: git shows it as it was in another
// directory, or from there.
func (p *Projector) Secret(file string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for list := range p.lists {
		if path.Base(list) == anycase.Fold(path.Base(file)) {
			return true
		}
	}
	return p.profile(file) == detect.ProfileSecretHeavy
}

// nextProfile is the profile of real in the next run, by the settings as they
// are now.
func (p *Projector) nextProfile(real string) detect.Profile {
	if scrub.SecretFile(real) || p.lists[anycase.Fold(real)] {
		return detect.ProfileSecretHeavy
	}
	return detect.ProfileDefault
}

// authFileRE is the setting that names PgBouncer's list of users.
var authFileRE = regexp.MustCompile(`(?m)^[ \t]*auth_file[ \t]*=[ \t]*(\S+)`)

// findLists marks the files that a pgbouncer.ini in set names as its list of
// users: secret files, whatever they are called. The path is one where
// PgBouncer runs, so the file is looked for from the settings' directory,
// and by its name beside them. A file once named stays one, as the sandbox
// can edit the settings. The next run doesn't know that, so what it would show
// of the file stays hidden there (keepHidden). findLists reports whether a
// list is new.
func (p *Projector) findLists(set map[string]fileInfo) (found bool, err error) {
	if p.lists == nil {
		p.lists = map[string]bool{}
	}
	now := map[string]bool{}
	for f := range set {
		dir, base := path.Split(anycase.Fold(f))
		if !strings.HasPrefix(base, "pgbouncer") || !strings.HasSuffix(base, ".ini") {
			continue
		}
		b, err := p.real.ReadFile(f)
		if err != nil {
			continue
		}
		for _, m := range authFileRE.FindAllStringSubmatch(string(b), -1) {
			for _, name := range []string{m[1], path.Base(m[1])} {
				name = path.Join(dir, anycase.Fold(name))
				if _, list := p.lists[name]; !list {
					found = true
				}
				p.lists[name], now[name] = true, true
			}
		}
	}
	for f, named := range p.lists {
		if !named || now[f] {
			continue
		}
		p.lists[f] = false
		for _, e := range p.byReal {
			if anycase.Fold(e.real) != f {
				continue
			}
			if err := alone(func() error { return p.keepHidden(e.real, e) }); unsearched(err) {
				p.hide(e, err) // project does it when the sandbox can have the file again
			} else if err != nil {
				return found, err
			}
		}
	}
	return found, nil
}

// origin of a value found in a workspace file.
func (p *Projector) origin(real string) store.Origin {
	o := store.Origin{Source: store.SourceFile, Ref: p.shown(real), Changed: store.Now()}
	if fi, err := p.real.Stat(real); err == nil {
		o.Changed = store.ChangedOf(fi)
	}
	return o
}

// Ref is the name of a workspace file in the store (store.Origin.Ref).
func (p *Projector) Ref(real string) string { return p.shown(real) }

// Reads returns what the sandbox has of a workspace file, as a text. Of one that it
// doesn't have that is nothing.
func (p *Projector) Reads(real string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if e := p.byReal[cmp.Or(p.calls[real], real)]; e != nil {
		return string(e.p0)
	}
	return ""
}

// shown is a real path as the user is told it: under the root's name.
func (p *Projector) shown(real string) string {
	if p.cfg.Name == "" || real == "" {
		return real
	}
	return path.Join(p.cfg.Name, real)
}

// project projects one real path, or records why it is withheld. Of one that can't
// be searched for secrets (detect.Failed) the sandbox has nothing.
func (p *Projector) project(real string, info fileInfo) error {
	fi, err := p.real.Lstat(real)
	if err != nil {
		return nil // gone meanwhile
	}
	err = p.search(real, fi, notShownYet, func() error { return p.projectFile(real, fi, info) })
	if e := p.byReal[real]; e != nil && unsearched(err) {
		p.unproject(e.proj)
		p.forget(e)
	}
	return err
}

func (p *Projector) projectFile(real string, fi fs.FileInfo, info fileInfo) (err error) {
	e := &entry{real: real, mode: fi.Mode().Perm(), rKey: keyOf(fi), tracked: info.tracked, secret: info.secret,
		holders: map[string]bool{}, written: map[string]map[string]bool{}}
	var r0, p0 []byte
	var spans []detect.Span
	switch {
	case fi.Mode()&fs.ModeSymlink != 0:
		target, err := p.real.Readlink(real)
		if err != nil {
			return nil
		}
		e.kind, r0 = kindLink, []byte(target)
		res, err := p.cfg.Engine.Redact(target, detect.ProfileDefault, p.origin(real))
		if err != nil {
			return err
		}
		p0, e.seen = []byte(res.Text), res.Seen
	case !fi.Mode().IsRegular():
		p.Withheld[real] = "not a regular file"
		return nil
	case fi.Size() > p.cfg.MaxFile:
		p.Withheld[real] = "larger than the projection limit"
		return nil
	default:
		if r0, err = p.real.ReadFile(real); err != nil {
			return unlessGone(notShown, err)
		}
		if c := container(r0); c != "" && !published(r0) {
			p.Withheld[real] = c + ": a scrubber can't see into it"
			return nil
		}
		text, enc, ok := readText(r0)
		if !ok {
			e.seen = p.cfg.Store.Version()
			var ents []store.Entry
			p0, ents = p.cover(r0)
			if moved, err := p.byPlace(p.shown(real), string(r0), false); err != nil {
				return err
			} else if p0 == nil || moved != nil {
				p.Withheld[real] = "binary file holding a known value"
				return nil
			}
			for _, ent := range ents {
				e.holders[ent.ID] = true
				if identifier(ent.Type) {
					p.held[ent.ID] = true
				}
			}
			if len(ents) > 0 {
				p.cfg.Log.Info("projected with the addresses in it covered", "path", p.shown(real), "addresses", len(ents))
			} else if mixed, err := p.mixed(real, r0); err != nil {
				return err
			} else if mixed {
				p.Withheld[real] = mixedText
				return nil
			}
			e.kind = kindBinary
			break
		}
		r0, e.enc = []byte(text), enc
		if p.byGit != nil {
			was := ""
			if old := p.byReal[real]; old != nil {
				was = string(old.r0)
			}
			p.hostsBySandbox(real, was, text) // kept with what brought finds
			if err := p.brought(real, text, enc); err != nil {
				return err
			}
		}
		if err := p.comes(real, text); err != nil {
			return err
		}
		bs := p.newBindings(real, string(r0))
		res, err := p.cfg.Engine.RedactFile(real, string(r0), p.profile(real), p.origin(real))
		if err != nil {
			return err
		}
		p0, e.seen, spans = []byte(res.Text), res.Seen, res.Spans
		if p.names != nil {
			maps.Copy(p.names, res.Names)
		}
		if e.ends, e.cuts, ok = align(string(r0), res); !ok {
			p.Withheld[real] = "what the sandbox changed in it could not be brought back"
			return nil
		}
		if out := e.file(p0); !bytes.Equal(out, p0) {
			if open, err := p.inTheOpen(real, out, p0); err != nil {
				return err
			} else if open {
				p.Withheld[real] = mixedText
				return nil
			}
		}
		bindCredentials(p.cfg.Store, p.cfg.Engine, real, string(r0), bs, false)
	}
	ms := standin.FindAll(p.cfg.Store, string(p0))
	for _, m := range ms {
		if ent, ok := p.cfg.Store.InScope(m.ID); ok && ent.Type == m.Type {
			e.holders[m.ID] = true
			if identifier(m.Type) {
				p.held[m.ID] = true
			}
		}
	}
	e.vals = p.valuesIn(ms, spans)
	e.json = len(e.holders) > 0 && detect.JSONDocument(string(r0))
	projName, err := p.projectName(real)
	if err != nil {
		return err
	}
	e.proj, e.r0, e.p0 = projName, r0, p0
	if p.isLeft(e) { // e.pKey is none: the next pass sees a change
	} else if err := p.room(e); err != nil {
		return err
	} else if err := p.writeProj(e); err != nil {
		// Half of it, or nothing, is there now. It is a new file for the next
		// pass, not one that the sandbox deleted or changed.
		p.proj.RemoveAll(projName)
		if old := p.byReal[real]; old != nil {
			p.proj.Remove(old.proj)
			p.forget(old)
		}
		return err
	}
	p.byReal[real], p.byProj[projName] = e, e
	p.noteLines(e)
	p.noteURLs(e)
	delete(p.deleted, projName)
	delete(p.local, projName)
	if p.profile(real) != p.nextProfile(real) {
		return p.keepHidden(e.real, e)
	}
	return nil
}

// projectName redacts each component of a real path.
func (p *Projector) projectName(real string) (string, error) {
	parts := strings.Split(real, "/")
	for i, c := range parts {
		res, err := p.cfg.Engine.Redact(c, detect.ProfileDefault, p.origin(real))
		if err != nil {
			return "", err
		}
		if res.Text == "" || strings.ContainsAny(res.Text, "/\x00") || res.Text == "." || res.Text == ".." {
			return "", fmt.Errorf("fsproj: a name in %q can't be projected", real)
		}
		if res.Text != c {
			for _, m := range standin.FindAll(p.cfg.Store, res.Text) {
				if identifier(m.Type) {
					p.held[m.ID] = true
				}
			}
		}
		parts[i] = res.Text
	}
	return strings.Join(parts, "/"), nil
}

// standins returns e's projected content as the sandbox gets it: a
// certificate or key the proxy can parse as a stand-in, data only, in place
// of its marker (scrub.Standins.Data). p0 keeps the markers; what the
// sandbox writes is read back through unstandin.
func (p *Projector) standins(e *entry) ([]byte, error) {
	if e.kind != kindText {
		return e.p0, nil
	}
	s, err := (&scrub.Standins{Store: p.cfg.Store}).Data(string(e.p0))
	return e.file([]byte(s)), err
}

// unstandin returns b, which the sandbox wrote as e, with the stand-ins and the
// covers in it as the markers of the values they stand for.
func (p *Projector) unstandin(e *entry, b []byte) []byte {
	if text, enc, ok := p.textOf(e, b); ok {
		if marked, ok := enc.bytes(scrub.StandinMarkers(p.cfg.Store, p.coverMarkers(text))); ok {
			return marked
		}
	}
	return b
}

// writeProj writes e's projected content and records its stat.
func (p *Projector) writeProj(e *entry) error {
	if dir := path.Dir(e.proj); dir != "." {
		if err := p.proj.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("fsproj: projection: %w", err)
		}
	}
	p.proj.RemoveAll(e.proj)
	if e.kind == kindLink {
		if err := p.proj.Symlink(string(e.p0), e.proj); err != nil {
			return fmt.Errorf("fsproj: projection: %w", err)
		}
	} else if b, err := p.standins(e); err != nil {
		return err
	} else if err := p.proj.WriteFile(e.proj, b, e.mode|0o200); err != nil {
		return fmt.Errorf("fsproj: projection: %w", err)
	} else if err := p.proj.Chmod(e.proj, e.mode|0o200); err != nil {
		return err
	}
	fi, err := p.proj.Lstat(e.proj)
	if err != nil {
		return err
	}
	e.pKey = keyOf(fi)
	return nil
}

// Sync is one pass in both directions.
func (p *Projector) Sync(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.sync(ctx)
}

func (p *Projector) sync(ctx context.Context) error {
	p.undone, p.unfinished = map[string][2]string{}, map[string]*entry{}
	err := p.pass(ctx)
	if err != nil {
		if ctx.Err() == nil {
			p.fails(notSynced, "", err)
		}
		for f, why := range p.undoneBefore { // it didn't come to them, perhaps
			if _, ok := p.undone[f]; !ok {
				p.undone[f] = why
			}
		}
	}
	p.tellUndone()
	p.noteLeft(err)
	return err
}

func (p *Projector) pass(ctx context.Context) (err error) {
	defer detect.Caught(&err)
	set, err := p.workspaceSet(ctx)
	if err != nil {
		return err
	}
	p.settleAll() // another workspace can have the same store
	named, err := p.findLists(set)
	if err != nil {
		return err
	}
	// Real side: new, changed and deleted files.
	gone, taken := p.gone(set), true
	if p.byGit != nil {
		p.trace(set, gone)
		defer func() {
			if taken {
				p.byGit = nil
			}
		}()
	}
	moved := movedFrom(gone)
	for _, f := range sortedKeys(set) {
		e := p.byReal[f]
		if e == nil {
			if _, withheld := p.Withheld[f]; withheld {
				continue
			}
			if err := alone(func() error { return p.arrived(f, set[f], moved) }); err != nil {
				p.fails(notShown, f, err)
				taken = false
			}
			continue
		}
		if err := alone(func() error { return p.syncEntry(e) }); err != nil {
			what := p.fails(notWritten, f, err)
			taken = taken && what != notShown && what != notShownYet
		}
	}
	for f, e := range p.byReal {
		if _, ok := set[f]; !ok {
			if err := alone(func() error { return p.realGone(e) }); err != nil {
				p.fails(notKept, f, err)
			}
		}
	}
	// Projection side: files the sandbox created.
	if err := p.sandboxNew(ctx); err != nil {
		return err
	}
	if more, err := p.findLists(set); err != nil { // the sandbox may have changed the settings
		return err
	} else if more {
		named = true
	}
	// The dictionary grew, or a file turned out to be a list of users:
	// re-scrub what the real side wrote.
	p.settleAll()
	v := p.cfg.Store.Version()
	for _, f := range sortedKeys(p.byReal) {
		if e := p.byReal[f]; v != p.version || named || e.behind {
			p.rescrub(e)
		}
	}
	p.version = v
	return staysUndone(notSaved, p.cfg.Store.Flush())
}

// syncEntry handles one projected file whose real path still exists.
func (p *Projector) syncEntry(e *entry) error {
	if e.quarantine {
		return nil
	}
	rfi, err := p.real.Lstat(e.real)
	if err != nil {
		return unlessGone(notShown, err)
	}
	pfi, perr := p.proj.Lstat(e.proj)
	if perr != nil && !isGone(perr) {
		return staysUndone(notRead, perr)
	}
	realChanged := !e.rKey.is(rfi)
	if realChanged && rfi.Mode().IsRegular() && e.kind != kindLink {
		b, err := p.real.ReadFile(e.real)
		if err != nil {
			return unlessGone(notShown, err)
		}
		if bytes.Equal(b, e.file(e.r0)) && rfi.Mode().Perm() == e.mode {
			e.rKey, realChanged = keyOf(rfi), false
		}
	}
	if perr != nil || pfi.IsDir() && e.kind != kindLink { // the sandbox deleted it
		if realChanged {
			return p.reproject(e)
		}
		return p.trash(e)
	}
	projChanged := !e.pKey.is(pfi)
	var p1 []byte
	if projChanged {
		if e.kind == kindLink || pfi.Mode()&fs.ModeSymlink != 0 {
			// Links don't go back: a link could point anywhere on the host.
			if e.kind != kindLink || pfi.Mode()&fs.ModeSymlink == 0 {
				p.notice("a link or a file replacing one stays in the sandbox", e.real)
			}
			e.pKey = keyOf(pfi)
			return nil
		}
		if p1, err = p.proj.ReadFile(e.proj); err != nil {
			return unlessGone(notRead, err)
		}
		p1 = p.unstandin(e, p1)
		if bytes.Equal(p1, e.file(e.p0)) && hostMode(pfi.Mode().Perm(), e.mode)&^0o200 == e.mode&^0o200 {
			e.pKey, projChanged = keyOf(pfi), false
		}
	}
	switch {
	case realChanged && projChanged:
		return p.conflict(e, p1, bothChanged)
	case realChanged:
		return p.reproject(e)
	case projChanged:
		return p.search("/"+e.proj, pfi, notTakenYet, func() error { return p.writeBack(e, p1, pfi) })
	}
	return nil
}

// writeBack takes the sandbox's change to e to the real disk.
func (p *Projector) writeBack(e *entry, p1 []byte, pfi fs.FileInfo) error {
	m, whole := merged{real: string(p1), proj: string(p1)}, true
	text, enc, read := p.textOf(e, p1)
	written := map[string]map[string]bool{}
	stuck := false // a marker that stays one
	switch {
	case !read && len(e.hidden(string(e.p0))) > 0:
		return p.refused(e, p1, pfi) // no text to put a cut's text back in
	case statedir.Mark(path.Base(e.real), p1):
		// It would make the directory it is in one of the proxy's own.
		p.notice("a file that reads as the proxy's own; not written", e.real)
		e.pKey = keyOf(pfi) // not retried until it changes again
		return nil
	case p.isWrapper(e.real) && !published(p1):
		// The user's own ./gradlew runs it, and no diff shows what it does.
		p.notice("a Gradle wrapper jar that is not in the list of published ones; not written", e.real)
		e.pKey = keyOf(pfi) // not retried until it changes again
		return nil
	case p.staysOut(e):
		e.pKey = keyOf(pfi) // not retried until it changes again
		return nil
	case e.kind == kindText && (read && text != string(p1) || !read && e.r0 != nil) && p.oursIn(p1) > p.ours(text):
		return p.conflict(e, p1, "a marker among bytes that are no text in the file's encoding can't be put back: the sandbox's version is in the state directory")
	case e.kind == kindBinary || !read:
		if hit := p.cfg.Engine.NewSentScanner().All(p1); hit != nil {
			p.raise(alarm.Event{Severity: alarm.InClear(hit.Type), Kind: "known value written to a file", MarkerID: hit.ID, Type: string(hit.Type), Path: e.real,
				Detail: "the write was not taken to the real disk"})
			e.pKey = keyOf(pfi) // not retried until it changes again
			return nil
		}
		real, ok := p.uncover(e, p1)
		if !ok {
			return p.stays(e, p1, pfi)
		}
		if m.real = string(real); m.real != m.proj {
			e.kind = kindBinary
		}
		stuck = p.oursIn(p1) > 0
	default:
		m, whole = p.merge(e, text, enc, written)
	}
	if _, ok := m.enc.bytes(m.real); !ok {
		return p.conflict(e, p1, "a value has a letter that the file's new encoding doesn't have: the sandbox's version is in the state directory")
	}
	for l, ids := range written {
		e.written[l] = ids
	}
	mode := hostMode(pfi.Mode().Perm(), e.mode)
	if whole || m.real != string(e.r0) || mode != e.mode {
		if newer, err := p.newer(e); newer || err != nil {
			return err // the next pass sees what both sides did
		}
		if ok, err := p.stayHidden(e.real, e.merged(), &m); err != nil {
			return err
		} else if !ok {
			return p.refused(e, p1, pfi)
		} else if err := p.noteMoved(e.real, e.merged(), &m, e.cuts); err != nil {
			return err
		}
		if newer, err := p.newer(e); newer || err != nil { // that took a while too
			return err
		}
		for _, m := range []*merged{e.merged(), &m} {
			if err := p.settle(e.real, m); err != nil {
				return err
			}
		}
		if p.hostsBySandbox(e.real, string(e.r0), m.real) || len(m.vals) > 0 {
			if err := p.cfg.Store.Flush(); err != nil {
				return err
			}
		}
		if p.staysOut(e) { // a clone can have made it a repository meanwhile
			e.pKey = keyOf(pfi)
			return nil
		}
		real, _ := m.enc.bytes(m.real)
		if err := p.writeReal(e.real, real, mode); err != nil {
			return err
		}
		if p.left[e.proj].Why != "" {
			p.late = append(p.late, e.real)
		}
		if stuck {
			p.notice("a marker or a stand-in written to a binary file stays one: the file has no real value there", e.real)
		}
		rfi, err := p.real.Lstat(e.real)
		if err != nil {
			return err
		}
		for i := range m.vals {
			m.vals[i].as = "" // the file's own from now on
		}
		e.r0, e.p0, e.ends, e.vals, e.enc = []byte(m.real), []byte(m.proj), m.ends, m.vals, m.enc
		e.rKey, e.mode = keyOf(rfi), mode
		p.noteLines(e)
		p.noteURLs(e)
		p.cfg.Log.Info("written back", "path", p.shown(e.real), "bytes", len(e.r0))
	}
	if !whole {
		return p.refused(e, p1, pfi)
	}
	e.pKey = keyOf(pfi)
	return nil
}

// merged is what a merge makes of a file: its real content, what the
// projection shows of it, the ends of its lines (entry.ends), the values in
// it, and how it stands in the file.
type merged struct {
	real, proj string
	ends       []int
	vals       []value
	enc        encoding
}

// merge applies the sandbox's edit of e's projection (now p1) to the real
// content. A line kept from the projection comes back as the real text it
// stands for, unchanged. Lines the sandbox wrote are checked for values in
// clear and get their markers resolved where the file holds the value, and
// the text behind their cuts. written collects those lines in real form,
// but for that text. It reports false when p1 lacks text behind a cut: the
// result then has the real lines where p1 drops it, and if the sandbox
// changed more of the file than it kept, the result is the file as it was.
// So it is when such text would show.
func (p *Projector) merge(e *entry, p1 string, enc encoding, written map[string]map[string]bool) (merged, bool) {
	unchanged := *e.merged()
	if len(e.holders) == 0 { // what it gets is another file's
		e.json = detect.JSONDocument(p1)
	}
	pl, rl := e.lines()
	nl := splitLines(p1)
	hs := hunks(match(pl, nl, 4096), len(pl))
	dropped := e.dropped(p1)
	drops := func(h hunk) bool {
		return len(dropped) > 0 && slices.ContainsFunc(e.hidden(strings.Join(pl[h.j:h.nj], "")), func(c string) bool { return dropped[c] })
	}
	kept, changed := len(pl), 0
	for _, h := range hs {
		kept -= h.nj - h.j
		if h.i < h.ni || !drops(h) { // not a deletion that isn't taken
			changed += h.nj - h.j
		}
	}
	if len(dropped) > 0 && kept < changed {
		return unchanged, false
	}
	var real, proj strings.Builder
	var ends []int
	var vals []value
	put := func(r, l string, in []value) {
		for _, v := range in {
			vals = append(vals, value{v.s + real.Len(), v.e + real.Len(), v.id, v.as})
		}
		real.WriteString(r)
		proj.WriteString(l)
		ends = append(ends, real.Len())
	}
	starts := make([]int, len(nl)) // of the new lines, in p1
	for i := range nl[:max(0, len(nl)-1)] {
		starts[i+1] = starts[i] + len(nl[i])
	}
	code := sync.OnceValue(func() map[int]string { return p.cfg.Engine.WordsInCode(e.real, p1) })
	foreign := false
	j := 0
	for _, h := range append(hs, hunk{len(nl), len(nl), len(pl), len(pl)}) {
		for ; j < h.j; j++ {
			put(rl[j], pl[j], e.valuesOf(j))
		}
		if drops(h) {
			continue // its lines stay
		}
		for i, l := range nl[h.i:h.ni] {
			// A line the sandbox wrote: a value in clear in it (a guess,
			// or a leak) becomes its marker, which then resolves as any
			// marker does, only in a file that holds the value. A word that is a
			// name in the code there stays one: the user's code has to run.
			masked, alarmed := p.mask(e, l, func(at int, id string) bool { return code()[starts[h.i+i]+at] == id })
			line, in, ids := p.resolve(e, masked, alarmed)
			written[line] = ids
			r, in, own := e.fill(line, in)
			put(r, l, in)
			foreign = foreign || !own
		}
		j = h.nj
	}
	out := merged{real.String(), proj.String(), ends, vals, enc}
	if !e.holdsHidden(out.real) || out.real != unchanged.real && p.shows(e, out.proj, out.real) {
		return unchanged, false
	}
	if foreign {
		p.notice("a cut written to a file that doesn't hold its text stays a cut", e.real)
	}
	return out, len(dropped) == 0
}

// tell reports whether the user is still to be told of the large value id in e.
func (e *entry) tell(id string) bool {
	if e.told[id] {
		return false
	}
	if e.told == nil {
		e.told = map[string]bool{}
	}
	e.told[id] = true
	return true
}

// mask turns the dictionary values in clear in a line the sandbox wrote
// into their markers, and alarms each. It returns the IDs it alarmed. A value that code
// says is a name in the code, by where it is in the line and its ID, stays as it is.
func (p *Projector) mask(e *entry, line string, code func(at int, id string) bool) (string, map[string]bool) {
	var names []detect.KnownHit
	out, hits := p.cfg.Engine.MarkKnownBut(line, func(h detect.KnownHit) bool {
		if h.Large || code == nil || !code(h.Start, h.ID) {
			return false
		}
		names = append(names, h)
		return true
	})
	var alarmed map[string]bool
	for i, h := range append(names, hits...) {
		detail := "taken to the real disk as its marker"
		if i < len(names) {
			detail = "taken to the real disk as it is: it is a name in the code there"
		} else if h.Large {
			if !e.tell(h.ID) {
				continue
			}
			detail = "taken to the real disk as it is: it is too large for a marker"
		}
		p.raise(alarm.Event{Severity: alarm.InClear(h.Type), Kind: "known value written to a file", MarkerID: h.ID, Type: string(h.Type), Path: e.real, Detail: detail})
		if alarmed == nil {
			alarmed = map[string]bool{}
		}
		alarmed[h.ID] = true
	}
	return out, alarmed
}

// resolve replaces the markers in a line the sandbox wrote, and their
// stand-ins, with their values, where the file holds them, as they have to
// stand there (spelling). It returns where the values are and the IDs it
// resolved. Those in told stand for a value in clear (mask), which the sandbox
// has: the console was told of it, so that one of them stays a marker is no
// second line.
func (p *Projector) resolve(e *entry, line string, told map[string]bool) (string, []value, map[string]bool) {
	ms := standin.FindAll(p.cfg.Store, line)
	if len(ms) == 0 {
		return line, nil, nil
	}
	ids := map[string]bool{}
	var put []value
	var b strings.Builder
	last := 0
	for _, m := range ms {
		ent, ok := p.cfg.Store.InScope(m.ID)
		if !ok || ent.Type != m.Type {
			continue // marker-shaped text, or another sandbox's marker
		}
		if !(e.secret || p.holds(e, ent)) {
			switch {
			case told[m.ID]:
			case !identifier(m.Type) && strings.HasPrefix(line[m.Start:], "__redacted_"):
				p.notice("a credential's marker written to a file that doesn't hold it stays a marker", e.real,
					func(ev *alarm.Event) { ev.MarkerID, ev.Type, ev.OfMarker = m.ID, string(m.Type), true })
			case !strings.HasPrefix(line[m.Start:], "__redacted_"):
				// A marker left in a file shows; a stand-in reads as a real
				// address, name or key, so the user is told.
				p.notice("a stand-in written to a file that doesn't hold its value stays a stand-in: the file has no real value there", e.real,
					func(ev *alarm.Event) { ev.MarkerID, ev.Type, ev.OfMarker = m.ID, string(m.Type), true })
			}
			continue
		}
		id, real := m.ID, standin.Spelled(line[m.Start:m.End], ent.Value)
		if text := p.spelling(e, line, m, ent); text != ent.Value {
			id, real = p.textOfURL(e, ent, text), text
		}
		if e.json {
			real = detect.InJSON(line, m.Start, real)
		}
		b.WriteString(line[last:m.Start])
		b.WriteString(real)
		last = m.End
		ids[m.ID], ids[id] = true, true
		if !told[m.ID] {
			put = append(put, value{b.Len() - len(real), b.Len(), id, line[m.Start:m.End]})
		}
	}
	b.WriteString(line[last:])
	return b.String(), put, ids
}

// reproject takes a real-side change to the projection, unless the change
// would turn bytes the sandbox wrote into markers. If the real file can't be
// read, what the sandbox has of it stays, and so does what is known of that.
func (p *Projector) reproject(e *entry) error {
	err := p.project(e.real, fileInfo{tracked: e.tracked, secret: e.secret})
	ne := p.byReal[e.real]
	switch {
	case ne == e && err == nil: // gone, or withheld
		p.unproject(e.proj)
		p.forget(e)
		if why := p.Withheld[e.real]; why != "" {
			p.notice("the sandbox doesn't see this file any more", e.real, func(ev *alarm.Event) { ev.Detail = why })
		}
	case ne != e && ne != nil:
		ne.written, ne.told = e.written, e.told
		if ne.proj != e.proj {
			p.proj.Remove(e.proj)
			delete(p.byProj, e.proj)
		}
		// What was hidden in a text can still be in the file when it is none
		// any more, where no rule reads it: packed, or in an encoding unread here.
		if e.kind == kindText && ne.kind == kindBinary && !bytes.Equal(e.r0, e.p0) {
			p.unproject(ne.proj)
			p.forget(ne)
			p.Withheld[ne.real] = "it was a text with hidden values, and is no text any more"
			p.notice("was a text with hidden values, and is no text any more; the sandbox doesn't see it until the next launch", ne.real)
		}
	}
	return staysUndone(notShown, err)
}

// forget drops e: there is no such file any more, or it is a new one from now on.
func (p *Projector) forget(e *entry) {
	p.repoOf(e) // if it was a piece of one
	delete(p.byReal, e.real)
	delete(p.byProj, e.proj)
}

// rescrub projects e again with the grown dictionary. A newly known value in
// a line the sandbox wrote is a value the sandbox wrote in clear: it is
// alarmed, and redacted in the projection like any other.
func (p *Projector) rescrub(e *entry) {
	if err := alone(func() error { return p.scrubAgain(e) }); err != nil {
		p.hide(e, err)
	}
}

func (p *Projector) scrubAgain(e *entry) error {
	e.behind = false
	if e.quarantine || e.kind != kindText {
		return nil
	}
	for line, ids := range e.written {
		for _, h := range p.cfg.Engine.SentHits(line) {
			if !ids[h.ID] && (!h.Large || e.tell(h.ID)) {
				p.raise(alarm.Event{Kind: "a value the sandbox wrote became known", MarkerID: h.ID, Type: string(h.Type), Path: e.real,
					Detail: "redacted in the projection"})
				if ids == nil {
					ids = map[string]bool{}
					e.written[line] = ids
				}
				ids[h.ID] = true
			}
		}
	}
	res, err := p.cfg.Engine.RedactFile(e.real, string(e.r0), p.profile(e.real), p.origin(e.real))
	if err != nil || res.Text == string(e.p0) {
		return err
	}
	pfi, err := p.proj.Lstat(e.proj)
	if err != nil {
		return nil
	}
	if !e.pKey.is(pfi) {
		if b, err := p.proj.ReadFile(e.proj); err != nil || !bytes.Equal(p.unstandin(e, b), e.file(e.p0)) {
			e.behind = true // the sandbox changed it meanwhile: the next pass merges, then this
			return nil
		}
	}
	return p.reproject(e)
}

const bothChanged = "both sides changed the file: the real one was kept, the sandbox's is in the state directory"

// conflict: the sandbox's version of the file, p1, can't be taken; why says
// it to the user. The real side wins; p1 is kept in the state directory.
func (p *Projector) conflict(e *entry, p1 []byte, why string) error {
	if err := p.setAside(e, p1, why); err != nil {
		return err
	}
	return p.reproject(e)
}

// setAside keeps p1, the sandbox's version of e, in the state directory, and
// tells the user why. If that fails nothing may be done to the sandbox's file.
func (p *Projector) setAside(e *entry, p1 []byte, why string) error {
	if err := p.keepAside(e.proj, string(e.p0), p1); err != nil {
		return staysUndone(notKept, err)
	}
	p.notice(why, e.real)
	return nil
}

// keepAside keeps b, the sandbox's version of the file f, of which it had was, for the
// user. An address that they take from there is the sandbox's word still.
func (p *Projector) keepAside(f, was string, b []byte) error {
	text, _, _ := readText(b)
	p.hostsBySandbox(f, was, text)
	_, err := p.keep("conflicts", path.Join(p.cfg.Name, f), b)
	return err
}

// keep writes b to dir in the state directory, as what the file f was just
// now, and returns where. It writes over nothing there: of two versions of f in
// one second, the second goes to a directory of its own.
func (p *Projector) keep(dir, f string, b []byte) (string, error) {
	top := path.Join(p.cfg.State, dir)
	if err := os.MkdirAll(top, 0o700); err != nil {
		return "", err
	}
	now := path.Join(top, time.Now().UTC().Format("20060102T150405"))
	for n, at := 2, now; ; n, at = n+1, fmt.Sprintf("%s-%d", now, n) {
		dst := path.Join(at, f)
		err := os.MkdirAll(path.Dir(dst), 0o700)
		var w *os.File
		if err == nil {
			w, err = os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		}
		switch {
		case errors.Is(err, fs.ErrExist), errors.Is(err, syscall.ENOTDIR): // f, or a directory of it, was a file
			continue
		case err == nil:
			_, err = w.Write(b)
			if err = errors.Join(err, w.Close()); err == nil {
				return dst, nil
			}
		}
		p.unkeep(dst, top) // half a copy is none
		return "", err
	}
}

// unkeep removes a copy that keep made below top, or began to make.
func (p *Projector) unkeep(dst, top string) {
	for at := dst; at != top && (os.Remove(at) == nil || at == dst); at = path.Dir(at) {
	}
}

// trash moves a real file the sandbox deleted into the state directory.
func (p *Projector) trash(e *entry) error {
	b, err := p.real.ReadFile(e.real)
	var kept string
	if err == nil {
		kept, err = p.keep("trash", p.shown(e.real), b)
	}
	if err != nil && e.kind != kindLink {
		return staysUndone(notDeleted, err)
	}
	if e.kind != kindLink {
		if newer, err := p.newer(e); newer || err != nil {
			return staysUndone(notDeleted, err) // the next pass shows it to the sandbox again
		}
	}
	if err := p.real.Remove(cmp.Or(p.gits[e.real], e.real)); err != nil { // by git's name, see lookAnew
		if kept != "" {
			p.unkeep(kept, path.Join(p.cfg.State, "trash")) // each pass would make one more
		}
		return staysUndone(notDeleted, err)
	}
	p.forget(e)
	if len(e.cuts) > 0 {
		p.deleted[e.proj] = e.cuts
	}
	if len(e.hidden(string(e.p0))) > 0 {
		p.notice("a file with text the sandbox can't see was deleted: it is in the state directory's trash", e.real)
	}
	p.cfg.Log.Info("deleted by the sandbox; kept in the state directory's trash", "path", p.shown(e.real))
	return nil
}

// realGone: the real file was deleted. Its projection goes too.
func (p *Projector) realGone(e *entry) error {
	if pfi, err := p.proj.Lstat(e.proj); err == nil && !e.pKey.is(pfi) && !pfi.IsDir() {
		b, err := p.proj.ReadFile(e.proj)
		if err != nil {
			return staysUndone(notRead, err)
		}
		if !bytes.Equal(p.unstandin(e, b), e.file(e.p0)) {
			if err := p.setAside(e, b, bothChanged); err != nil {
				return err
			}
		}
	}
	p.proj.Remove(e.proj)
	p.forget(e)
	return nil
}

// sandboxNew writes back files the sandbox created, where the workspace
// would show them: not in .git, not in an ignored path (unless a secret file).
func (p *Projector) sandboxNew(ctx context.Context) error {
	var fresh []string
	err := fs.WalkDir(p.proj.FS(), ".", func(f string, d fs.DirEntry, err error) error {
		if err != nil || f == "." {
			return nil
		}
		if d.IsDir() {
			if gitName(d.Name()) || p.skips(d.Name()) || p.local[f+"/"] {
				return fs.SkipDir
			}
			return nil
		}
		if p.byProj[f] == nil && !p.local[f] && d.Type().IsRegular() {
			fresh = append(fresh, f)
		}
		return nil
	})
	if err != nil {
		return err
	}
	names := p.diskNames()
	for _, f := range fresh {
		real, ok := f, false
		err := alone(func() error { real, ok = p.realName(f); return nil })
		if err == nil && ok {
			err = alone(func() error { return p.takeNew(ctx, names, f, real) })
		} else if err == nil {
			p.local[f] = true
		}
		if err != nil {
			p.fails(notWritten, real, err) // the others can be written all the same
			if p.waiting[f] == nil {
				p.waiting[f] = &entry{real: real, proj: f}
			}
		}
	}
	maps.DeleteFunc(p.waiting, func(f string, _ *entry) bool {
		_, err := p.proj.Lstat(f)
		return p.byProj[f] != nil || p.local[f] || isGone(err)
	})
	return nil
}

// takeNew writes f, a file that the sandbox created, to the real disk as real.
func (p *Projector) takeNew(ctx context.Context, names *diskNames, f, real string) error {
	if p.byReal[real] != nil {
		return nil // projected under another name meanwhile
	}
	if p.barred(real) {
		p.local[f] = true
		p.notice("a file the sandbox created would land in .git, in the proxy's own directory or behind a link; not written", real)
		return nil
	}
	disk, there := names.path(real)
	if ignored, err := p.ignored(ctx, disk); err != nil {
		return err
	} else if ignored && !scrub.SecretFile(real) {
		p.local[f] = true
		return nil
	}
	fi, err := p.real.Lstat(real)
	if there = there && err == nil; there && fi.IsDir() {
		if err := p.makeWay(real); err != nil {
			return err
		}
	} else if there && p.has(disk) {
		return staysUndone(notWritten, errOneName) // it goes there once the sandbox has deleted that one
	} else if _, failed := p.undone[real]; there && failed {
		return nil // it isn't projected yet
	} else if there {
		p.local[f] = true // a real file the projection didn't include
		p.notice("a file the sandbox created exists on the real side but isn't projected; not written", real)
		return nil
	}
	pfi, err := p.proj.Lstat(f)
	if err != nil {
		return unlessGone(notRead, err)
	}
	b, err := p.proj.ReadFile(f)
	if err != nil {
		return unlessGone(notRead, err)
	}
	e := &entry{real: real, proj: f, kind: kindText, mode: hostMode(pfi.Mode().Perm(), 0), secret: scrub.SecretFile(real),
		holders: map[string]bool{}, written: map[string]map[string]bool{}, cuts: p.deleted[f]}
	if w := p.waiting[f]; w != nil {
		e.waitKey, e.waitFrom = w.waitKey, w.waitFrom
		delete(p.waiting, f)
	}
	p.recase(names, real)
	p.disk[real], _ = names.path(real)
	p.byReal[real], p.byProj[f] = e, e
	write := func() error {
		return p.search("/"+f, pfi, notTakenYet, func() error { return p.writeBack(e, p.unstandin(e, b), pfi) })
	}
	err = write()
	if err == nil && e.r0 == nil && e.cuts != nil {
		e.cuts = nil // the text behind them would show: they stay cuts, as in any new file
		err = write()
	}
	if e.r0 != nil {
		return err
	}
	// Refused: tried again when it changes. Failed, or not finished: in the next
	// pass, as a new file. It is no known one until it is on the real disk: that
	// would be gone there.
	p.forget(e)
	if err != nil {
		p.waiting[f] = e
	}
	if p.waiting[f] == nil {
		p.local[f] = true
	}
	return err
}

// realName resolves the markers in a projected name, for a file the sandbox
// created: identifiers the repository holds resolve; a name with any other
// marker stays in the sandbox.
func (p *Projector) realName(proj string) (string, bool) {
	proj, _ = p.mask(&entry{real: proj}, proj, nil) // a value in clear: as its marker
	stays := func() (string, bool) {
		p.notice("a file name with a marker that isn't put back in names stays in the sandbox", "")
		return "", false
	}
	type value struct {
		store.Entry
		s, e int // where it is in the real name
	}
	var put []value
	var b strings.Builder
	last := 0
	for _, m := range standin.FindAll(p.cfg.Store, proj) {
		ent, ok := p.cfg.Store.InScope(m.ID)
		if !ok || ent.Type != m.Type {
			continue
		}
		if !p.inRepo(ent) || strings.ContainsAny(ent.Value, "/\x00") {
			return stays()
		}
		b.WriteString(proj[last:m.Start])
		s := b.Len()
		b.WriteString(standin.Spelled(proj[m.Start:m.End], ent.Value))
		put = append(put, value{ent, s, b.Len()})
		last = m.End
	}
	b.WriteString(proj[last:])
	for _, v := range put {
		if !v.Stale && !detect.MatchedAt(v.Entry, b.String(), v.s, v.e) {
			return stays() // the sandbox would see it in the name
		}
	}
	return b.String(), true
}

func (p *Projector) ignored(ctx context.Context, real string) (bool, error) {
	if p.skipped(real) {
		return true, nil
	}
	if p.cfg.Git == nil {
		return false, nil
	}
	_, err := p.cfg.Git(ctx, "check-ignore", "-q", "--", real)
	var ee interface{ ExitCode() int }
	switch {
	case err == nil:
		return true, nil
	case errors.As(err, &ee) && ee.ExitCode() == 1:
		return false, nil
	}
	return false, fmt.Errorf("fsproj: git check-ignore: %w", err)
}

// Stays reports whether what the sandbox makes in the folder dir of the projection is
// its own: git ignores the folder, or the user gets nothing of it for its name. Only a
// secret file goes to the user from there (takeNew).
func (p *Projector) Stays(ctx context.Context, dir string) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	real, ok := p.realName(dir)
	if !ok || hasGitDir(real) {
		return true, nil
	}
	return p.ignored(ctx, real+"/") // needn't be there yet: this says that it is a folder
}

// newer reports whether the real file holds another text than e has of it:
// the user saved it while the sandbox's change was worked on, which takes a
// while in a large file (shows). To write or remove it now would take that
// text away.
func (p *Projector) newer(e *entry) (bool, error) {
	b, err := p.real.ReadFile(e.real)
	if err != nil {
		return false, unlessGone(notWritten, err)
	}
	return !bytes.Equal(b, e.file(e.r0)), nil
}

// tmpPrefix begins the names of files that writeReal is not done with.
const tmpPrefix = ".redactproxy-"

func tmpOf(real string) string {
	sum := sha256.Sum256([]byte(real))
	return path.Join(path.Dir(real), fmt.Sprintf(tmpPrefix+"%x.tmp", sum[:6]))
}

// writeReal writes a real file atomically, inside the workspace.
func (p *Projector) writeReal(real string, b []byte, mode fs.FileMode) error {
	if p.barred(real) {
		return fmt.Errorf("fsproj: %q is in .git, in the proxy's own directory or behind a link: not written", real)
	}
	if dir := path.Dir(real); dir != "." {
		if err := p.real.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	tmp := tmpOf(real)
	if err := p.real.WriteFile(tmp, b, mode); err != nil {
		p.real.Remove(tmp) // half of it, on a full disk
		return err
	}
	p.real.Chmod(tmp, mode)
	if err := p.real.Rename(tmp, real); err != nil {
		p.real.Remove(tmp)
		return err
	}
	p.lookAnew(p.gits[real])
	return nil
}

func (p *Projector) raise(e alarm.Event) {
	k := [3]string{e.Path, e.Kind, e.MarkerID}
	if p.toldBefore[k] {
		return // of a file that could not be written: each try says the same
	}
	p.told[k] = true
	e.Face, e.Path = "files", p.shown(e.Path)
	p.cfg.Alarms.Raise(e)
}

func (p *Projector) notice(kind, real string, set ...func(*alarm.Event)) {
	e := alarm.Event{Severity: alarm.Notice, Kind: kind, Path: real}
	for _, f := range set {
		f(&e)
	}
	p.raise(e)
}

func mustRead(r *os.Root, f string) []byte {
	b, _ := r.ReadFile(f)
	return b
}

func sortedKeys[V any](m map[string]V) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	slices.Sort(ks)
	return ks
}
