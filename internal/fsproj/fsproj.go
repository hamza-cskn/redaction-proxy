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
// already contains. Any other marker stays a marker on the real disk.
//
// Every real-side path is opened through an os.Root: nothing the sandbox
// names can lead out of the workspace, through ".." or a symlink.
package fsproj

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"redactproxy/internal/alarm"
	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/scrub"
	"redactproxy/internal/standin"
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
	// Git runs git in the real workspace; nil when it is not a repository.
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
	lists   map[string]bool   // files named as PgBouncer's list of users (findLists)
	version uint64            // the store's version at the last re-scrub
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
	r0, p0     []byte          // real and projected content at the last sync
	rKey, pKey statKey         // their stat at the last sync
	holders    map[string]bool // marker IDs the file held when projected
	secret     bool            // an untracked secret file: it holds every value
	tracked    bool
	// written: real-form lines the sandbox wrote, with the IDs of the values
	// the proxy put in them. Values found there later that aren't among
	// them are values the sandbox wrote in clear.
	written    map[string]map[string]bool
	quarantine bool // stopped: a conflict the user has to look at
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
		local: map[string]bool{}, held: map[string]bool{}, Withheld: map[string]string{}}, nil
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

// Initial empties the projection and projects the workspace.
func (p *Projector) Initial(ctx context.Context) error {
	if err := clear(p.proj); err != nil {
		return err
	}
	set, err := p.workspaceSet(ctx)
	if err != nil {
		return err
	}
	p.findLists(set)
	for _, f := range sortedKeys(set) {
		if err := p.project(f, set[f]); err != nil {
			return err
		}
	}
	p.version = p.cfg.Store.Version()
	p.cfg.Store.Settle()
	if err := p.cfg.Store.Flush(); err != nil {
		return err
	}
	for _, f := range sortedKeys(p.Withheld) {
		p.cfg.Log.Info("not projected", "path", f, "reason", p.Withheld[f])
	}
	p.cfg.Log.Info("workspace projected", "files", len(p.byReal), "withheld", len(p.Withheld))
	return nil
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
		case <-t.C:
			sync()
		}
	}
}

// fileInfo says how a real path is known to git.
type fileInfo struct {
	tracked bool
	secret  bool // an untracked secret file
}

// workspaceSet lists the real paths to project: tracked files, untracked
// files that aren't ignored, and ignored secret files.
func (p *Projector) workspaceSet(ctx context.Context) (map[string]fileInfo, error) {
	set := map[string]fileInfo{}
	if p.cfg.Git == nil {
		err := fs.WalkDir(p.real.FS(), ".", func(f string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if gitName(d.Name()) || skipDirs[d.Name()] {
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
		if dir != "" {
			args = append([]string{"-C", dir, "ls-files", "-z"}, args...)
		} else {
			args = append([]string{"ls-files", "-z"}, args...)
		}
		out, err := p.cfg.Git(ctx, args...)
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
			set[f] = fileInfo{tracked: true}
		}
		untracked, err := list(dir, "--others", "--exclude-standard")
		if err != nil {
			return err
		}
		for _, f := range untracked {
			if strings.HasSuffix(f, "/") {
				if !skipped(f) && depth < 8 {
					if err := add(f, depth+1); err != nil {
						p.cfg.Log.Warn("a repository inside the workspace is not projected", "err", err)
					}
				}
			} else if !skipped(f) {
				set[f] = fileInfo{secret: scrub.SecretFile(f)}
			}
		}
		ignored, err := list(dir, "--others", "--ignored", "--exclude-standard")
		if err != nil {
			return err
		}
		for _, f := range ignored {
			if scrub.SecretFile(f) && !skipped(f) && !strings.HasSuffix(f, "/") {
				set[f] = fileInfo{secret: true}
			}
		}
		return nil
	}
	if err := add("", 0); err != nil {
		return nil, err
	}
	// git lists deleted tracked files until the change is staged.
	for f := range set {
		if _, err := p.real.Lstat(f); err != nil {
			delete(set, f)
		}
	}
	return set, nil
}

// hasGitDir reports whether a component of f names .git.
func hasGitDir(f string) bool {
	return slices.ContainsFunc(strings.Split(f, "/"), gitName)
}

// gitName reports whether a path component is .git on some filesystem: in
// any case, with the code points HFS+ ignores, or in one of NTFS's spellings
// (trailing dots and spaces, a stream name, the short name git~1). These are
// the names git itself refuses to check out (core.protectHFS, protectNTFS).
func gitName(c string) bool {
	c = strings.Map(func(r rune) rune {
		if r >= 0x200c && r <= 0x200f || r >= 0x202a && r <= 0x202e || r >= 0x206a && r <= 0x206f || r == 0xfeff {
			return -1
		}
		return r
	}, c)
	if i := strings.IndexByte(c, ':'); i >= 0 {
		c = c[:i]
	}
	c = strings.TrimRight(c, ". ")
	return strings.EqualFold(c, ".git") || strings.EqualFold(c, "git~1")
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

// skipped reports whether f lies in one of skipDirs.
func skipped(f string) bool {
	dirs := strings.Split(f, "/")
	for _, d := range dirs[:len(dirs)-1] {
		if skipDirs[d] {
			return true
		}
	}
	return false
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

func isText(b []byte) bool { return utf8.Valid(b) && bytes.IndexByte(b, 0) < 0 }

// profile: secret files are scanned with the stricter rules.
func (p *Projector) profile(real string) detect.Profile {
	if scrub.SecretFile(real) || p.lists[real] {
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
// can edit the settings. It reports whether one is new.
func (p *Projector) findLists(set map[string]fileInfo) (found bool) {
	if p.lists == nil {
		p.lists = map[string]bool{}
	}
	for f := range set {
		dir, base := path.Split(f)
		if !strings.HasPrefix(base, "pgbouncer") || !strings.HasSuffix(base, ".ini") {
			continue
		}
		b, err := p.real.ReadFile(f)
		if err != nil {
			continue
		}
		for _, m := range authFileRE.FindAllStringSubmatch(string(b), -1) {
			for _, name := range []string{m[1], path.Base(m[1])} {
				if name = path.Join(dir, name); !p.lists[name] {
					p.lists[name], found = true, true
				}
			}
		}
	}
	return found
}

// origin of a value found in a workspace file.
func (p *Projector) origin(real string) store.Origin {
	return store.Origin{Source: store.SourceFile, Ref: p.shown(real)}
}

// shown is a real path as the user is told it: under the root's name.
func (p *Projector) shown(real string) string {
	if p.cfg.Name == "" || real == "" {
		return real
	}
	return path.Join(p.cfg.Name, real)
}

// project projects one real path, or records why it is withheld.
func (p *Projector) project(real string, info fileInfo) error {
	fi, err := p.real.Lstat(real)
	if err != nil {
		return nil // gone meanwhile
	}
	e := &entry{real: real, mode: fi.Mode().Perm(), rKey: keyOf(fi), tracked: info.tracked, secret: info.secret,
		holders: map[string]bool{}, written: map[string]map[string]bool{}}
	var r0, p0 []byte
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
		p0 = []byte(res.Text)
	case !fi.Mode().IsRegular():
		p.Withheld[real] = "not a regular file"
		return nil
	case fi.Size() > p.cfg.MaxFile:
		p.Withheld[real] = "larger than the projection limit"
		return nil
	default:
		if r0, err = p.real.ReadFile(real); err != nil {
			return nil
		}
		if c := container(r0); c != "" {
			p.Withheld[real] = c + ": a scrubber can't see into it"
			return nil
		}
		if !isText(r0) {
			if hit := p.cfg.Engine.ScanKnown(r0); hit != nil {
				p.Withheld[real] = "binary file holding a known value"
				return nil
			}
			e.kind, p0 = kindBinary, r0
			break
		}
		bs := p.newBindings(real, string(r0))
		res, err := p.cfg.Engine.Redact(string(r0), p.profile(real), p.origin(real))
		if err != nil {
			return err
		}
		p0 = []byte(res.Text)
		bindCredentials(p.cfg.Store, p.cfg.Engine, real, string(r0), bs, false)
	}
	for _, m := range standin.FindAll(p.cfg.Store, string(p0)) {
		if ent, ok := p.cfg.Store.InScope(m.ID); ok && ent.Type == m.Type {
			e.holders[m.ID] = true
			if identifier(m.Type) {
				p.held[m.ID] = true
			}
		}
	}
	projName, err := p.projectName(real)
	if err != nil {
		return err
	}
	e.proj, e.r0, e.p0 = projName, r0, p0
	if err := p.writeProj(e); err != nil {
		return err
	}
	p.byReal[real], p.byProj[projName] = e, e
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
	return []byte(s), err
}

// unstandin returns b, a file the sandbox wrote, with the stand-ins in it
// as the markers of the values they stand for.
func (p *Projector) unstandin(b []byte) []byte {
	if !isText(b) {
		return b
	}
	return []byte(scrub.StandinMarkers(p.cfg.Store, string(b)))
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
	set, err := p.workspaceSet(ctx)
	if err != nil {
		return err
	}
	named := p.findLists(set)
	// Real side: new, changed and deleted files.
	for _, f := range sortedKeys(set) {
		e := p.byReal[f]
		if e == nil {
			if _, withheld := p.Withheld[f]; withheld {
				continue
			}
			if err := p.project(f, set[f]); err != nil {
				p.cfg.Log.Error("projecting failed", "path", f, "err", err)
			}
			continue
		}
		if err := p.syncEntry(e); err != nil {
			p.cfg.Log.Error("sync failed", "path", f, "err", err)
		}
	}
	for f, e := range p.byReal {
		if _, ok := set[f]; !ok {
			p.realGone(e)
		}
	}
	// Projection side: files the sandbox created.
	if err := p.sandboxNew(ctx); err != nil {
		return err
	}
	// The dictionary grew, or a file turned out to be a list of users:
	// re-scrub what the real side wrote.
	if v := p.cfg.Store.Version(); v != p.version || named {
		p.version = v
		for _, f := range sortedKeys(p.byReal) {
			p.rescrub(p.byReal[f])
		}
	}
	return p.cfg.Store.Flush()
}

// syncEntry handles one projected file whose real path still exists.
func (p *Projector) syncEntry(e *entry) error {
	if e.quarantine {
		return nil
	}
	rfi, err := p.real.Lstat(e.real)
	if err != nil {
		return nil
	}
	pfi, perr := p.proj.Lstat(e.proj)
	realChanged := !e.rKey.is(rfi)
	if realChanged && rfi.Mode().IsRegular() && e.kind != kindLink {
		if b, err := p.real.ReadFile(e.real); err == nil && bytes.Equal(b, e.r0) && rfi.Mode().Perm() == e.mode {
			e.rKey, realChanged = keyOf(rfi), false
		}
	}
	if perr != nil { // the sandbox deleted it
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
			return nil
		}
		p1 = p.unstandin(p1)
		if bytes.Equal(p1, e.p0) && pfi.Mode().Perm()&^0o200 == e.mode&^0o200 {
			e.pKey, projChanged = keyOf(pfi), false
		}
	}
	switch {
	case realChanged && projChanged:
		return p.conflict(e, p1)
	case realChanged:
		return p.reproject(e)
	case projChanged:
		return p.writeBack(e, p1, pfi)
	}
	return nil
}

// writeBack takes the sandbox's change to e to the real disk.
func (p *Projector) writeBack(e *entry, p1 []byte, pfi fs.FileInfo) error {
	var out []byte
	written := map[string]map[string]bool{}
	switch {
	case e.kind == kindBinary || !isText(p1):
		if hit := p.cfg.Engine.ScanKnown(p1); hit != nil {
			p.raise(alarm.Event{Severity: alarm.InClear(hit.Type), Kind: "known value written to a file", MarkerID: hit.ID, Type: string(hit.Type), Path: e.real,
				Detail: "the write was not taken to the real disk"})
			e.pKey = keyOf(pfi) // not retried until it changes again
			return nil
		}
		out = p1
	default:
		r, ok := p.merge(e, string(e.r0), string(e.p0), string(p1), written)
		if !ok {
			e.pKey = keyOf(pfi)
			return nil
		}
		out = []byte(r)
	}
	mode := pfi.Mode().Perm()
	if err := p.writeReal(e.real, out, mode); err != nil {
		return err
	}
	rfi, err := p.real.Lstat(e.real)
	if err != nil {
		return err
	}
	for l, ids := range written {
		e.written[l] = ids
	}
	e.r0, e.p0, e.rKey, e.pKey, e.mode = out, p1, keyOf(rfi), keyOf(pfi), mode
	p.cfg.Log.Info("written back", "path", p.shown(e.real), "bytes", len(out))
	return nil
}

// merge applies the sandbox's edit of p0 (now p1) to r0. Lines kept from p0
// come from r0 unchanged; a redaction that spans several lines comes back
// whole only if the sandbox kept all of it. Lines the sandbox wrote are
// checked for values in clear and get their markers resolved where the
// file holds the value. written collects those lines in real form.
func (p *Projector) merge(e *entry, r0, p0, p1 string, written map[string]map[string]bool) (string, bool) {
	rl, pl, nl := splitLines(r0), splitLines(p0), splitLines(p1)
	// Where p0 differs from r0, it is a redaction. Each p0 line belongs to a
	// segment: an equal line, or a run of redacted lines with the r0 lines
	// they stand for.
	type segment struct {
		p0, p1 int // p0 lines [p0, p1)
		r0, r1 int // r0 lines [r0, r1)
		equal  bool
	}
	m1 := match(rl, pl, 4096)
	var segs []segment
	segOf := make([]int, len(pl))
	lastR := -1
	for j := 0; j < len(pl); {
		if m1[j] >= 0 {
			segs = append(segs, segment{j, j + 1, lastR + 1, m1[j] + 1, lastR+1 == m1[j]})
			if lastR+1 != m1[j] {
				// r0 lines with no p0 line: they go with this line.
				segs[len(segs)-1].equal = false
			}
			segOf[j] = len(segs) - 1
			lastR = m1[j]
			j++
			continue
		}
		k := j
		for k < len(pl) && m1[k] < 0 {
			k++
		}
		end := len(rl)
		if k < len(pl) {
			end = m1[k]
		}
		segs = append(segs, segment{j, k, lastR + 1, end, false})
		for i := j; i < k; i++ {
			segOf[i] = len(segs) - 1
		}
		lastR = end - 1
		j = k
	}
	m2 := match(pl, nl, 4096)
	var b strings.Builder
	for i := 0; i < len(nl); {
		j := m2[i]
		if j < 0 {
			// A line the sandbox wrote: a value in clear in it (a guess,
			// or a leak) becomes its marker, which then resolves as any
			// marker does, only in a file that holds the value.
			masked, alarmed := p.mask(e, nl[i])
			line, ids := p.resolve(e, masked, alarmed)
			b.WriteString(line)
			written[line] = ids
			i++
			continue
		}
		s := segs[segOf[j]]
		if s.equal {
			b.WriteString(strings.Join(rl[s.r0:s.r1], ""))
			i++
			continue
		}
		// A redacted run: whole and in order, or line by line.
		n := s.p1 - s.p0
		whole := j == s.p0 && i+n <= len(nl)
		for d := 0; whole && d < n; d++ {
			whole = m2[i+d] == s.p0+d
		}
		if whole {
			b.WriteString(strings.Join(rl[s.r0:s.r1], ""))
			i += n
			continue
		}
		line, _ := p.resolve(e, nl[i], nil)
		b.WriteString(line)
		i++
	}
	return b.String(), true
}

// mask turns the dictionary values in clear in a line the sandbox wrote
// into their markers, and alarms each. It returns the IDs it alarmed.
func (p *Projector) mask(e *entry, line string) (string, map[string]bool) {
	out, hits := p.cfg.Engine.MaskKnown(line)
	var alarmed map[string]bool
	for _, h := range hits {
		p.raise(alarm.Event{Severity: alarm.InClear(h.Type), Kind: "known value written to a file", MarkerID: h.ID, Type: string(h.Type), Path: e.real,
			Detail: "taken to the real disk as its marker"})
		if alarmed == nil {
			alarmed = map[string]bool{}
		}
		alarmed[h.ID] = true
	}
	return out, alarmed
}

// resolve replaces the markers in a line the sandbox wrote, and their
// stand-ins, with their values, where the file holds them. It returns the
// IDs it resolved. The console was told of the markers in told already
// (mask): that one of them stays a marker is no second line.
func (p *Projector) resolve(e *entry, line string, told map[string]bool) (string, map[string]bool) {
	ms := standin.FindAll(p.cfg.Store, line)
	if len(ms) == 0 {
		return line, nil
	}
	ids := map[string]bool{}
	var b strings.Builder
	last := 0
	for _, m := range ms {
		ent, ok := p.cfg.Store.InScope(m.ID)
		if !ok || ent.Type != m.Type {
			continue // marker-shaped text, or another sandbox's marker
		}
		if !(e.holders[m.ID] || e.secret || (identifier(m.Type) && p.held[m.ID])) {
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
		b.WriteString(line[last:m.Start])
		b.WriteString(standin.Spelled(line[m.Start:m.End], ent.Value))
		last = m.End
		ids[m.ID] = true
	}
	b.WriteString(line[last:])
	return b.String(), ids
}

// reproject takes a real-side change to the projection, unless the change
// would turn bytes the sandbox wrote into markers.
func (p *Projector) reproject(e *entry) error {
	delete(p.byProj, e.proj)
	delete(p.byReal, e.real)
	old := *e
	if err := p.project(e.real, fileInfo{tracked: e.tracked, secret: e.secret}); err != nil {
		return err
	}
	if ne := p.byReal[e.real]; ne != nil {
		ne.written = old.written
		if ne.proj != old.proj {
			p.proj.Remove(old.proj)
		}
	}
	return nil
}

// rescrub projects e again with the grown dictionary. A newly known value in
// a line the sandbox wrote is a value the sandbox wrote in clear: it is
// alarmed, and redacted in the projection like any other.
func (p *Projector) rescrub(e *entry) {
	if e.quarantine || e.kind != kindText {
		return
	}
	for line, ids := range e.written {
		for _, h := range p.cfg.Engine.KnownHits(line) {
			if !ids[h.ID] {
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
	res, err := p.cfg.Engine.Redact(string(e.r0), p.profile(e.real), p.origin(e.real))
	if err != nil || res.Text == string(e.p0) {
		return
	}
	pfi, err := p.proj.Lstat(e.proj)
	if err != nil {
		return
	}
	if !e.pKey.is(pfi) {
		if b, err := p.proj.ReadFile(e.proj); err != nil || !bytes.Equal(b, e.p0) {
			return // the sandbox changed it meanwhile: the next pass merges
		}
	}
	p.reproject(e)
}

// conflict: both sides changed the file. The real side wins; the sandbox's
// version is kept in the state directory.
func (p *Projector) conflict(e *entry, p1 []byte) error {
	name := path.Join("conflicts", time.Now().UTC().Format("20060102T150405"), p.cfg.Name, e.proj)
	if err := os.MkdirAll(path.Join(p.cfg.State, path.Dir(name)), 0o700); err == nil {
		os.WriteFile(path.Join(p.cfg.State, name), p1, 0o600)
	}
	p.notice("both sides changed the file: the real one was kept, the sandbox's is in the state directory", e.real)
	return p.reproject(e)
}

// trash moves a real file the sandbox deleted into the state directory.
func (p *Projector) trash(e *entry) error {
	dst := path.Join(p.cfg.State, "trash", time.Now().UTC().Format("20060102T150405"), p.shown(e.real))
	if err := os.MkdirAll(path.Dir(dst), 0o700); err != nil {
		return err
	}
	b, err := p.real.ReadFile(e.real)
	if err == nil {
		err = os.WriteFile(dst, b, 0o600)
	}
	if err != nil && e.kind != kindLink {
		return err
	}
	if err := p.real.Remove(e.real); err != nil {
		return err
	}
	delete(p.byReal, e.real)
	delete(p.byProj, e.proj)
	p.cfg.Log.Info("deleted by the sandbox; kept in the state directory's trash", "path", p.shown(e.real))
	return nil
}

// realGone: the real file was deleted. Its projection goes too.
func (p *Projector) realGone(e *entry) {
	if pfi, err := p.proj.Lstat(e.proj); err == nil && !e.pKey.is(pfi) {
		if b, err := p.proj.ReadFile(e.proj); err == nil && !bytes.Equal(b, e.p0) {
			p.conflict(e, b)
		}
	}
	p.proj.Remove(e.proj)
	delete(p.byReal, e.real)
	delete(p.byProj, e.proj)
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
			if gitName(d.Name()) || skipDirs[d.Name()] || p.local[f+"/"] {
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
	for _, f := range fresh {
		real, ok := p.realName(f)
		if !ok {
			p.local[f] = true
			continue
		}
		if p.byReal[real] != nil {
			continue // projected under another name meanwhile
		}
		if p.inGit(real) {
			p.local[f] = true
			p.notice("a file the sandbox created would land in .git or behind a link; not written", real)
			continue
		}
		if ignored, err := p.ignored(ctx, real); err != nil {
			return err
		} else if ignored && !scrub.SecretFile(real) {
			p.local[f] = true
			continue
		}
		if _, err := p.real.Lstat(real); err == nil {
			p.local[f] = true // a real file the projection didn't include
			p.notice("a file the sandbox created exists on the real side but isn't projected; not written", real)
			continue
		}
		pfi, err := p.proj.Lstat(f)
		if err != nil {
			continue
		}
		e := &entry{real: real, proj: f, kind: kindText, mode: pfi.Mode().Perm(), secret: scrub.SecretFile(real),
			holders: map[string]bool{}, written: map[string]map[string]bool{}}
		p.byReal[real], p.byProj[f] = e, e
		if err := p.writeBack(e, p.unstandin(mustRead(p.proj, f)), pfi); err != nil {
			return err
		}
		if e.r0 == nil { // refused: try again when it changes
			delete(p.byReal, real)
			p.local[f] = true
		}
	}
	return nil
}

// realName resolves the markers in a projected name, for a file the sandbox
// created: identifiers the repository holds resolve; a name with any other
// marker stays in the sandbox.
func (p *Projector) realName(proj string) (string, bool) {
	proj, _ = p.mask(&entry{real: proj}, proj) // a value in clear: as its marker
	ms := standin.FindAll(p.cfg.Store, proj)
	var b strings.Builder
	last := 0
	for _, m := range ms {
		ent, ok := p.cfg.Store.InScope(m.ID)
		if !ok || ent.Type != m.Type {
			continue
		}
		if !identifier(m.Type) || !p.held[m.ID] || strings.ContainsAny(ent.Value, "/\x00") {
			p.notice("a file name with a marker the repository doesn't hold stays in the sandbox", "")
			return "", false
		}
		b.WriteString(proj[last:m.Start])
		b.WriteString(standin.Spelled(proj[m.Start:m.End], ent.Value))
		last = m.End
	}
	b.WriteString(proj[last:])
	return b.String(), true
}

func (p *Projector) ignored(ctx context.Context, real string) (bool, error) {
	if skipped(real) {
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

// writeReal writes a real file atomically, inside the workspace.
func (p *Projector) writeReal(real string, b []byte, mode fs.FileMode) error {
	if p.inGit(real) {
		return fmt.Errorf("fsproj: %q is in .git or behind a link: not written", real)
	}
	if dir := path.Dir(real); dir != "." {
		if err := p.real.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	sum := sha256.Sum256([]byte(real))
	tmp := path.Join(path.Dir(real), fmt.Sprintf(".redactproxy-%x.tmp", sum[:6]))
	if err := p.real.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	p.real.Chmod(tmp, mode)
	if err := p.real.Rename(tmp, real); err != nil {
		p.real.Remove(tmp)
		return err
	}
	return nil
}

func (p *Projector) raise(e alarm.Event) {
	e.Face, e.Path = "files", p.shown(e.Path)
	p.cfg.Alarms.Raise(e)
}

func (p *Projector) notice(kind, real string, set ...func(*alarm.Event)) {
	e := alarm.Event{Severity: alarm.Notice, Face: "files", Kind: kind, Path: p.shown(real)}
	for _, f := range set {
		f(&e)
	}
	p.cfg.Alarms.Raise(e)
}

func mustRead(r *os.Root, f string) []byte {
	b, _ := r.ReadFile(f)
	return b
}

// clear empties a tree.
func clear(r *os.Root) error {
	f, err := r.Open(".")
	if err != nil {
		return err
	}
	names, err := f.Readdirnames(-1)
	f.Close()
	if err != nil {
		return err
	}
	for _, n := range names {
		if err := r.RemoveAll(n); err != nil {
			return err
		}
	}
	return nil
}

func sortedKeys[V any](m map[string]V) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	slices.Sort(ks)
	return ks
}
