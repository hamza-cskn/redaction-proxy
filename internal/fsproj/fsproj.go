// Package fsproj is the proxy's filesystem face: the sandbox sees a scrubbed
// projection of the workspace, never the workspace itself.
//
// Inward, every projected file is redacted, its name too, and the real .git,
// ignored paths and encoded containers are withheld. Outward, a file the
// sandbox changed goes back to the real disk by a line merge: lines the
// sandbox kept are copied from the real file byte for byte, and only lines
// it wrote are looked at. A known value in clear in them is a leak or a guess:
// it is alarmed, and taken as its marker. A marker becomes its value only if
// the file holds that value: it was in the file when that was projected, the
// file is an untracked secret file, or the value is an identifier the
// repository already contains. Any other marker stays one on the real disk.
// Text too large for a marker is only in the real file, and stays there
// (cut.go).
//
// Every real-side path is opened through an os.Root: nothing the sandbox
// names can lead out of the workspace, through ".." or a symlink.
package fsproj

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path"
	"slices"
	"sync"
	"time"

	"redactproxy/internal/alarm"
	"redactproxy/internal/database"
	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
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
	// Databases is told which databases the files name, before the first sandbox of all;
	// nil: nobody asks.
	Databases func([]database.Named)
	// Git runs git in the real workspace, and no program that a repository's
	// settings name; nil when it is not a repository.
	Git func(ctx context.Context, args ...string) ([]byte, error)
	// Let are the files that git ignores and the user let the sandbox have all
	// the same: their settings, by path from the workspace's root (let.go).
	Let     []string
	Engine  *detect.Engine
	Store   *store.Store
	Alarms  *alarm.Bus
	Log     *slog.Logger
	MaxFile int64         // larger files are withheld; default 16 MiB
	Every   time.Duration // the sync interval; default 1s
}

// Projector keeps the projection and the workspace in step. A pass (sync) goes over
// both, one at a time.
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
	typed   map[string]bool   // marker IDs of the values the user was told of that went to a file as typed (tellTyped)
	lists   map[string]bool   // files named as PgBouncer's list of users (findLists), by anycase.Fold; false: not any more
	ignore  map[string]bool   // real paths that git ignores: secret files, the only ones of them that are projected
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
	written map[string]map[string]bool
	told    map[string]bool // the large values the user was told of: line after line holds a part of one
	// cuts: the text behind each cut the file held when projected, as it
	// stands in the file.
	cuts map[string]string
	// The sandbox's version that can't be taken, and since when (refused).
	waitKey  statKey
	waitFrom time.Time
	behind   bool // not redacted with the grown dictionary yet (rescrub)
	back     int  // how many of the values that are none any more were looked for in it (putBack)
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
	return &Projector{
		cfg: cfg, real: real, proj: proj,
		quiet: racyWindow, forVersions: forVersions, due: make(chan struct{}, 1),
		byReal: map[string]*entry{}, byProj: map[string]*entry{}, Withheld: map[string]string{},
		local: map[string]bool{}, waiting: map[string]*entry{}, deleted: map[string]map[string]string{},
		held: map[string]bool{}, folds: map[string]bool{}, repos: map[string]bool{},
		undone: map[string][2]string{}, failures: map[string]failure{}, told: map[[3]string]bool{},
		coverOwner: map[string][]store.Entry{}, coversAfter: map[uint64]map[string]bool{}, coversBefore: map[uint64]map[string]bool{},
	}, nil
}

// Close releases both trees.
func (p *Projector) Close() {
	p.real.Close()
	p.proj.Close()
}

// identifier types: they reference each other across files, so a file may
// receive one the repository already contains.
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
	if err := p.projectAll(set); err != nil {
		return err
	}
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
	p.putBack()
	p.tellMarkers()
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

// projectAll projects the files of set for the first time. One that can't be is left to
// the first pass.
func (p *Projector) projectAll(set map[string]fileInfo) error {
	for i, f := range sortedKeys(set) {
		p.step("projecting %s", i, len(set))
		err := p.project(f, set[f])
		if err == nil {
			continue
		}
		var u *undone
		if !errors.As(err, &u) {
			return err
		} else if u.what == notKept {
			return p.cantSetAside(f, err)
		}
		p.fails(notShown, f, err)
	}
	p.step("projecting %s", len(set), len(set))
	return nil
}

// learnNames tells the store which of the values that only a guess found the
// code has as names, time.Local in a comment, and which of the others are a word
// that it has as one: a password sunshine, and a variable of that name. Such a
// value is hidden where it was found, and the code stays code. It is done before
// the sandbox starts: afterwards the sandbox could put a password into the code,
// by its marker, and read it there.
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
	left := setOf(append(p.cfg.Store.Names(names, store.Origin{Source: store.SourceFile, Rule: "name"}), p.cfg.Store.Words(sortedKeys(words))...))
	for i, f := range files {
		p.step("checking %s again", i, len(files))
		p.showNames(p.byReal[f], left)
	}
	p.step("checking %s again", len(files), len(files))
}

// showNames projects e again if it has a marker of ids, values that are shown now, in it
// or in its name: what the code imports is called so.
func (p *Projector) showNames(e *entry, ids map[string]bool) {
	for id := range e.holders {
		if ids[id] {
			p.rescrub(e)
			break
		}
	}
	named := slices.ContainsFunc(standin.FindAll(p.cfg.Store, e.proj), func(m marker.Match) bool { return ids[m.ID] })
	ne := p.byReal[e.real]
	if !named || ne == nil || ne.proj != e.proj {
		return
	}
	if err := alone(func() error { return p.reproject(ne) }); err != nil {
		p.hide(ne, err)
	} else if ne = p.byReal[e.real]; ne == nil || ne.proj != e.proj {
		p.unproject(e.proj)
	}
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
			swallow(ctx, changed)
		}
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-changed:
			if swallow(ctx, changed); ctx.Err() != nil {
				return nil
			}
			sync()
		case <-p.due:
			sync()
		case <-t.C:
			sync()
		}
	}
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

// swallow waits a moment, and takes what comes meanwhile on changed: a burst of writes,
// or events from our own.
func swallow(ctx context.Context, changed <-chan struct{}) {
	select {
	case <-time.After(150 * time.Millisecond):
	case <-ctx.Done():
	}
	select {
	case <-changed:
	default:
	}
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
	gone := p.gone(set)
	if p.byGit != nil {
		p.trace(set, gone)
		p.byGit.again = false
		defer func() {
			if !p.byGit.again {
				p.byGit = nil
			}
		}()
	}
	p.syncReal(set, movedFrom(gone))
	if err := p.sandboxNew(ctx); err != nil {
		return err
	}
	p.putBack()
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

// syncReal takes over, both ways, what changed in the files of the workspace: set. moved
// has those that are gone (movedFrom).
func (p *Projector) syncReal(set map[string]fileInfo, moved map[int64]map[string][]*entry) {
	for _, f := range sortedKeys(set) {
		e := p.byReal[f]
		if e == nil {
			if _, withheld := p.Withheld[f]; withheld {
				continue
			}
			if err := alone(func() error { return p.arrived(f, set[f], moved) }); err != nil {
				p.fails(notShown, f, err)
				p.askAgain()
			}
			continue
		}
		if err := alone(func() error { return p.syncEntry(e) }); err != nil {
			if what := p.fails(notWritten, f, err); what == notShown || what == notShownYet {
				p.askAgain()
			}
		}
	}
	for f, e := range p.byReal {
		if _, ok := set[f]; !ok {
			if err := alone(func() error { return p.realGone(e) }); err != nil {
				p.fails(notKept, f, err)
			}
		}
	}
}

// askAgain keeps what git did for the sandbox for the next pass: a file that it changed
// could not be projected in this one.
func (p *Projector) askAgain() {
	if p.byGit != nil {
		p.byGit.again = true
	}
}

// syncEntry handles one projected file whose real path still exists.
func (p *Projector) syncEntry(e *entry) error {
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

func setOf(all []string) map[string]bool {
	set := map[string]bool{}
	for _, s := range all {
		set[s] = true
	}
	return set
}

func sortedKeys[V any](m map[string]V) []string { return slices.Sorted(maps.Keys(m)) }
