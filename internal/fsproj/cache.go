package fsproj

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"redactproxy/internal/standin"
)

// The projection cache. The projection outlives the proxy (a volume), so a
// start need not redact again what the last one did: a file whose real
// content is the same, whose projection is as the proxy wrote it, and that
// was redacted under the same dictionary, detectors and settings, keeps its
// projection. Redaction is a function of those, so the file would come out
// the same. Any doubt, and the file is projected as on a first start.
//
// The cache file is in the state directory, which the sandbox can't reach,
// sealed with a key from the store's. It holds names, sizes and hashes.

const (
	cacheFile  = "projection.cache"
	cacheLabel = "redactproxy projection cache"
	// cacheFormat changes with the cache file, or with how a file is
	// projected when the binary's hash wouldn't show it.
	cacheFormat = 1
)

type cache struct {
	Format      int               `json:"format"`
	Fingerprint string            `json:"fingerprint"`
	Files       map[string]cached `json:"files"` // by real path
}

// cached is one projected file as the last start left it.
type cached struct {
	Proj   string      `json:"proj"`
	Binary bool        `json:"binary,omitempty"`
	Mode   fs.FileMode `json:"mode"`
	Size   int64       `json:"size"`
	Real   string      `json:"real"`  // SHA-256 of the real content
	P0     string      `json:"p0"`    // of the projected content, with markers
	Shown  string      `json:"shown"` // of the projection's file, stand-ins in
}

// restored is a projected file the sandbox changed while its real file
// didn't: a change the last proxy had not taken back yet.
type restored struct {
	proj string
	b    []byte
	mode fs.FileMode
}

// exeSum is the hash of this binary: its detectors and how it projects.
var exeSum = sync.OnceValue(func() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	f, err := os.Open(exe)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
})

// fingerprint is what a file's projection depends on besides its content;
// "" when it can't be told.
func (p *Projector) fingerprint() string {
	if exeSum() == "" || p.cfg.State == "" {
		return ""
	}
	return p.cfg.Store.StateDigest(strconv.Itoa(cacheFormat), exeSum(), p.cfg.Engine.Settings(), strconv.FormatInt(p.cfg.MaxFile, 10))
}

func hashOf(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// loadCache returns the cache of the last start if it was made under fp;
// nil otherwise, and then everything is projected afresh.
func (p *Projector) loadCache(fp string) *cache {
	if fp == "" {
		return nil
	}
	b, err := os.ReadFile(filepath.Join(p.cfg.State, cacheFile))
	if err != nil {
		return nil
	}
	var c cache
	if b, err = p.cfg.Store.Unseal(cacheLabel, b); err != nil || json.Unmarshal(b, &c) != nil {
		p.cfg.Log.Warn("the projection cache can't be read; projecting every file")
		return nil
	}
	if c.Format != cacheFormat || c.Fingerprint != fp {
		p.cfg.Log.Info("the dictionary, the detectors or the settings changed; projecting every file")
		return nil
	}
	return &c
}

// reusable returns the files of set the cache vouches for, read, and the
// projected files the sandbox changed whose real files are as they were.
// It reads both sides and redacts nothing.
func (p *Projector) reusable(set map[string]fileInfo, c *cache, tick func(string)) (map[string]*entry, map[string]restored) {
	kept, restore := map[string]*entry{}, map[string]restored{}
	for _, f := range sortedKeys(set) {
		x, ok := c.Files[f]
		if !ok {
			continue
		}
		fi, err := p.real.Lstat(f)
		if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != x.Mode || fi.Size() != x.Size || fi.Size() > p.cfg.MaxFile {
			continue
		}
		r0, err := p.real.ReadFile(f)
		if err != nil || hashOf(r0) != x.Real {
			continue
		}
		pfi, err := p.proj.Lstat(x.Proj)
		if err != nil || !pfi.Mode().IsRegular() {
			continue
		}
		shown, err := p.proj.ReadFile(x.Proj)
		if err != nil {
			continue
		}
		if hashOf(shown) != x.Shown || pfi.Mode().Perm() != x.Mode|0o200 {
			restore[f] = restored{x.Proj, shown, pfi.Mode().Perm()}
			continue
		}
		p0 := p.unstandin(shown)
		if hashOf(p0) != x.P0 {
			continue
		}
		e := &entry{real: f, proj: x.Proj, kind: kindText, mode: x.Mode, rKey: keyOf(fi), tracked: set[f].tracked, secret: set[f].secret,
			r0: r0, p0: p0, holders: map[string]bool{}, written: map[string]map[string]bool{}}
		if x.Binary {
			e.kind = kindBinary
		}
		kept[f] = e
		tick(f)
	}
	return kept, restore
}

// prune removes from the projection everything but the kept files.
func (p *Projector) prune(kept map[string]*entry) error {
	files, dirs := map[string]bool{}, map[string]bool{}
	for _, e := range kept {
		files[e.proj] = true
		for d := path.Dir(e.proj); d != "."; d = path.Dir(d) {
			dirs[d] = true
		}
	}
	var gone []string
	err := fs.WalkDir(p.proj.FS(), ".", func(f string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case f == ".":
		case d.IsDir() && !dirs[f]:
			gone = append(gone, f)
			return fs.SkipDir
		case !d.IsDir() && !files[f]:
			gone = append(gone, f)
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, f := range gone {
		if err := p.proj.RemoveAll(f); err != nil {
			return err
		}
	}
	return nil
}

// keep takes a kept file into the projector as project would have.
func (p *Projector) keep(e *entry) bool {
	pfi, err := p.proj.Lstat(e.proj)
	if err != nil || !pfi.Mode().IsRegular() {
		return false
	}
	e.pKey = keyOf(pfi)
	p.hold(e, e.p0)
	// As projectName: identifiers in the names it redacted.
	rs, ps := strings.Split(e.real, "/"), strings.Split(e.proj, "/")
	for i := range ps {
		if i < len(rs) && rs[i] != ps[i] {
			for _, m := range standin.FindAll(p.cfg.Store, ps[i]) {
				if identifier(m.Type) {
					p.held[m.ID] = true
				}
			}
		}
	}
	p.byReal[e.real], p.byProj[e.proj] = e, e
	p.reused++
	return true
}

// restore puts back the sandbox's change to f's projection, projected again
// as it was: the first sync takes it to the real file as any change.
func (p *Projector) restore(f string, r restored) {
	e := p.byReal[f]
	if r.b == nil || e == nil || e.proj != r.proj || e.kind == kindLink {
		return
	}
	if err := p.proj.WriteFile(e.proj, r.b, r.mode); err != nil {
		return
	}
	p.proj.Chmod(e.proj, r.mode)
	p.cfg.Log.Info("a change the sandbox made before the proxy stopped is kept", "path", f)
}

// saveCache records the projected files that are as this start's
// dictionary makes them: those projected after it last grew. A failure
// only costs the next start time.
func (p *Projector) saveCache(at map[string]uint64, restore map[string]restored) {
	fp := p.fingerprint()
	if fp == "" {
		return
	}
	v := p.cfg.Store.Version()
	c := cache{Format: cacheFormat, Fingerprint: fp, Files: map[string]cached{}}
	for f, e := range p.byReal {
		if e.kind == kindLink || at[f] != v || restore[f].b != nil {
			continue
		}
		shown, err := p.standins(e)
		if err != nil {
			continue
		}
		c.Files[f] = cached{Proj: e.proj, Binary: e.kind == kindBinary, Mode: e.mode, Size: int64(len(e.r0)),
			Real: hashOf(e.r0), P0: hashOf(e.p0), Shown: hashOf(shown)}
	}
	if err := p.writeCache(c); err != nil {
		p.cfg.Log.Warn("the projection cache was not written", "err", err)
	}
}

func (p *Projector) writeCache(c cache) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if b, err = p.cfg.Store.Seal(cacheLabel, b); err != nil {
		return err
	}
	f, err := os.CreateTemp(p.cfg.State, ".projection-cache-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // no-op after the rename
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), filepath.Join(p.cfg.State, cacheFile)); err != nil {
		return fmt.Errorf("fsproj: %w", err)
	}
	return nil
}
