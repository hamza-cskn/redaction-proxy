//go:build linux || darwin

package fsproj

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"redactproxy/internal/alarm"
	"redactproxy/internal/testkit"
)

var inChild, asOrdinaryUser = testkit.InChild, testkit.AsOrdinaryUser

// limit sets one of the process's limits until the function it returns is called.
func limit(t *testing.T, what int, n uint64) func() {
	var was syscall.Rlimit
	if err := syscall.Getrlimit(what, &was); err != nil {
		t.Fatal(err)
	}
	now := was
	now.Cur = n
	if err := syscall.Setrlimit(what, &now); err != nil {
		t.Fatal(err)
	}
	return func() {
		if err := syscall.Setrlimit(what, &was); err != nil {
			t.Fatal(err)
		}
	}
}

// workDone is a workspace in which both sides did something since the last pass,
// and what becomes of it when every write and read works.
type workDone struct {
	*rig
	user, sandbox map[string]string // what each has before the pass
	both          map[string]string // and both have in the end, but for the values
	aside, trash  map[string]string
}

func newWorkDone(t *testing.T, git bool) *workDone {
	type files = map[string]string
	pw := testkit.Entropy(20, 9901)
	env := "DB_PASSWORD=" + pw + "\nPORT=5432\n"
	r := newRig(t, git, files{"edited": "one, as it was\n", "deleted": "two, as it was\n", "d/both": "three, as it was\n",
		"d/users": "four, as it was\n", ".env": env, "a/file": "five, as it was\n", "same": "six, as it was\n"})
	r.p.quiet = 0
	r.put("edited", "one, by the sandbox\n")
	r.must(os.Remove(r.at("deleted")))
	r.put("d/both", "three, by the sandbox\n")
	r.put(".env", r.readProj(".env")+"HOST=localhost\n")
	r.put("new", "an hour of work\n")
	r.put("d/e/new", "another hour of work\n")
	r.must(os.RemoveAll(r.at("a")))
	r.put("a", "a file, not a directory\n")
	r.writeReal("d/both", "three, by the user\n")
	r.writeReal("d/users", "four, by the user\n")
	r.writeReal("users", "a new one, by the user\n")
	return &workDone{rig: r, user: r.files(r.real), sandbox: r.files(r.proj),
		both: files{"edited": "one, by the sandbox\n", "d/both": "three, by the user\n", "d/users": "four, by the user\n", "users": "a new one, by the user\n",
			"new": "an hour of work\n", "d/e/new": "another hour of work\n", "a": "a file, not a directory\n", "same": "six, as it was\n",
			".env": env + "HOST=localhost\n"},
		aside: files{"d/both": "three, by the sandbox\n"}, trash: files{"deleted": "two, as it was\n", "a/file": "five, as it was\n"}}
}

// lost returns what one side wrote and nobody has any more, or has half of.
func (w *workDone) lost() (out []string) {
	have := map[string]bool{}
	for _, files := range []map[string]string{w.files(w.real), w.files(w.proj), w.kept("conflicts"), w.kept("trash")} {
		for f, c := range files {
			have[c] = true
			if strings.TrimSpace(c) == "" || strings.Contains(f, tmpPrefix) {
				out = append(out, f+" is left with "+c)
			}
		}
	}
	old := map[string]bool{"one, as it was\n": true, "four, as it was\n": true} // edited by one, and by the other
	for _, files := range []map[string]string{w.user, w.sandbox} {
		for f, c := range files {
			if !have[c] && !old[c] && f != ".env" {
				out = append(out, f+" with "+c)
			}
		}
	}
	return out
}

// done says what is wrong when all works again.
func (w *workDone) done(t *testing.T) {
	t.Helper()
	w.sync()
	w.sync()
	if got := w.files(w.real); !same(got, w.both) {
		t.Errorf("then the user has %q, want %q", got, w.both)
	}
	shown := maps.Clone(w.both)
	shown[".env"] = w.sandbox[".env"]
	if got := w.files(w.proj); !same(got, shown) {
		t.Errorf("then the sandbox has %q, want %q", got, shown)
	}
	if got := w.kept("conflicts"); !same(got, w.aside) {
		t.Errorf("set aside: %q, want %q", got, w.aside)
	}
	if got := w.kept("trash"); !same(got, w.trash) {
		t.Errorf("in the trash: %q, want %q", got, w.trash)
	}
}

// On a full disk a file can be made and gets no bytes, or some. Each side keeps
// what it has, and as soon as there is room all goes its way.
func TestDiskIsFull(t *testing.T) {
	if !inChild(t) {
		return
	}
	for _, git := range []bool{false, true} {
		for _, room := range []uint64{0, 9} {
			w := newWorkDone(t, git)
			more := limit(t, syscall.RLIMIT_FSIZE, room)
			for i := range 4 {
				w.p.Sync(context.Background())
				if lost := w.lost(); len(lost) > 0 {
					t.Errorf("git %v, %d bytes, pass %d: lost: %q", git, room, i, lost)
				}
				if got := w.files(w.real); !same(got, w.user) {
					t.Errorf("git %v, %d bytes, pass %d: the user has %q", git, room, i, got)
				}
			}
			var told []string
			for _, ev := range w.events(alarm.Notice) {
				told = append(told, ev.Kind+" "+ev.Path+": "+ev.Detail)
			}
			slices.Sort(told)
			why := syscall.EFBIG.Error()
			// With the sandbox's line .env names a database (localhost:5432). Whose word that is
			// has to be kept before the file is written.
			want := []string{notWritten + " .env: " + why + " (and 3 more files)", notWritten + " a: directory not empty", notKept + " d/both: " + why,
				notDeleted + " a/file: " + why + " (and 1 more files)", notShown + " d/users: " + why + " (and 1 more files)", notSaved + " : " + why}
			slices.Sort(want)
			if !slices.Equal(told, want) {
				t.Errorf("git %v, %d bytes: told %q, want %q", git, room, told, want)
			}
			more()
			w.done(t)
		}
	}
}

// Too many files are open: a file that can't be read isn't gone, and isn't empty.
// Each number of files that can still be opened stops the pass somewhere else.
func TestTooManyOpenFiles(t *testing.T) {
	if !inChild(t) {
		return
	}
	for _, git := range []bool{false, true} {
		stopped := 0
		for n := range uint64(12) {
			w := newWorkDone(t, git)
			free, err := syscall.Dup(0)
			w.must(err)
			w.must(syscall.Close(free))
			more := limit(t, syscall.RLIMIT_NOFILE, uint64(free)+n)
			err = w.p.Sync(context.Background())
			more()
			if err != nil || len(w.p.undone) > 0 {
				stopped++
			}
			if lost := w.lost(); len(lost) > 0 {
				t.Errorf("git %v, %d files: lost: %q", git, n, lost)
			}
			for side, had := range map[string]map[string]string{w.real: w.user, w.proj: w.sandbox} {
				has := w.files(side)
				for f := range had {
					if _, ok := has[f]; !ok && w.trash[f] == "" {
						t.Errorf("git %v, %d files: %s is gone from %s", git, n, f, side)
					}
				}
			}
			w.done(t)
		}
		if stopped < 2 {
			t.Errorf("git %v: only %d passes met the limit", git, stopped)
		}
	}
}

// The proxy's own directory is told by what is in it. When that can't be read just
// now, it is one still: its files stay out.
func TestOwnDirectoryWithTooManyOpenFiles(t *testing.T) {
	if !inChild(t) {
		return
	}
	for n := range uint64(12) {
		files, _ := ownState("old", 7060)
		files["z"] = "z\n"
		r := newRig(t, false, files)
		free, err := syscall.Dup(0)
		r.must(err)
		r.must(syscall.Close(free))
		more := limit(t, syscall.RLIMIT_NOFILE, uint64(free)+n)
		r.p.Sync(context.Background())
		own := slices.Clone(r.p.own)
		more()
		for range 2 {
			if got := r.files(r.proj); !same(got, map[string]string{"z": "z\n"}) || !slices.Equal(own, []string{"old"}) {
				t.Fatalf("%d files: the sandbox has %q; the proxy's own: %q", n, sortedKeys(got), own)
			}
			r.sync()
			own = r.p.own
		}
	}
}

// What a pass tries and can't do changes files too: a temporary file comes and
// goes. That is no reason for the next pass, which would be one for another.
func TestFailingPassesRest(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("nothing watches the files there")
	}
	if !inChild(t) {
		return
	}
	for name, change := range map[string]func(r *rig){
		"a write to the real disk": func(r *rig) { r.put("a", "one, by the sandbox\n") },
		"one to the projection":    func(r *rig) { r.writeReal("a", "one, by the user\n") },
	} {
		r := newRig(t, true, map[string]string{"a": "one, as it was\n"})
		var passes atomic.Int32
		git := r.p.cfg.Git
		r.p.cfg.Git = func(ctx context.Context, args ...string) ([]byte, error) {
			if slices.Contains(args, "--cached") {
				passes.Add(1)
			}
			return git(ctx, args...)
		}
		change(r)
		more := limit(t, syscall.RLIMIT_FSIZE, 0)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { r.p.Run(ctx); close(done) }()
		for i := 0; passes.Load() == 0 && i < 600; i++ { // until it watches
			r.must(os.MkdirAll(r.at(fmt.Sprintf("made%d", i)), 0o755))
			time.Sleep(50 * time.Millisecond)
		}
		first, again := passes.Load(), int32(2)
		for i := 0; again > 1 && i < 10; i++ { // those that are due still come
			before := passes.Load()
			time.Sleep(time.Second)
			again = passes.Load() - before
		}
		if first == 0 || again > 1 {
			t.Errorf("%s: %d passes, and still %d in a second", name, first, again)
		}
		cancel()
		<-done
		if more(); len(r.p.undoneBefore) != 1 {
			t.Errorf("%s: what failed: %v", name, r.p.undoneBefore)
		}
	}
}

// What the proxy learns while the projection's disk is full goes out of sight all
// the same: the file that has it is gone from the sandbox until it can be written.
func TestValueLearnedOnAFullDisk(t *testing.T) {
	if !inChild(t) {
		return
	}
	pw := testkit.Entropy(20, 9902)
	text := "see " + pw + " there\n"
	r := newRig(t, false, map[string]string{"notes.txt": text, "z": "z\n"})
	if !strings.Contains(r.readProj("notes.txt"), pw) {
		t.Skip("the rules find it in a sentence")
	}
	r.writeReal(".env", "DB_PASSWORD="+pw+"\n")
	more := limit(t, syscall.RLIMIT_FSIZE, 0)
	for range 2 {
		r.p.Sync(context.Background())
		for f, c := range r.files(r.proj) {
			testkit.AssertNoLeak(t, c, f, pw)
		}
	}
	if got := r.readReal("notes.txt"); got != text {
		t.Errorf("the user has %q", got)
	}
	more()
	r.sync()
	if got := r.readProj("notes.txt"); got == "" || strings.Contains(got, pw) || r.readReal("notes.txt") != text {
		t.Errorf("then the sandbox has %q", got)
	}
}

// What the proxy may not do: the directory is read-only, or somebody else's. The
// test is an ordinary user's, as root may do everything.
func TestNotPermitted(t *testing.T) {
	if !inChild(t) {
		return
	}
	asOrdinaryUser(t)
	type files = map[string]string
	all := files{"d/a": "one\n", "d/b": "two\n", "z": "z\n"}
	with := func(more files) files {
		out := maps.Clone(all)
		out["z"] = "edited\n" // in the same pass
		maps.Copy(out, more)
		for f, c := range more {
			if c == "" {
				delete(out, f)
			}
		}
		return out
	}
	for name, c := range map[string]struct {
		at    string // what may not be read or written: a path from the rig's root
		mode  os.FileMode
		do    func(r *rig)
		told  []string
		then  files // on both sides when it may be
		aside files
	}{
		"a new file in a read-only directory": {at: "real/d", mode: 0o555, do: func(r *rig) { r.put("d/new", "new\n") },
			told: []string{notWritten + " d/new"}, then: with(files{"d/new": "new\n"})},
		"an edit in one": {at: "real/d", mode: 0o555, do: func(r *rig) { r.put("d/a", "one\nmore\n") },
			told: []string{notWritten + " d/a"}, then: with(files{"d/a": "one\nmore\n"})},
		"a file deleted in one": {at: "real/d", mode: 0o555, do: func(r *rig) { r.must(os.Remove(r.at("d/a"))) },
			told: []string{notDeleted + " d/a"}, then: with(files{"d/a": ""})},
		"a directory that can't be listed": {at: "real/d", mode: 0o311, do: func(r *rig) { r.put("d/a", "one\nmore\n") },
			told: []string{notListed + " d", notShown + " d/a"}, then: with(files{"d/a": "one\nmore\n"})},
		"one that nothing can be done in": {at: "real/d", mode: 0, do: func(r *rig) {
			r.put("d/a", "one\nmore\n")
			r.must(os.Remove(r.at("d/b")))
			r.put("d/new", "new\n")
		}, told: []string{notListed + " d", notShown + " d/a", notWritten + " d/new"}, then: with(files{"d/a": "one\nmore\n", "d/b": "", "d/new": "new\n"})},
		"a file that can't be read": {at: "real/d/a", mode: 0, do: func(r *rig) { r.put("d/a", "one\nmore\n") },
			told: []string{notShown + " d/a"}, then: with(files{"d/a": "one\nmore\n"})},
		"a new one of the user's": {at: "real/new", mode: 0, do: func(r *rig) { r.writeReal("new", "new\n") },
			told: []string{notShown + " new"}, then: with(files{"new": "new\n"})},
		"a new one of the sandbox's": {at: "proj/new", mode: 0, do: func(r *rig) { r.put("new", "new\n") },
			told: []string{notRead + " new"}, then: with(files{"new": "new\n"})},
		"an edited one of the sandbox's": {at: "proj/d/a", mode: 0, do: func(r *rig) { r.put("d/a", "one\nmore\n") },
			told: []string{notRead + " d/a"}, then: with(files{"d/a": "one\nmore\n"})},
		"the projection": {at: "proj/d", mode: 0o555, do: func(r *rig) { r.writeReal("d/new", "new\n") },
			told: []string{notShown + " d/new"}, then: with(files{"d/new": "new\n"})},
		"the state directory": {at: "state", mode: 0o555, do: func(r *rig) { r.put("d/a", "the sandbox's\n"); r.writeReal("d/a", "the user's\n") },
			told: []string{notKept + " d/a"}, then: with(files{"d/a": "the user's\n"}), aside: files{"d/a": "the sandbox's\n"}},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, false, all)
			r.p.quiet = 0
			at := map[string]string{"real": r.real, "proj": r.proj, "state": r.cfg.State}
			side, rest, _ := strings.Cut(c.at, "/")
			at[side] = filepath.Join(at[side], rest)
			r.must(os.MkdirAll(r.cfg.State, 0o755))
			c.do(r)
			r.put("z", "edited\n")
			user, sandbox := r.files(r.real), r.files(r.proj)
			fi, err := os.Stat(at[side])
			r.must(err)
			r.must(os.Chmod(at[side], c.mode))
			t.Cleanup(func() { os.Chmod(at[side], 0o755) })
			for range 3 {
				r.p.Sync(context.Background())
			}
			r.must(os.Chmod(at[side], fi.Mode().Perm()))
			for f, had := range user {
				if got := r.files(r.real)[f]; got != had && got != sandbox[f] {
					t.Errorf("the user has %q in %s", got, f)
				}
			}
			if r.readReal("z") != "edited\n" {
				t.Error("a file that nothing is wrong with waits too")
			}
			for f, had := range sandbox {
				if got := r.files(r.proj)[f]; got != had {
					t.Errorf("the sandbox has %q in %s", got, f)
				}
			}
			if trash, aside := r.kept("trash"), r.kept("conflicts"); len(trash)+len(aside) > 0 {
				t.Errorf("copies: %q %q", trash, aside)
			}
			var told []string
			for _, ev := range r.events(alarm.Notice) {
				told = append(told, ev.Kind+" "+ev.Path)
				if !strings.HasPrefix(ev.Detail, "permission denied") {
					t.Errorf("%s: %s", ev.Kind, ev.Detail)
				}
			}
			slices.Sort(told)
			slices.Sort(c.told)
			if !slices.Equal(told, c.told) {
				t.Errorf("told %q, want %q", told, c.told)
			}
			r.sync()
			r.sync()
			if got := r.files(r.real); !same(got, c.then) {
				t.Errorf("then the user has %q, want %q", got, c.then)
			}
			if got := r.files(r.proj); !same(got, c.then) {
				t.Errorf("then the sandbox has %q, want %q", got, c.then)
			}
			if got := r.kept("conflicts"); !same(got, c.aside) {
				t.Errorf("set aside: %q", got)
			}
		})
	}
	t.Run("a file that can't be read at the launch", func(t *testing.T) {
		r := newRig(t, false, all)
		at := filepath.Join(r.real, "d/a")
		r.must(os.Chmod(at, 0))
		r.relaunch(nil)
		r.sync()
		if got := r.files(r.proj); !same(got, files{"d/b": "two\n", "z": "z\n"}) {
			t.Errorf("the sandbox has %q", got)
		}
		if ev := r.events(alarm.Notice); len(ev) != 1 || ev[0].Kind != notShown || ev[0].Path != "d/a" {
			t.Errorf("events: %+v", ev)
		}
		r.must(os.Chmod(at, 0o644))
		r.sync()
		if got := r.files(r.proj); !same(got, all) {
			t.Errorf("then the sandbox has %q", got)
		}
	})
	t.Run("a file with a value that becomes known", func(t *testing.T) {
		pw := testkit.Entropy(20, 9904)
		r := newRig(t, false, files{"notes.txt": "see " + pw + " there\n"})
		r.must(os.Chmod(filepath.Join(r.real, "notes.txt"), 0))
		r.writeReal(".env", "DB_PASSWORD="+pw+"\n")
		for range 2 {
			r.sync()
			for f, c := range r.files(r.proj) {
				testkit.AssertNoLeak(t, c, f, pw)
			}
		}
		r.must(os.Chmod(filepath.Join(r.real, "notes.txt"), 0o644))
		r.sync()
		if got := r.readProj("notes.txt"); !strings.HasPrefix(got, "see ") || strings.Contains(got, pw) {
			t.Errorf("then the sandbox has %q", got)
		}
	})
	// Git brings a password back to where no rule finds it. What it did is known
	// until the file is shown.
	t.Run("a file that git changed", func(t *testing.T) {
		word := testkit.Word(9903)
		r := newRig(t, false, files{"config.yml": "a: 1\npassword: " + word + "\n"})
		r.sandboxWrite("config.yml", "a: 1\n")
		r.move(r.real, "config.yml", "config.go")
		r.sync()
		at := filepath.Join(r.real, "config.go")
		r.p.WhileGit(context.Background(), func() GitsWork {
			r.writeReal("config.go", "a: 1\npassword: "+word+"\n")
			r.must(os.Chmod(at, 0))
			return GitsWork{}
		})
		r.sync()
		r.must(os.Chmod(at, 0o644))
		r.sync()
		if got := r.readProj("config.go"); !strings.Contains(got, "password: ") || strings.Contains(got, word) {
			t.Errorf("the sandbox has %q", got)
		}
	})
	// Nobody knows then what the write would replace.
	t.Run("a file that could be read when the pass looked at it", func(t *testing.T) {
		r := newRig(t, false, all)
		r.put("d/a", "one\nmore\n")
		at := filepath.Join(r.real, "d/a")
		r.must(os.Chtimes(at, time.Time{}, time.Now().Add(-time.Hour)))
		r.must(os.Chmod(at, 0))
		fi, err := os.Stat(at)
		r.must(err)
		r.p.byReal["d/a"].rKey = statKey{fi.Size(), fi.ModTime(), fi.Mode(), false}
		r.p.Sync(context.Background())
		r.must(os.Chmod(at, 0o644))
		if got := r.readReal("d/a"); got != "one\n" {
			t.Errorf("the user has %q", got)
		}
		if ev := r.events(alarm.Notice); len(ev) != 1 || ev[0].Kind != notWritten || ev[0].Path != "d/a" {
			t.Errorf("events: %+v", ev)
		}
	})
}

// A file that the sandbox forbids to read is set aside like any other: it is this
// user's. The launch would end there each time otherwise.
func TestForbiddenFileIsSetAside(t *testing.T) {
	if !inChild(t) {
		return
	}
	asOrdinaryUser(t)
	r := newRig(t, false, map[string]string{"a": "one\n", "z": "z\n"})
	r.block("a")
	r.put("a", "one\ntwo\n")
	r.put("new", "an hour of work\n")
	r.must(os.Chmod(r.at("new"), 0))
	r.sync()
	r.must(os.Chmod(r.at("a"), 0))
	r.writeReal("a", "mine\n")
	r.must(os.Remove(r.p.leftFile())) // so nobody knows what "new" is
	r.relaunch(nil)
	if got := r.kept("conflicts"); !same(got, map[string]string{"a": "one\ntwo\n", "new": "an hour of work\n"}) {
		t.Errorf("set aside: %q", got)
	}
	if got := r.files(r.proj); !same(got, map[string]string{"a": "mine\n", "z": "z\n"}) {
		t.Errorf("the sandbox has %q", got)
	}
}

// Where the state directory takes no list no session begins: what can't be written
// then would be lost with it, and nobody would know.
func TestNoSessionWithoutTheList(t *testing.T) {
	if !inChild(t) {
		return
	}
	asOrdinaryUser(t)
	r := newRig(t, false, map[string]string{"a": "one\n"})
	r.must(os.RemoveAll(filepath.Join(r.cfg.State, leftDir)))
	r.must(os.Chmod(r.cfg.State, 0o555))
	t.Cleanup(func() { os.Chmod(r.cfg.State, 0o755) })
	if err := r.tryRelaunch(nil); err == nil || !strings.Contains(err.Error(), "takes no list") || !errors.Is(err, fs.ErrPermission) {
		t.Errorf("the launch: %v", err)
	}
}

// Where a full disk takes nothing in place either, a small list is tried. If that
// can't be, the list says that it is none, and the next launch looks for itself.
func TestListOnAFullDisk(t *testing.T) {
	if !inChild(t) {
		return
	}
	why, work := syscall.EFBIG.Error(), strings.Repeat("an hour of work\n", 1000)
	for _, room := range []uint64{4096, 0} {
		r := newRig(t, false, map[string]string{"a": "one\n"})
		r.p.quiet = 0
		r.put("new", work)
		more := limit(t, syscall.RLIMIT_FSIZE, room)
		u := r.p.Unwritten(context.Background())
		more()
		if kept := room > 0; u.Files["new"] != why || len(u.Files) != 1 || u.Kept != kept {
			t.Errorf("room for %d bytes: %+v", room, u)
		} else if l := LeftIn(r.cfg.State); l.Kept != kept || len(l.Files) == 1 != kept {
			t.Errorf("room for %d bytes: left: %+v", room, l)
		}
		r.relaunch(nil)
		mine, aside := map[string]string{"a": "one\n", "new": work}, map[string]string{}
		if room == 0 {
			delete(mine, "new")
			aside["new"] = work
		}
		if got := r.files(r.real); !same(got, mine) {
			t.Errorf("room for %d bytes: the user has %.200q", room, got)
		}
		if got := r.kept("conflicts"); !same(got, aside) {
			t.Errorf("room for %d bytes: set aside: %.200q", room, got)
		}
	}
}

// A container keeps its database in the project, ./data/postgres, and it belongs to
// another user (the second review's finding 2). It stays out of the sandbox, and so
// does a file that only another user reads. The start says so, once, and all else goes
// on. As soon as they can be read they are there.
func TestStartBesideWhatCannotBeRead(t *testing.T) {
	type files = map[string]string
	if !inChild(t) {
		return
	}
	asOrdinaryUser(t)
	all := files{"main.go": "package main\n", "data/postgres/base/1": "17\n", "data/postgres/PG_VERSION": "17\n", "key.txt": "theirs\n", "z": "z\n"}
	for git, want := range map[bool][]string{
		false: {"data/postgres " + notEntered, "key.txt " + notShown},
		true:  {"data/postgres/PG_VERSION " + notShown}, // and two more: git names the files, if it has them
	} {
		r := newRig(t, git, all)
		closed := []string{filepath.Join(r.real, "data/postgres"), filepath.Join(r.real, "key.txt")}
		open := func() { r.must(errors.Join(os.Chmod(closed[0], 0o755), os.Chmod(closed[1], 0o644))) }
		t.Cleanup(open)
		r.must(errors.Join(os.Chmod(closed[0], 0), os.Chmod(closed[1], 0)))
		seen := r.bus.Seq()
		r.relaunch(nil)
		told := func() (out []string) {
			for _, ev := range r.bus.Recent(seen) {
				if out = append(out, ev.Path+" "+ev.Kind); !strings.HasPrefix(ev.Detail, syscall.EACCES.Error()) || git != strings.HasSuffix(ev.Detail, "(and 2 more files)") {
					t.Errorf("git %v: why: %q", git, ev.Detail)
				}
			}
			return out
		}
		if got := told(); !slices.Equal(got, want) {
			t.Errorf("git %v: the start says %q, want %q", git, got, want)
		}
		if got := r.files(r.proj); !same(got, files{"main.go": "package main\n", "z": "z\n"}) {
			t.Errorf("git %v: the sandbox has %q", git, got)
		}
		r.sandboxWrite("z", "z\nmore\n")
		r.sync()
		if got := told(); r.readReal("z") != "z\nmore\n" || len(got) != len(want) {
			t.Errorf("git %v: then it says %q", git, got)
		}
		open()
		r.sync()
		if got := r.files(r.proj); len(got) != len(all) || got["data/postgres/base/1"] != "17\n" || got["key.txt"] != "theirs\n" {
			t.Errorf("git %v: readable again, the sandbox has %q", git, got)
		}
	}
}
