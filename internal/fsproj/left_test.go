package fsproj

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"redactproxy/internal/alarm"
	"redactproxy/internal/detect"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// What could not be written until the session ended is taken by the next launch,
// if the user's file is still what it was. What the user did since then stands,
// and the sandbox's version is set aside. Each of it is told. (A trial: the disk
// was full, Ctrl-C, room made, and the agent's file was nowhere, without a word.)
func TestWhatTheSessionBeforeLeft(t *testing.T) {
	type files = map[string]string
	pw := testkit.Entropy(20, 9901)
	env := "PORT=80\nDB_PASSWORD=" + pw + "\n"
	for name, c := range map[string]struct {
		files  files
		put    func(r *rig) (f, c string) // what the sandbox writes, and nobody can take
		since  func(r *rig)               // what the user does after the session
		stuck  bool                       // it still can't be written then
		lost   bool                       // nor could be written down that there is something
		real   files
		aside  files
		notice string
	}{
		"a new file": {files: files{"z": "z\n"}, put: func(*rig) (string, string) { return "d/new", "an hour of work\n" },
			real: files{"z": "z\n", "d/new": "an hour of work\n"}, notice: arrivedLate},
		"a new file among packages": {files: files{"web/package.json": "{}\n"}, put: func(r *rig) (string, string) {
			r.put("web/node_modules/m/index.js", "a package's\n")
			return "web/src/new.js", "an hour of work\n"
		}, real: files{"web/package.json": "{}\n", "web/src/new.js": "an hour of work\n"}, notice: arrivedLate},
		"an edit": {files: files{"a": "one\n", "z": "z\n"}, put: func(*rig) (string, string) { return "a", "one\ntwo\n" },
			real: files{"a": "one\ntwo\n", "z": "z\n"}, notice: arrivedLate},
		"an edit beside a password": {files: files{".env": env}, put: func(r *rig) (string, string) { return ".env", r.readProj(".env") + "DEBUG=1\n" },
			real: files{".env": env + "DEBUG=1\n"}, notice: arrivedLate},
		"a password put in another place": {files: files{".env": env}, put: func(r *rig) (string, string) { return ".env", "URL=db://app:" + r.marker(pw) + "@db\n" },
			real: files{".env": "URL=db://app:" + pw + "@db\n"}, notice: arrivedLate},
		"still not": {files: files{"a": "one\n"}, put: func(*rig) (string, string) { return "a", "one\ntwo\n" }, stuck: true,
			real: files{"a": "one\n"}, notice: notWritten + "; " + notWritten}, // each launch says so
		"the user edited it since": {files: files{"a": "one\n"}, put: func(*rig) (string, string) { return "a", "one\ntwo\n" },
			since: func(r *rig) { r.writeReal("a", "mine\n") }, real: files{"a": "mine\n"}, aside: files{"a": "one\ntwo\n"},
			notice: bothMade},
		"the user deleted it since": {files: files{"a": "one\n", "z": "z\n"}, put: func(*rig) (string, string) { return "a", "one\ntwo\n" },
			since: func(r *rig) { r.must(os.Remove(filepath.Join(r.real, "a"))) }, real: files{"z": "z\n"}, aside: files{"a": "one\ntwo\n"}, notice: goneSince},
		"the user made one of that name": {files: files{"z": "z\n"}, put: func(*rig) (string, string) { return "new", "an hour of work\n" },
			since: func(r *rig) { r.writeReal("new", "mine\n") }, real: files{"z": "z\n", "new": "mine\n"}, aside: files{"new": "an hour of work\n"},
			notice: bothMade},
		"the user made a directory of that name": {files: files{"z": "z\n"}, put: func(*rig) (string, string) { return "new", "an hour of work\n" },
			since: func(r *rig) { r.writeReal("new/f", "mine\n") }, real: files{"z": "z\n", "new/f": "mine\n"}, aside: files{"new": "an hour of work\n"},
			notice: bothMade},
		"the user made a directory of it": {files: files{"a": "one\n"}, put: func(*rig) (string, string) { return "a", "one\ntwo\n" },
			since: func(r *rig) { r.must(os.Remove(filepath.Join(r.real, "a"))); r.writeReal("a/f", "mine\n") }, real: files{"a/f": "mine\n"}, aside: files{"a": "one\ntwo\n"},
			notice: bothMade},
		"the user made a file of its directory": {files: files{"z": "z\n"}, put: func(*rig) (string, string) { return "d/new", "an hour of work\n" },
			since: func(r *rig) { r.must(os.RemoveAll(filepath.Join(r.real, "d"))); r.writeReal("d", "mine\n") }, real: files{"z": "z\n", "d": "mine\n"}, aside: files{"d/new": "an hour of work\n"},
			notice: bothMade},
		"it is withheld now": {files: files{"a": "one\n"}, put: func(*rig) (string, string) { return "a", "one\ntwo\n" },
			since: func(r *rig) { r.writeReal("a", "PK\x03\x04 packed") }, real: files{"a": "PK\x03\x04 packed"}, aside: files{"a": "one\ntwo\n"}, notice: goneSince},
		"the volume is gone": {files: files{"a": "one\n"}, put: func(*rig) (string, string) { return "a", "one\ntwo\n" },
			since: func(r *rig) { r.must(os.Remove(r.at("a"))) }, real: files{"a": "one\n"}, notice: lostSince},
		// The proxy was killed then, and only the sandbox knows.
		"the sandbox deleted it at last": {files: files{"a": "one\n", "z": "z\n"}, put: func(*rig) (string, string) { return "a", "one\ntwo\n" },
			since: func(r *rig) { r.must(os.Remove(r.at("a"))) }, real: files{"a": "one\n", "z": "z\n"}},
		// Nobody knows then what the sandbox had to say: what differs is set aside.
		"the list is lost, a new file": {files: files{"z": "z\n"}, put: func(*rig) (string, string) { return "d/new", "an hour of work\n" }, lost: true,
			real: files{"z": "z\n"}, aside: files{"d/new": "an hour of work\n"}, notice: otherNow},
		"the list is lost, an edit": {files: files{"a": "one\n", ".env": env}, put: func(*rig) (string, string) { return "a", "one\ntwo\n" }, lost: true,
			real: files{"a": "one\n", ".env": env}, aside: files{"a": "one\ntwo\n"}, notice: otherNow},
		"the list is lost, and the user edited others": {files: files{"a": "one\n", "z": "z\n"}, put: func(*rig) (string, string) { return "a", "one\ntwo\n" }, lost: true,
			since: func(r *rig) { r.writeReal("z", "mine\n") }, real: files{"a": "one\n", "z": "mine\n"}, aside: files{"a": "one\ntwo\n", "z": "z\n"}, notice: otherNow},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, false, c.files)
			f, text := c.put(r)
			free := r.block(f)
			r.put(f, text)
			r.put("__pycache__/x.pyc", "a tool's\n")    // no file of the user's, and none that is left
			r.put("node_modules/x.js", "a package's\n") // installed there (keptDirs)
			r.sync()
			told := len(r.events(alarm.Notice))
			if !c.stuck {
				free()
			}
			if c.since != nil {
				c.since(r)
			}
			if c.lost {
				r.must(os.Remove(r.p.leftFile()))
			}
			for range 2 { // the second launch finds nothing left, or the same
				r.relaunch(nil)
				if r.p.quiet != racyWindow {
					t.Error("this session doesn't wait until the sandbox has finished a file")
				}
				got := r.files(r.real)
				if c.stuck {
					if delete(got, tmpOf(f)); r.readProj(f) != text {
						t.Fatalf("the sandbox has %q", r.files(r.proj))
					}
				}
				if !same(got, c.real) {
					t.Fatalf("the user has %q, want %q", got, c.real)
				}
				if got := r.kept("conflicts"); !same(got, c.aside) {
					t.Errorf("set aside: %q, want %q", got, c.aside)
				}
				testkit.AssertNoLeak(t, strings.Join([]string{r.files(r.proj)[f], r.files(r.proj)[".env"]}, "\n"), "the sandbox", pw)
				if has := r.files(r.proj); has["__pycache__/x.pyc"] != "" || has["node_modules/x.js"] == "" {
					t.Errorf("the projection was not made anew, or without the packages: %q", has)
				}
			}
			var kinds []string
			for _, ev := range r.events(alarm.Notice)[told:] {
				kinds = append(kinds, ev.Kind)
			}
			if got := strings.Join(kinds, "; "); got != c.notice {
				t.Errorf("the user was told %q, want %q", got, c.notice)
			}
		})
	}
}

// Some have packages in their project, not only installed there: an edit in one is
// looked for as well when the list is lost, and what tools put beside it isn't.
func TestLostListAndATrackedPackage(t *testing.T) {
	r := newRig(t, true, map[string]string{"node_modules/m/index.js": "a package's\n"})
	r.block("node_modules/m/index.js")
	r.put("node_modules/m/index.js", "patched\n")
	r.put("node_modules/n/index.js", "another's\n")
	r.sync()
	r.must(os.Remove(r.p.leftFile()))
	r.relaunch(nil)
	if got := r.kept("conflicts"); !same(got, map[string]string{"node_modules/m/index.js": "patched\n"}) {
		t.Errorf("set aside: %q", got)
	}
}

// The list is written over in place, as a full disk has no room for a new one, and
// one that can't be read is none.
func TestListOfWhatIsLeft(t *testing.T) {
	r := newRig(t, false, map[string]string{"a": "one\n"})
	before, err := os.Stat(r.p.leftFile())
	r.must(err)
	r.block("a")
	r.put("a", "one\ntwo\n")
	r.sync()
	after, err := os.Stat(r.p.leftFile())
	r.must(err)
	if !os.SameFile(before, after) || before.Size() != leftRoom || after.Size() != leftRoom {
		t.Errorf("the list was %d bytes and is %d, the same file: %v", before.Size(), after.Size(), os.SameFile(before, after))
	}
	b, err := os.ReadFile(r.p.leftFile())
	r.must(err)
	if got := strings.TrimSpace(string(b)); !strings.HasPrefix(got, `{"a":{"was":"`) || !strings.HasSuffix(got, `","why":"is a directory"}}`) || strings.Contains(got, "one") {
		t.Errorf("the list: %s", got)
	}
	r.must(os.WriteFile(r.p.leftFile(), []byte(`{"a":`), 0o600))
	r.relaunch(nil)
	if got := r.readProj("a"); got != "one\n" {
		t.Errorf("with a list that can't be read the sandbox has %q", got)
	}
	if got := r.kept("conflicts"); !same(got, map[string]string{"a": "one\ntwo\n"}) {
		t.Errorf("set aside: %q", got)
	}
}

// A list that can't be written is no list: one of before would have the next
// launch delete what it doesn't name. And whoever stops the sandbox can be told.
func TestListThatCannotBeWritten(t *testing.T) {
	r := newRig(t, false, map[string]string{"a": "one\n"})
	list := r.p.leftFile()
	want := func(when string, files map[string]string, kept bool) {
		t.Helper()
		if u := r.p.Unwritten(t.Context()); !maps.Equal(u.Files, files) || u.Kept != kept {
			t.Errorf("%s: %+v", when, u)
		}
	}
	want("at first", map[string]string{}, true)
	free := r.block("a")
	r.put("a", "one\ntwo\n")
	r.put("new", "just now\n") // it may not be finished, so nobody is asked about it
	r.p.quiet = time.Hour
	want("a full disk", map[string]string{"a": "is a directory"}, true)
	if u := LeftIn(r.cfg.State); u.Files["a"] != "is a directory" {
		t.Errorf("read in the state directory: %+v", u)
	}
	// Neither the list nor a new one beside it.
	r.must(os.Remove(list))
	r.must(os.Mkdir(list, 0o700))
	r.must(os.Mkdir(list+".tmp", 0o700))
	r.block("b")
	r.put("b", "one more\n")
	want("a full state directory", map[string]string{"a": "is a directory", "b": "is a directory"}, false)
	r.must(errors.Join(os.RemoveAll(list), os.RemoveAll(list+".tmp")))
	want("with room again", map[string]string{"a": "is a directory", "b": "is a directory"}, true)
	free()
	want("one can be written", map[string]string{"b": "is a directory"}, true)
	// A list that grew stays one, and an old small one is no trap.
	r.must(os.WriteFile(list, []byte("{}"), 0o600))
	r.block("c")
	r.put("c", "and one\n")
	want("a list without room in it", map[string]string{"b": "is a directory", "c": "is a directory"}, true)
	if fi, err := os.Stat(list); err != nil || fi.Size() != leftRoom {
		t.Errorf("the list now: %v, %v", fi, err)
	}
}

// The list is of the pass before. In the one after it the sandbox can have taken its
// change back, or the file goes out of its sight.
func TestLeftInThePassBefore(t *testing.T) {
	type files = map[string]string
	word := testkit.Word(2)
	for name, c := range map[string]struct {
		then        func(r *rig)
		proj, aside files
	}{
		"taken back, and a word in it is a password now": {then: func(r *rig) {
			r.put("a.txt", "ask "+word+"\n")
			r.writeReal(".env", "DB_PASSWORD="+word+"\n")
		}, proj: files{"a.txt": "ask <password>\n", ".env": "DB_PASSWORD=<password>\n"}, aside: files{}},
		"the user's is an archive now": {then: func(r *rig) { r.writeReal("a.txt", "PK\x03\x04 packed") },
			proj: files{}, aside: files{"a.txt": "ask " + word + "\nmore\n"}},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, false, files{"a.txt": "ask " + word + "\n"})
			r.block("a.txt")
			r.put("a.txt", "ask "+word+"\nmore\n")
			r.sync()
			if r.p.left["a.txt"].Why == "" {
				t.Fatalf("left: %+v", r.p.left)
			}
			c.then(r)
			for range 2 {
				r.sync()
				got := r.files(r.proj)
				for f, text := range got {
					got[f] = regexp.MustCompile("__redacted_password_[0-9a-f]+__").ReplaceAllString(text, "<password>")
				}
				if !same(got, c.proj) {
					t.Errorf("the sandbox has %q, want %q", got, c.proj)
				}
			}
			if got := r.kept("conflicts"); !same(got, c.aside) {
				t.Errorf("set aside: %q, want %q", got, c.aside)
			}
		})
	}
}

// After a pass that didn't get through nobody knows what the sandbox alone has. The
// next launch looks for it then, and so it does when the last pass of a session is
// cut short: the list of the pass before would name nothing.
func TestPassThatDoesNotGetThrough(t *testing.T) {
	for name, end := range map[string]func(*rig){
		"git can't read its index": func(r *rig) {
			index := filepath.Join(r.real, ".git/index")
			good, err := os.ReadFile(index)
			r.must(err)
			r.must(os.WriteFile(index, []byte("no index"), 0o644))
			if u := r.p.Unwritten(context.Background()); u.Kept || len(u.Files) > 0 {
				t.Errorf("during the session: %+v", u)
			}
			r.p.Last(context.Background())
			r.must(os.WriteFile(index, good, 0o644))
		},
		"Docker loses its patience": func(r *rig) {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			r.p.Last(ctx)
		},
		"the proxy is killed in it": func(r *rig) {
			git := r.p.cfg.Git
			r.p.cfg.Git = func(ctx context.Context, args ...string) ([]byte, error) {
				if git != nil {
					list, err := os.ReadFile(r.p.leftFile())
					r.must(err)
					defer func() { r.must(os.WriteFile(r.p.leftFile(), list, 0o600)) }() // the state then
					git = nil
				}
				return nil, errors.New("killed")
			}
			r.p.Last(context.Background())
		},
	} {
		r := newRig(t, true, map[string]string{"a": "one\n"})
		r.put("a", "one\ntwo\n") // nobody has seen it
		end(r)
		if u := LeftIn(r.cfg.State); u.Kept || len(u.Files) > 0 {
			t.Errorf("%s: left: %+v", name, u)
		}
		r.relaunch(nil)
		if got := r.kept("conflicts"); r.readReal("a") != "one\n" || !same(got, map[string]string{"a": "one\ntwo\n"}) {
			t.Errorf("%s: the user has %q, set aside: %q", name, r.readReal("a"), got)
		}
		if ev := r.events(alarm.Notice); len(ev) == 0 || ev[len(ev)-1].Kind != otherNow {
			t.Errorf("%s: told %+v", name, ev)
		}
		if u := LeftIn(r.cfg.State); !u.Kept || len(u.Files) > 0 {
			t.Errorf("%s: left after the next launch: %+v", name, u)
		}
	}
}

// What can't be set aside stays where it is: the launch ends, and says of which
// file, and what it has set aside already. With room it goes on from there.
func TestLaunchWithoutRoomToSetAside(t *testing.T) {
	r := newRig(t, false, map[string]string{"a": "one\n", "b": "one\n", "c": "one\n", "z": "z\n"})
	for _, f := range []string{"a", "b", "c"} {
		r.block(f)
		r.put(f, "one\ntwo\n")
	}
	r.sync()
	r.writeReal("a", "mine\n")
	r.must(os.Remove(filepath.Join(r.real, "b")))
	r.must(os.Remove(filepath.Join(r.real, "c")))
	free := r.blockState("conflicts")
	if err := r.tryRelaunch(nil); err == nil || !strings.Contains(err.Error(), "version of a from the session before") || strings.Contains(err.Error(), "(set aside:") {
		t.Errorf("no copy can be made: %v", err)
	}
	free()
	// The first two can be copied, the third not.
	r.p.first, r.p.aside = true, map[string]string{"a": bothMade, "b": goneSince}
	if err := r.p.cantSetAside("c", errors.New("full")); !strings.Contains(err.Error(), "version of c ") || !strings.HasSuffix(err.Error(), "(set aside: a and 1 more files): full") {
		t.Errorf("%v", err)
	}
	r.relaunch(nil)
	if got := r.kept("conflicts"); !same(got, map[string]string{"a": "one\ntwo\n", "b": "one\ntwo\n", "c": "one\ntwo\n"}) {
		t.Errorf("set aside: %q", got)
	}
	if got := r.files(r.proj); !same(got, map[string]string{"a": "mine\n", "z": "z\n"}) {
		t.Errorf("the sandbox has %q", got)
	}
	// A new one, in whose place the user has made a directory since.
	r = newRig(t, false, map[string]string{"z": "z\n"})
	r.block("d")
	r.put("d", "one\n")
	r.sync()
	r.writeReal("d/x", "mine\n")
	free = r.blockState("conflicts")
	if err := r.tryRelaunch(nil); err == nil || !strings.Contains(err.Error(), "make room and start again") {
		t.Errorf("no room for the user's directory: %v", err)
	}
	free()
	r.relaunch(nil)
	if got, aside := r.files(r.proj), r.kept("conflicts"); !same(got, map[string]string{"d/x": "mine\n", "z": "z\n"}) || !same(aside, map[string]string{"d": "one\n"}) {
		t.Errorf("the sandbox has %q, set aside: %q", got, aside)
	}
}

// The last pass of a session takes what the sandbox wrote just before it ended,
// and what still waited until it is finished.
func TestLastPass(t *testing.T) {
	var r *rig
	var list []byte // as it is during the last pass
	readers.Also = func(text string) []detect.Finding {
		if strings.Contains(text, "the user's") {
			list, _ = os.ReadFile(r.p.leftFile())
		}
		return nil
	}
	t.Cleanup(func() { readers = detect.Config{} })
	r = newRig(t, false, map[string]string{"a": "one\n", "f.txt": "key = \"" + bigKey(9000, 9902) + "\"\n"})
	r.p.quiet = time.Hour
	r.sandboxWrite("f.txt", "written anew\n") // it drops text that the sandbox can't see
	if got := r.kept("conflicts"); len(got) != 0 {
		t.Fatalf("set aside at once: %q", got)
	}
	if u := r.p.Unwritten(context.Background()); !u.Kept || len(u.Files) > 0 {
		t.Errorf("nobody is asked about what isn't finished: %+v", u)
	}
	r.put("a", "one\ntwo\n")
	r.put("new", "just now\n")
	r.writeReal("z", "the user's\n") // which is searched
	r.p.Last(context.Background())
	if len(list) == 0 || json.Valid(list) {
		t.Errorf("if somebody ends the last pass, the next launch goes by the list of the one before: %q", strings.TrimSpace(string(list)))
	}
	got := r.files(r.real)
	if got["a"] != "one\ntwo\n" || got["new"] != "just now\n" {
		t.Errorf("the user has %q", got)
	}
	if got := r.kept("conflicts"); !same(got, map[string]string{"f.txt": "written anew\n"}) {
		t.Errorf("set aside: %q", got)
	}
}

// A new file can fail before anybody looks into it: git can't say whether it is an
// ignored one. The next launch deleted it, as nobody had written down that the
// sandbox alone has it. One that the sandbox itself has deleted since isn't left, nor
// one that is an ignored one, nor one in whose place the user has made another.
func TestNewFileThatFailsEarly(t *testing.T) {
	const work = "an hour of work\n"
	r := newRig(t, true, map[string]string{"z": "z\n", ".gitignore": "*.log\n"})
	git, all := r.p.cfg.Git, true
	r.p.cfg.Git = func(ctx context.Context, args ...string) ([]byte, error) {
		if args[0] == "check-ignore" && (all || slices.Contains(args, "new")) {
			return nil, os.NewSyscallError("fork/exec", syscall.EMFILE)
		}
		return git(ctx, args...)
	}
	why := syscall.EMFILE.Error()
	want := map[string]string{"new": why, "gone": why, "both": why, "a.log": why}
	for f := range want {
		r.put(f, work)
	}
	if u := r.p.Unwritten(context.Background()); !u.Kept || !same(u.Files, want) {
		t.Errorf("it says: %+v", u)
	}
	all = false
	r.must(os.Remove(r.at("gone")))
	r.writeReal("both", "mine\n")
	r.sync()
	if u := LeftIn(r.cfg.State); !u.Kept || !same(u.Files, map[string]string{"new": why}) {
		t.Errorf("the next launch knows: %+v", u)
	}
	r.relaunch(nil)
	if got := r.files(r.real); !same(got, map[string]string{"z": "z\n", ".gitignore": "*.log\n", "both": "mine\n", "new": work}) {
		t.Errorf("the user has %q", got)
	}
	if u := LeftIn(r.cfg.State); len(u.Files) > 0 {
		t.Errorf("then there is still: %+v", u)
	}
}

// The machine goes off: there is no last pass, and no launcher that could know. What
// the sandbox wrote since the one before, some tenths of a second, nobody has written
// down, and the next launch puts the user's files in its place without a word.
func TestKilledBeforeTheNextPass(t *testing.T) {
	r := newRig(t, false, map[string]string{"a": "one\n"})
	r.sandboxWrite("a", "one\ntwo\n")
	r.put("a", "one\ntwo\nthree\n")
	r.put("new", "just now\n")
	r.relaunch(nil)
	if got := r.readReal("a"); got != "one\ntwo\n" {
		t.Errorf("the user has %q", got)
	}
	aside := r.kept("conflicts")
	testkit.Check(t, testkit.Wrong, same(aside, map[string]string{"a": "one\ntwo\nthree\n", "new": "just now\n"}), "set aside: %q", aside)
}

// The proxy alone ends, and the sandbox writes on for some seconds until the launcher
// has stopped it. That breaks the lists, so the next launch looks for what it was.
func TestProxyEndedBeforeTheSandbox(t *testing.T) {
	r := newRig(t, false, map[string]string{"a": "one\n", "b": "same\n"})
	r.sandboxWrite("a", "one\ntwo\n")
	r.put("a", "one\ntwo\nthree\n")
	r.put("new", "just now\n")
	DoubtIn(r.cfg.State)
	r.relaunch(nil)
	if a, b := r.readReal("a"), r.readReal("b"); a != "one\ntwo\n" || b != "same\n" {
		t.Errorf("the user has %q and %q", a, b)
	}
	if aside := r.kept("conflicts"); !same(aside, map[string]string{"a": "one\ntwo\nthree\n", "new": "just now\n"}) {
		t.Errorf("set aside: %q", aside)
	}
	if ev := r.events(alarm.Notice); len(ev) == 0 || ev[len(ev)-1].Kind != otherNow {
		t.Errorf("the user is told %+v", ev)
	}
}

// What the session before left is the sandbox's, though it gets into the project
// before the next one runs. A question to the user doesn't take what it says for
// theirs (store.BySandbox), at this start or a later one.
func TestWhatIsLeftIsTheSandboxes(t *testing.T) {
	r := newRig(t, false, map[string]string{"z": "z\n"})
	changed := func(f string) store.Changed {
		t.Helper()
		fi, err := os.Stat(filepath.Join(r.real, f))
		r.must(err)
		return store.ChangedOf(fi)
	}
	free := r.block("new.env")
	r.put("new.env", "SMTP_HOST=a.example\n")
	r.sync()
	free()
	start := func() {
		gone := time.Now()
		for r.writeReal("mine.env", "KEY=1\n"); !changed("mine.env")[1].After(gone); { // the disk's clock is behind
			r.writeReal("mine.env", "KEY=1\n")
		}
		r.relaunch(func(st *store.Store) { st.SandboxGone(gone) })
	}
	start()
	if !r.st.BySandbox(changed("new.env")) {
		t.Error("what was left counts as the user's")
	}
	start()
	if !r.st.BySandbox(changed("new.env")) {
		t.Error("a start later, what was left counts as the user's")
	}
	if r.st.BySandbox(changed("mine.env")) {
		t.Error("what the user wrote while no sandbox ran counts as the sandbox's")
	}
}
