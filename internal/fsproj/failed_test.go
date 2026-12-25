package fsproj

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/alarm"
	"redactproxy/internal/testkit"
)

// A write that failed once ended in a delete: the sandbox's new file was gone
// from the sandbox too in the next pass, and the copy that the user was told of
// had no bytes, on a full disk. failures_unix_test.go fills one. Here something is
// in the way of single writes, whoever runs the tests: a directory where writeReal
// has its temporary file, a file where the state directory has one.

// block is in the way of writes of the real file f until the function it returns
// is called.
func (r *rig) block(f string) func() {
	r.t.Helper()
	at := filepath.Join(r.real, tmpOf(f))
	r.must(os.MkdirAll(filepath.Join(at, "x"), 0o755))
	return func() { r.must(os.RemoveAll(at)) }
}

// blockState is in the way of copies in the state directory's dir.
func (r *rig) blockState(dir string) func() {
	r.t.Helper()
	at := filepath.Join(r.cfg.State, dir)
	r.must(os.WriteFile(at, nil, 0o600))
	return func() { r.must(os.Remove(at)) }
}

func TestFailedWriteDeletesNothing(t *testing.T) {
	type files = map[string]string
	mail := strings.Repeat("ayse.", 10) + "yilmaz@" + strings.Repeat("eu-central-1.", 4) + "corp-tools.io"
	key := bigKey(9000, 9802)
	plain, seen := func(r *rig) files { return r.files(r.real) }, func(r *rig) files { return r.files(r.proj) }
	for name, c := range map[string]struct {
		files       files
		block       func(r *rig) func()
		do          func(r *rig)
		real, proj  files // as long as it fails; nil: as before
		what, why   string
		then        files // on the real side when it works again; nil: it never does
		aside, gone files // in the state directory then
	}{
		"a new file": {files: files{"z": "z\n"}, block: func(r *rig) func() { return r.block("new") },
			do: func(r *rig) { r.put("new", "an hour of work\n") }, proj: files{"z": "z\n", "new": "an hour of work\n"},
			what: notWritten, why: "is a directory", then: files{"z": "z\n", "new": "an hour of work\n"}},
		"an edit": {files: files{"a": "one\n"}, block: func(r *rig) func() { return r.block("a") },
			do: func(r *rig) { r.put("a", "one\ntwo\n") }, proj: files{"a": "one\ntwo\n"},
			what: notWritten, why: "is a directory", then: files{"a": "one\ntwo\n"}},
		"a deleted file": {files: files{"a": "one\n", "z": "z\n"}, block: func(r *rig) func() { return r.blockState("trash") },
			do: func(r *rig) { r.must(os.Remove(r.at("a"))) }, proj: files{"z": "z\n"},
			what: notDeleted, why: "not a directory", then: files{"z": "z\n"}, gone: files{"a": "one\n"}},
		"both changed it": {files: files{"a": "one\n"}, block: func(r *rig) func() { return r.blockState("conflicts") },
			do: func(r *rig) { r.put("a", "one\ntwo\n"); r.writeReal("a", "the user's\n") }, real: files{"a": "the user's\n"}, proj: files{"a": "one\ntwo\n"},
			what: notKept, why: "not a directory", then: files{"a": "the user's\n"}, aside: files{"a": "one\ntwo\n"}},
		"the user deleted it": {files: files{"a": "one\n", "z": "z\n"}, block: func(r *rig) func() { return r.blockState("conflicts") },
			do: func(r *rig) { r.put("a", "one\ntwo\n"); r.must(os.Remove(filepath.Join(r.real, "a"))) }, real: files{"z": "z\n"}, proj: files{"a": "one\ntwo\n", "z": "z\n"},
			what: notKept, why: "not a directory", then: files{"z": "z\n"}, aside: files{"a": "one\ntwo\n"}},
		"the user made it too": {files: files{"z": "z\n"}, block: func(r *rig) func() { return r.blockState("conflicts") },
			do: func(r *rig) { r.put("a", "one\n"); r.writeReal("a", "the user's\n") }, real: files{"a": "the user's\n", "z": "z\n"}, proj: files{"a": "one\n", "z": "z\n"},
			what: notKept, why: "not a directory", then: files{"a": "the user's\n", "z": "z\n"}, aside: files{"a": "one\n"}},
		"a change that can't be taken": {files: files{"k.py": "a = 1\nkey = \"\"\"" + key + "\"\"\"\n"}, block: func(r *rig) func() { return r.blockState("conflicts") },
			do: func(r *rig) { r.put("k.py", "written anew\n") }, proj: files{"k.py": "written anew\n"},
			what: notKept, why: "not a directory", then: files{"k.py": "a = 1\nkey = \"\"\"" + key + "\"\"\"\n"}, aside: files{"k.py": "written anew\n"}},
		// An address is put back in a file's name, and can be longer than its
		// marker. A Windows disk doesn't take a:b.txt or aux.py either.
		"a name that the disk doesn't take": {files: files{"owner": "mail " + mail + "\n"},
			do: func(r *rig) { r.put(r.marker(mail)+strings.Repeat("-", 180), "x\n") }, what: notWritten, why: "the disk doesn't take the name: file name too long"},
		"a file where the user has one": {files: files{"d": "PK\x03\x04an archive"},
			do: func(r *rig) { r.put("d/f", "x\n") }, proj: files{"d/f": "x\n"}, what: notWritten, why: "file exists"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, false, c.files)
			r.p.quiet = 0
			free := func() {}
			if c.block != nil {
				free = c.block(r)
			}
			c.do(r)
			if c.proj == nil {
				c.proj = seen(r)
			}
			if c.real == nil {
				c.real = c.files
			}
			for i := range 4 {
				r.p.Sync(context.Background())
				real := plain(r)
				for f := range real {
					if strings.Contains(f, tmpPrefix) {
						t.Errorf("pass %d left %s", i, f)
					}
				}
				if !same(real, c.real) {
					t.Errorf("pass %d: the user has %.300q, want %.300q", i, real, c.real)
				}
				if got := seen(r); !same(got, c.proj) {
					t.Errorf("pass %d: the sandbox has %.300q, want %.300q", i, got, c.proj)
				}
				if ev := r.events(alarm.Notice); len(ev) != 1 || ev[0].Kind != c.what || ev[0].Detail != c.why || ev[0].Path == "" {
					t.Fatalf("pass %d: events %+v", i, ev)
				}
			}
			if c.then == nil {
				return
			}
			free()
			r.sync()
			if got := plain(r); !same(got, c.then) {
				t.Errorf("then the user has %.300q, want %.300q", got, c.then)
			}
			if got := r.kept("conflicts"); !same(got, c.aside) {
				t.Errorf("set aside: %.300q, want %.300q", got, c.aside)
			}
			if got := r.kept("trash"); !same(got, c.gone) {
				t.Errorf("in the trash: %.300q, want %.300q", got, c.gone)
			}
		})
	}
}

// One file that can't be written doesn't keep the others, the user is told of all
// that fail for one reason at once, and again only of those that fail anew.
func TestFailedWritesAreToldOnce(t *testing.T) {
	r := newRig(t, true, map[string]string{"z": "z\n"})
	free := r.block("a")
	r.block("c")
	r.block("d/e")
	for _, f := range []string{"a", "b", "c", "d/e", "f"} {
		r.put(f, f+"\n")
	}
	r.sync()
	r.sync()
	if r.readReal("b") != "b\n" || r.readReal("f") != "f\n" {
		t.Error("a file behind one that fails was not written")
	}
	ev := r.events(alarm.Notice)
	if len(ev) != 1 || ev[0].Path != "a" || ev[0].Detail != "is a directory (and 2 more files)" {
		t.Fatalf("events: %+v", ev)
	}
	r.block("g")
	r.put("g", "g\n")
	r.sync()
	if ev = r.events(alarm.Notice); len(ev) != 2 || ev[1].Path != "g" || ev[1].Detail != "is a directory" {
		t.Errorf("events after one more: %+v", ev)
	}
	free()
	r.sync()
	if r.readReal("a") != "a\n" {
		t.Error("a was not tried again")
	}
	r.block("a")
	r.sandboxWrite("a", "edited\n")
	if ev = r.events(alarm.Notice); len(ev) != 4 || ev[2].Path != "a" || ev[2].Kind != arrivedLate || ev[3].Path != "a" {
		t.Errorf("events after it failed anew: %+v", ev)
	}
	// A pass that doesn't get as far as them says so, and nothing of them.
	index := filepath.Join(r.real, ".git/index")
	good, err := os.ReadFile(index)
	r.must(err)
	r.must(os.WriteFile(index, []byte("no index"), 0o644))
	for range 2 {
		if err := r.p.Sync(t.Context()); err == nil {
			t.Error("git reads a broken index")
		}
	}
	r.must(os.WriteFile(index, good, 0o644))
	r.sync()
	if ev = r.events(alarm.Notice); len(ev) != 5 || ev[4].Path != "" || ev[4].Kind != notSynced {
		t.Errorf("events after passes that ended early: %+v", ev)
	}
}

// What a file gives an alarm for is the same each time it is tried.
func TestFailedWriteAlarmsOnce(t *testing.T) {
	pw, key := testkit.Entropy(20, 9803), bigKey(9000, 9804)
	for _, f := range []string{"new", "old"} {
		r := newRig(t, false, map[string]string{"old": "one\n", ".env": "DB_PASSWORD=" + pw + "\n", "key.txt": "key = \"\"\"" + key + "\"\"\"\n"})
		free := r.block(f)
		r.put(f, "one\nthe password is "+pw+"\nand the key "+key+"\n")
		for range 3 {
			r.sync()
		}
		kinds := func() (out []string) {
			for _, ev := range r.bus.Recent(0) {
				for range ev.Count { // the bus takes the same ones together
					out = append(out, ev.Kind)
				}
			}
			slices.Sort(out)
			return out
		}
		if got, want := kinds(), []string{notWritten, "known value written to a file", "known value written to a file"}; !slices.Equal(got, want) {
			t.Errorf("%s: told %q", f, got)
		}
		free()
		r.sync()
		if got := r.readReal(f); !strings.HasPrefix(got, "one\nthe password is ") || strings.Contains(got, pw) {
			t.Errorf("%s: the user has %.200q", f, got)
		}
		r.sandboxWrite(f, r.readProj(f)+"once more: "+pw+"\n")
		if got := kinds(); len(got) != 5 || !slices.Contains(got, arrivedLate) {
			t.Errorf("%s: told %q after the next time", f, got)
		}
	}
}

// The next launch begins with what the user has. The sandbox's version of a file
// that could not be written until then was nowhere any more, and the user, who
// reads that the disk is full, may well end the session to make room.
func TestFailedWriteAndTheNextLaunch(t *testing.T) {
	r := newRig(t, false, map[string]string{"old": "one\n"})
	free := r.block("new")
	r.block("old")
	r.put("new", "an hour of work\n")
	r.put("old", "one\nmore\n")
	r.sync()
	free()
	r.relaunch(nil)
	r.sync()
	has := r.files(r.proj)
	for f, c := range map[string]string{"new": "an hour of work\n", "old": "one\nmore\n"} {
		if has[f] != c {
			t.Errorf("%s: the sandbox has %q", f, has[f])
		}
	}
	if got := r.readReal("new"); got != "an hour of work\n" {
		t.Errorf("the user has %q", got)
	}
}

// git can't say what a repository inside the workspace has: its files are what
// they were, and the others go on.
func TestRepositoryThatCannotBeRead(t *testing.T) {
	r := newRig(t, true, map[string]string{"z": "z\n"})
	r.writeReal("sub/f", "one\n")
	r.writeReal("sub/d/g", "two\n")
	git := func(args ...string) {
		out, err := exec.Command("git", append([]string{"-C", filepath.Join(r.real, "sub"), "-c", "user.name=t", "-c", "user.email=t@example.com"}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	git("init", "-q")
	git("add", "-A")
	git("commit", "-qm", "init")
	r.sync()
	index := filepath.Join(r.real, "sub/.git/index")
	good, err := os.ReadFile(index)
	r.must(err)
	r.must(os.WriteFile(index, []byte("no index"), 0o644))
	r.put("z", "edited\n")
	r.put("sub/f", "one\ntwo\n")
	r.sync()
	r.sync()
	want := map[string]string{"z": "edited\n", "sub/f": "one\ntwo\n", "sub/d/g": "two\n"}
	if got := r.files(r.proj); !same(got, want) {
		t.Errorf("the sandbox has %q", got)
	}
	if got := r.files(r.real); !same(got, want) {
		t.Errorf("the user has %q", got)
	}
	if ev := r.events(alarm.Notice); len(ev) != 1 || ev[0].Kind != notListed || ev[0].Path != "sub" {
		t.Errorf("events: %+v", ev)
	}
	r.must(os.WriteFile(index, good, 0o644))
	r.must(os.Remove(filepath.Join(r.real, "sub/d/g")))
	r.sync()
	delete(want, "sub/d/g")
	if got := r.files(r.proj); !same(got, want) {
		t.Errorf("then the sandbox has %q", got)
	}
}

// The sandbox puts a link in the place of a directory. Links don't go back, and
// what a file of its name has there, outside of the projection, is none of ours.
func TestLinkInPlaceOfADirectory(t *testing.T) {
	out := t.TempDir()
	if err := os.WriteFile(filepath.Join(out, "f"), []byte("not the sandbox's\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for to, want := range map[string]struct {
		real, trash string
		told        int
	}{
		"e":       {"another\n", "", 0}, // what the sandbox has by that name
		"nothing": {"", "one\n", 0},
		out:       {"one\n", "", 1},
		"d":       {"one\n", "", 1},
	} {
		t.Run(filepath.Base(to), func(t *testing.T) {
			r := newRig(t, false, map[string]string{"d/f": "one\n", "e/f": "another\n"})
			r.must(os.RemoveAll(r.at("d")))
			r.must(os.Symlink(to, r.at("d")))
			r.sync()
			r.sync()
			if real, trash := r.files(r.real), r.kept("trash"); real["d/f"] != want.real || trash["d/f"] != want.trash || real["e/f"] != "another\n" {
				t.Errorf("the user has %q, the trash %q", real, trash)
			}
			if ev := r.events(alarm.Notice); len(ev) != want.told {
				t.Errorf("events: %+v", ev)
			}
		})
	}
}
