package fsproj

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/alarm"
	"redactproxy/internal/detect"
	"redactproxy/internal/testkit"
)

// failsOn is what the reader that a test puts in fails on.
const failsOn = "no reader gets through this"

// failing puts a reader in that fails on each text for which when is true, with a
// finding that the store doesn't take or with a panic.
func failing(t *testing.T, panics bool, when func(text string) bool) {
	readers.Also = func(text string) []detect.Finding {
		switch {
		case !when(text):
			return nil
		case panics:
			return []detect.Finding{{Value: text[len(text)+1:]}}
		}
		i := strings.Index(text, failsOn)
		return []detect.Finding{{Start: i, End: i + len(failsOn), Value: failsOn}}
	}
	t.Cleanup(func() { readers = detect.Config{} })
}

func hasIt(text string) bool { return strings.Contains(text, failsOn) }

// readerFailed is what the user is told of it, as a regexp.
func readerFailed(panics bool) *regexp.Regexp {
	if panics {
		return regexp.MustCompile(`^a reader failed at fsproj/alone_test\.go:[0-9]+: runtime error: slice bounds out of range \[[0-9]+:[0-9]+\]$`)
	}
	return regexp.MustCompile(`^store: invalid type ""$`)
}

// aged makes all files so old that no pass has to look at them again.
func (r *rig) aged() {
	for _, side := range []string{r.real, r.proj} {
		for f := range r.files(side) {
			old := time.Now().Add(-time.Hour)
			r.must(os.Chtimes(filepath.Join(side, f), old, old))
		}
	}
}

// A file that a reader fails on stays out of the sandbox, alone: one such file ended
// the start with a sentence that named none (the second review's finding 2), and was
// just missing when it came later. The user is told which it is and why, once, and
// as soon as it is another file it comes in.
func TestOneFileThatCannotBeSearched(t *testing.T) {
	type files = map[string]string
	pw := testkit.Entropy(20, 9921)
	env, bad := "PORT=80\nDB_PASSWORD="+pw+"\n", "first\n"+failsOn+"\nPASSWORD="+pw+"\n"
	yml := "password: " + pw + "\n"
	for name, c := range map[string]struct {
		files, user, sandbox files  // at the start; what each side writes then ("+": below what it sees)
		told                 string // of which file, and what
		real, proj           files  // then, but for .env, y and z
		aside                files
		onlyPanic            bool // what fails is a dry run, which takes any finding
	}{
		"from the start":          {files: files{"d/bad.txt": bad}, told: "d/bad.txt " + notShownYet, real: files{"d/bad.txt": bad}},
		"a new one of the user's": {user: files{"bad.txt": bad}, told: "bad.txt " + notShownYet, real: files{"bad.txt": bad}},
		"an edit of the user's":   {files: files{"a": "one\n"}, user: files{"a": bad}, told: "a " + notShownYet, real: files{"a": bad}},
		"both edit it": {files: files{"a": "one\n"}, user: files{"a": bad}, sandbox: files{"a": "one\ntwo\n"}, told: "a " + notShownYet,
			real: files{"a": bad}, aside: files{"a": "one\ntwo\n"}},
		"a name": {files: files{failsOn: "one\n"}, told: failsOn + " " + notShownYet, real: files{failsOn: "one\n"}},
		// What the sandbox wrote it may see. It is asked for only where a value is
		// in the file, whether that stays hidden.
		"an edit of the sandbox's": {onlyPanic: true, files: files{"a.yml": yml}, sandbox: files{"a.yml": "+" + failsOn + "\n"}, told: "a.yml " + notTakenYet,
			real: files{"a.yml": yml}, proj: files{"a.yml": "+" + failsOn + "\n"}},
		"a new one of the sandbox's": {sandbox: files{"bad.txt": failsOn + "\n"},
			real: files{"bad.txt": failsOn + "\n"}, proj: files{"bad.txt": failsOn + "\n"}},
	} {
		for _, panics := range []bool{false, true} {
			if c.onlyPanic && !panics {
				continue
			}
			t.Run(name+map[bool]string{true: ", a panic"}[panics], func(t *testing.T) {
				reads := 0
				failing(t, panics, func(text string) bool {
					if hasIt(text) {
						reads++
					}
					return hasIt(text)
				})
				all := files{".env": env, "z": "z\n"}
				for f, c := range c.files {
					all[f] = c
				}
				r := newRig(t, false, all)
				r.p.quiet = 0
				for f, c := range c.user {
					r.writeReal(f, c)
				}
				saw := r.files(r.proj)
				wrote := func(f, c string) string {
					if more, ok := strings.CutPrefix(c, "+"); ok {
						return saw[f] + more
					}
					return c
				}
				for f, c := range c.sandbox {
					r.put(f, wrote(f, c))
				}
				r.writeReal("y", "y\n") // these go their way
				r.put("z", "z\nedited\n")
				r.aged()
				r.sync()
				once := reads
				for range 3 {
					r.sync()
				}
				if reads != once || (once == 0) != (c.told == "") {
					t.Errorf("it was read %d times, and %d times in the first pass", reads, once)
				}
				with := func(env string, more files) files {
					out := files{".env": env, "y": "y\n", "z": "z\nedited\n"}
					for f, c := range more {
						out[f] = wrote(f, c)
					}
					return out
				}
				if got := r.files(r.real); !same(got, with(env, c.real)) {
					t.Errorf("the user has %q", got)
				}
				got := r.files(r.proj)
				if !same(got, with(saw[".env"], c.proj)) || !strings.Contains(got[".env"], "PORT=80") {
					t.Errorf("the sandbox has %q", got)
				}
				testkit.AssertNoLeak(t, strings.Join(slices.Collect(func(yield func(string) bool) {
					for _, c := range got {
						yield(c)
					}
				}), "\n"), "the sandbox", pw)
				if got := r.kept("conflicts"); !same(got, c.aside) {
					t.Errorf("set aside: %q", got)
				}
				var told []string
				for _, ev := range r.events(alarm.Notice) {
					if ev.Kind == bothChanged {
						continue
					}
					if told = append(told, ev.Path+" "+ev.Kind); !readerFailed(panics).MatchString(ev.Detail) {
						t.Errorf("why: %q", ev.Detail)
					}
				}
				if strings.Join(told, "\n") != c.told {
					t.Errorf("told %q, want %q", told, c.told)
				}
				// Somebody changes it.
				f, _, _ := strings.Cut(c.told, " a file ")
				write, there := r.writeReal, r.readProj
				if f == "" || f == failsOn {
					return
				} else if c.sandbox != nil && c.user == nil {
					write, there = r.put, r.readReal
				}
				write(f, "fine now\n")
				r.sync()
				if got := there(f); got != "fine now\n" {
					t.Errorf("then it is %q", got)
				}
			})
		}
	}
}

// What is known since a file was projected is not left in it when a reader fails
// then: it goes, whether the sandbox runs already or not.
func TestFileThatCannotBeSearchedAgain(t *testing.T) {
	pw := testkit.Entropy(20, 9922)
	for name, c := range map[string]struct {
		files map[string]string
		learn func(r *rig)
	}{
		"before the sandbox starts": {files: map[string]string{"a.txt": "say " + pw + " and " + failsOn + "\n", "b.env": "DB_PASSWORD=" + pw + "\n", "z": "z\n"}},
		"in a session": {files: map[string]string{"a.txt": "say " + pw + " and " + failsOn + "\n", "z": "z\n"},
			learn: func(r *rig) { r.writeReal("b.env", "DB_PASSWORD="+pw+"\n") }},
	} {
		for _, panics := range []bool{false, true} {
			reads := 0
			failing(t, panics, func(text string) bool {
				if !hasIt(text) {
					return false
				}
				reads++
				return reads > 1
			})
			r := newRig(t, false, c.files)
			if c.learn != nil {
				if !strings.Contains(r.readProj("a.txt"), pw) {
					t.Fatalf("%s: nobody knew it yet: %q", name, r.readProj("a.txt"))
				}
				c.learn(r)
			}
			r.sync()
			r.sync()
			got := r.files(r.proj)
			if _, there := got["a.txt"]; there || got["z"] != "z\n" || !strings.Contains(got["b.env"], "DB_PASSWORD=") {
				t.Errorf("%s, panics %v: the sandbox has %q", name, panics, got)
			}
			var told []string
			for _, ev := range r.events(alarm.Notice) {
				if told = append(told, ev.Path+" "+ev.Kind); !readerFailed(panics).MatchString(ev.Detail) {
					t.Errorf("%s: why: %q", name, ev.Detail)
				}
			}
			if !slices.Equal(told, []string{"a.txt " + notShownYet}) {
				t.Errorf("%s, panics %v: told %q", name, panics, told)
			}
		}
	}
}

// The sandbox changed the file, and that could not be written yet: it is the only
// copy. The file goes from the sandbox once there is another one.
func TestUnwrittenChangeOfAFileThatCannotBeSearched(t *testing.T) {
	type files = map[string]string
	pw := testkit.Entropy(20, 9924)
	broken := false
	failing(t, true, func(text string) bool { return broken && hasIt(text) })
	text := "say " + pw + " and " + failsOn + "\n"
	r := newRig(t, false, files{"a.txt": text})
	unblock, room := r.block("a.txt"), r.blockState("conflicts")
	r.sandboxWrite("a.txt", text+"an hour of work\n")
	broken = true
	r.writeReal("b.env", "DB_PASSWORD="+pw+"\n")
	r.sync()
	if got := r.readProj("a.txt"); got != text+"an hour of work\n" || r.readReal("a.txt") != text {
		t.Fatalf("it can't be set aside, and the sandbox has %q", got)
	}
	room()
	r.sync()
	if got := r.files(r.proj); len(got) != 1 || got["b.env"] == "" {
		t.Errorf("the sandbox has %q", got)
	}
	if got := r.kept("conflicts"); !same(got, files{"a.txt": text + "an hour of work\n"}) || r.readReal("a.txt") != text {
		t.Errorf("set aside: %q", got)
	}
	unblock()
	broken = false
	r.writeReal("a.txt", text+"fine now\n")
	r.sync()
	if got := r.readProj("a.txt"); !strings.HasSuffix(got, "fine now\n") {
		t.Errorf("then the sandbox has %q", got)
	}
	testkit.AssertNoLeak(t, r.readProj("a.txt"), "the sandbox", pw)
}

// What the session before left isn't lost when a reader fails on it, or on the user's
// file, at the next launch.
func TestLeftoverThatCannotBeSearched(t *testing.T) {
	pw, reads := testkit.Entropy(20, 9946), 0
	say := "say " + pw + "\n"
	for name, c := range map[string]struct {
		text, adds string // the user's file, and what the sandbox adds to it
		since      func(r *rig)
		fails      func(text string) bool // from the next launch on
		there      bool                   // the sandbox has it still
		notice     []string
	}{
		"the sandbox's version": {text: "password: " + pw + "\n", adds: failsOn, fails: hasIt, there: true, notice: []string{notTakenYet}},
		"the user's, as it was": {text: say, adds: "an hour of work\n", fails: func(text string) bool { return text == say }, notice: []string{notShownYet, goneSince}},
		"the user's, changed since": {text: say, adds: "an hour of work\n", since: func(r *rig) { r.writeReal("a.yml", say+failsOn) }, fails: hasIt,
			notice: []string{notShownYet, goneSince}},
		// b.env says what pw is when a.yml is in the projection already.
		"the user's, read again": {text: say, adds: "an hour of work\n", since: func(r *rig) { r.writeReal("b.env", "DB_PASSWORD="+pw+"\n") },
			fails: func(text string) bool {
				if text == say {
					reads++
				}
				return text == say && reads > 1
			}, notice: []string{notShownYet, goneSince}},
	} {
		t.Run(name, func(t *testing.T) {
			later := false
			failing(t, true, func(text string) bool { return later && c.fails(text) })
			r := newRig(t, false, map[string]string{"a.yml": c.text, "z": "z\n"})
			free, text := r.block("a.yml"), r.readProj("a.yml")+c.adds
			r.put("a.yml", text)
			r.sync()
			told := len(r.events(alarm.Notice))
			free()
			if c.since != nil {
				c.since(r)
			}
			users := r.readReal("a.yml")
			later = true
			for n := range 2 { // the second launch finds it as well, or nothing left
				r.relaunch(nil)
				var kinds []string
				for _, ev := range r.events(alarm.Notice)[told:] {
					kinds = append(kinds, ev.Kind)
				}
				if n == 0 && !slices.Equal(kinds, c.notice) {
					t.Errorf("the user was told %q", kinds)
				}
				if got := r.readReal("a.yml"); got != users {
					t.Errorf("the user has %q, not %q any more", got, users)
				}
				got, kept := r.files(r.proj)["a.yml"], r.kept("conflicts")["a.yml"]
				if c.there && (got != text || kept != "") || !c.there && (got != "" || kept != text) {
					t.Errorf("the sandbox has %q, set aside is %q", got, kept)
				}
			}
		})
	}
}

// What only its name as a list of users hides in a file is hidden everywhere before
// it is none any more, for the next run (findLists). If a reader fails there, the
// sandbox doesn't have the file until it can be done.
func TestUserListThatCannotBeSearched(t *testing.T) {
	word, later := testkit.Word(1), "change"+"me" // which nothing but the list hides
	list := func(w string) string { return `"app" "` + w + `"` + "\n" }
	broken := false
	failing(t, true, func(text string) bool { return broken && strings.Contains(text, `"app"`) })
	r := newRig(t, false, map[string]string{"pgbouncer.ini": "[pgbouncer]\nauth_file = users.txt\n", "users.txt": list(word)})
	broken = true
	r.sandboxWrite("pgbouncer.ini", "[pgbouncer]\n")
	if got := r.files(r.proj); !same(got, map[string]string{"pgbouncer.ini": "[pgbouncer]\n"}) || r.readReal("pgbouncer.ini") != "[pgbouncer]\n" {
		t.Errorf("the sandbox has %q", got)
	}
	broken = false
	r.writeReal("users.txt", list(word)+list(later))
	for range 2 {
		r.sync()
		testkit.AssertNoLeak(t, r.readProj("users.txt"), "the list", word, later)
		r.relaunch(nil)
	}
	testkit.AssertNoLeak(t, r.readProj("users.txt"), "the list", word, later)
}

// What is hidden can't be saved while a file is projected again: what the sandbox has
// of it is the new state by then, and nobody else changed it.
func TestFileProjectedAndNotSaved(t *testing.T) {
	word, later := testkit.Word(1), testkit.Word(2)
	r := newRig(t, false, map[string]string{"pgbouncer.ini": "[pgbouncer]\nauth_file = users.txt\n",
		"users.txt": `"app" "` + word + `"` + "\n; ask " + later + "\n"})
	r.sandboxWrite("pgbouncer.ini", "[pgbouncer]\n") // what a list hid is saved with each projection now
	at := filepath.Join(r.cfg.State, "store.bin")
	r.must(errors.Join(os.Remove(at), os.MkdirAll(filepath.Join(at, "x"), 0o700)))
	r.writeReal(".env", "DB_PASSWORD="+later+"\n")
	for range 2 {
		var u *undone
		if err := r.p.Sync(context.Background()); !errors.As(err, &u) || u.what != notSaved {
			t.Errorf("the pass ended with %v", err)
		}
		testkit.AssertNoLeak(t, r.readProj("users.txt"), "the list", word, later)
	}
	r.must(os.RemoveAll(at))
	r.sync()
	var told []string
	for _, ev := range r.bus.Recent(0) {
		told = append(told, ev.Path+": "+ev.Kind)
	}
	slices.Sort(told)
	if want := []string{": " + notSaved, "users.txt: " + notShown}; !slices.Equal(told, want) {
		t.Errorf("told %q, want %q", told, want)
	}
}

// Not only a reader can fail on a file. Here the user is to be told something of five,
// and the log doesn't get over it: that is one file each time, too.
func TestPanicOverOneFile(t *testing.T) {
	pw, later := testkit.Entropy(20, 9948), testkit.Entropy(20, 9949)
	r := newRig(t, false, map[string]string{"link": "one\n", "gone": "one\n", "users.yml": "password: sunshine\n", "y.env": "PASSWORD=" + pw + "\n", "z": "z\n"})
	r.p.quiet = 0
	r.sandboxWrite("said", "say "+later+"\n")
	r.writeReal("x", "say "+later+"\n")
	r.sync()
	alarms := r.p.cfg.Alarms
	r.p.cfg.Alarms = alarm.New(alarm.Config{Log: slog.New(panicking{on: func(kind, _ string) bool {
		return !slices.Contains([]string{notWritten, notShown, notShownYet, notKept}, kind)
	}})})
	r.must(os.Remove(r.at("link")))
	r.must(os.Symlink("z", r.at("link")))
	r.put("gone", "one\ntwo\n")
	r.must(os.Remove(filepath.Join(r.real, "gone")))
	r.move(r.real, "users.yml", "users.go")
	named := r.marker(pw)
	r.put(named, "two\n") // no password goes into a name
	r.put("zz", "two\n")
	r.writeReal("y", "PASSWORD="+later+"\n")
	r.aged()
	r.sync()
	if got := r.files(r.real); got["zz"] != "two\n" || got["link"] != "one\n" || got[pw] != "" {
		t.Errorf("the user has %q", got)
	}
	got := r.files(r.proj)
	if got["gone"] != "one\ntwo\n" || got[named] != "two\n" || got["said"] != "" || !strings.HasPrefix(got["x"], "say __redacted_") || !strings.HasPrefix(got["y"], "PASSWORD=__redacted_") {
		t.Errorf("the sandbox has %q", got)
	}
	var told []string
	for _, ev := range r.p.cfg.Alarms.Recent(0) {
		if why := regexp.MustCompile(`^a reader failed at fsproj/alone_test\.go:[0-9]+: a string`).FindString(ev.Detail); why != "" {
			told = append(told, ev.Path+" "+ev.Kind+ev.Detail[len(why):])
		}
	}
	slices.Sort(told) // the link is the other one of the name's
	if want := []string{named + " " + notWritten + " (and 1 more files)", "gone " + notKept, "said " + notShownYet, "users.go " + notShown}; !slices.Equal(told, want) {
		t.Errorf("told %q, want %q", told, want)
	}
	r.p.cfg.Alarms = alarms
	r.sync()
	if got := r.files(r.proj); got["gone"] != "" || !strings.HasPrefix(got["users.go"], "password: __redacted_") || !strings.HasPrefix(got["said"], "say __redacted_") {
		t.Errorf("then the sandbox has %q", got)
	}
}

// Git brings a password back to where no rule finds it, in a file that can't be
// searched. What git did is known until it is shown.
func TestFileOfGitsThatCannotBeSearched(t *testing.T) {
	word := testkit.Word(9947)
	text := "a: 1\npassword: " + word + "\n"
	failing(t, true, hasIt)
	for name, f := range map[string]string{"an edit": "config.go", "a new file": "new.go"} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, false, map[string]string{"config.yml": text})
			r.sandboxWrite("config.yml", "a: 1\n")
			r.move(r.real, "config.yml", "config.go")
			r.sync()
			r.must(r.p.WhileGit(context.Background(), func() GitsWork {
				r.writeReal(f, text+failsOn)
				return GitsWork{}
			}))
			r.sync()
			if got := r.files(r.proj)[f]; got != "" {
				t.Fatalf("the sandbox has %q", got)
			}
			r.writeReal(f, text)
			r.sync()
			if got := r.readProj(f); !strings.HasPrefix(got, "a: 1\npassword: __redacted_") {
				t.Errorf("then the sandbox has %q", got)
			}
			if r.p.byGit != nil {
				t.Error("all is shown, and what git did is still kept")
			}
		})
	}
}

// The names in the code of one file are not known then: more stays hidden, no less.
func TestNamesThatCannotBeRead(t *testing.T) {
	r := newRig(t, false, map[string]string{"z": "z\n"})
	r.writeReal("a.go", "// In UTC, not in time.Local.\nx = time.Local\n") // miniflux/v2
	r.sync()
	var log strings.Builder
	r.p.cfg.Log = slog.New(slog.NewTextHandler(&log, nil))
	r.p.names = nil // the reader can't write its first one down
	r.p.learnNames()
	if !strings.Contains(log.String(), "path=a.go") || !strings.Contains(log.String(), "a reader failed at detect/source.go:") {
		t.Errorf("the log has %q", log.String())
	}
}

// A panic that isn't the detector's is one file's too where one file is looked at.
// Where it is all of them the pass ends, and the proxy goes on.
func TestPanicInAPass(t *testing.T) {
	pw := testkit.Entropy(20, 9923)
	r := newRig(t, true, map[string]string{".env": "DB_PASSWORD=" + pw + "\n", "z": "z\n"})
	r.p.quiet = 0
	git, where := r.p.cfg.Git, "check-ignore"
	r.p.cfg.Git = func(ctx context.Context, args ...string) ([]byte, error) {
		if args[0] == where && (where != "check-ignore" || slices.Contains(args, "bad.txt")) {
			panic("what the sandbox wrote")
		}
		return git(ctx, args...)
	}
	alarms := r.p.cfg.Alarms
	r.p.cfg.Alarms = alarm.New(alarm.Config{Log: slog.New(panicking{on: func(kind, path string) bool { return path == "worse.txt" && kind != notTakenYet }})})
	r.put("bad.txt", "one\n")
	r.put("worse.txt", "say "+pw+"\n") // the alarm comes while it is written
	r.put("good.txt", "two\n")
	r.aged()
	for range 2 {
		r.sync()
		got, want := r.files(r.real), map[string]string{".env": "DB_PASSWORD=" + pw + "\n", "z": "z\n", "good.txt": "two\n"}
		if !same(got, want) || r.readProj("bad.txt") != "one\n" || r.readProj("worse.txt") != "say "+pw+"\n" {
			t.Errorf("the user has %q, the sandbox %q", got, r.files(r.proj))
		}
	}
	told := func() (out []string) {
		for _, ev := range r.p.cfg.Alarms.Recent(0) {
			if ev.Severity != alarm.Notice {
				continue
			}
			if out = append(out, ev.Path+" "+ev.Kind); !regexp.MustCompile(`^a reader failed at fsproj/alone_test\.go:[0-9]+: a string$`).MatchString(ev.Detail) {
				t.Errorf("why: %q", ev.Detail)
			}
		}
		return out
	}
	if got, want := told(), []string{"bad.txt " + notWritten, "worse.txt " + notTakenYet}; !slices.Equal(got, want) {
		t.Errorf("told %q, want %q", got, want)
	}
	r.p.cfg.Alarms = alarms
	where = "ls-files"
	if err := r.p.Sync(context.Background()); err == nil || strings.Contains(err.Error(), "wrote") {
		t.Errorf("a pass that can't read the workspace: %v", err)
	}
	if got, want := told(), []string{" " + notSynced}; !slices.Equal(got, want) {
		t.Errorf("told %q, want %q", got, want)
	}
	// Before the sandbox starts it ends the start, in one sentence.
	r.cfg.Git = r.p.cfg.Git
	if err := r.tryRelaunch(nil); err == nil || !strings.Contains(err.Error(), "a reader failed at fsproj/alone_test.go:") {
		t.Errorf("the start: %v", err)
	}
	where = ""
	r.sync()
	r.put("worse.txt", "three\n")
	r.sync()
	if got := r.files(r.real); got["bad.txt"] != "one\n" || got["worse.txt"] != "three\n" {
		t.Errorf("without the panic the user has %q", got)
	}
}

// panicking is a log that doesn't get over some of the events.
type panicking struct {
	slog.Handler
	on func(kind, path string) bool
}

func (panicking) Enabled(context.Context, slog.Level) bool { return true }

func (p panicking) Handle(_ context.Context, r slog.Record) error {
	at := map[string]string{}
	r.Attrs(func(a slog.Attr) bool {
		at[a.Key] = a.Value.String()
		return true
	})
	if p.on(at["kind"], at["path"]) {
		panic("what the sandbox wrote")
	}
	return nil
}
