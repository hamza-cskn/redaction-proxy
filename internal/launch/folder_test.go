package launch

import (
	"context"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/statedir"
	"redactproxy/internal/testkit"
)

// folders is a home with a project, a state directory of its own and one of
// an earlier project under another name, below a temporary directory.
func folders(t *testing.T) (base, home string) {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	home = filepath.Join(base, "home")
	t.Setenv("HOME", home)
	t.Setenv("SUDO_USER", "")
	for f, text := range map[string]string{
		".redactproxy/store-key":                  hex.EncodeToString([]byte(testkit.Entropy(32, 7101))) + "\n",
		".redactproxy/rp-old-1a2b3c/container-id": "rp-0123456789ab\n",
		"work/proj/main.go":                       "package main\n",
		"moved/container-id":                      "rp-0123456789ab\n",
		"moved/trash/20261222T101112/main.go":     "package main\n",
	} {
		write(t, filepath.Join(home, f), text)
	}
	return base, home
}

func tryLaunch(t *testing.T, home string, cfg Config, ask func(string) bool) (string, *fakeDocker, error) {
	t.Helper()
	docker := &fakeDocker{}
	var log strings.Builder
	cfg.ProxyImage, cfg.SandboxBase = "proxy:t", "base:t"
	_, err := Launch(context.Background(), cfg, Deps{Run: docker.run, Log: &log, Getenv: func(string) string { return "" }, Keys: KeyFile{Dir: filepath.Join(home, statedir.Home)}, Home: home, Ask: ask})
	return log.String(), docker, err
}

// What the sandbox never gets as its workspace: the home and what holds it,
// the machine's folders, the proxy's own directories, what holds one and
// what lies in one, under whatever name. The answer is one sentence that
// says what to do, and nothing was made or started.
func TestFolderRefused(t *testing.T) {
	base, home := folders(t)
	for _, d := range []string{"work/windows", "work/a/lib/.RedactProxy/x", "work/b", "work/c", "work/d/deep/er"} {
		if err := os.MkdirAll(filepath.Join(home, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write(t, home+"/work/windows/NTUSER.DAT", "")
	write(t, home+"/work/b/x/store.bin", "RPSTORE1"+testkit.Entropy(40, 7102))
	write(t, home+"/work/c/ca.bin", "RPCA0001"+testkit.Entropy(40, 7103))
	for link, target := range map[string]string{"home-link": home, "state-link": home + "/.redactproxy", "moved-link": home + "/moved", "system-link": "/etc"} {
		if err := os.Symlink(target, filepath.Join(base, link)); err != nil {
			t.Fatal(err)
		}
	}
	const cd = ": cd into your project's folder and start redactproxy there"
	for name, c := range map[string]struct{ ws, state, why, do string }{
		"the home":                      {ws: home, why: "is your home folder", do: cd},
		"the home through a link":       {ws: base + "/home-link", why: "is your home folder", do: cd},
		"the home by ..":                {ws: home + "/work/proj/../..", why: "is your home folder", do: cd},
		"what holds the home":           {ws: base, why: "holds your home folder", do: cd},
		"the root":                      {ws: "/", why: "is the whole disk", do: cd},
		"a system folder":               {ws: "/etc", why: "is a system folder", do: cd},
		"a system folder by a link":     {ws: base + "/system-link", why: "is a system folder", do: cd},
		"a Windows home":                {ws: home + "/work/windows", why: "is your home folder", do: cd},
		"every project's state":         {ws: home + "/.redactproxy", why: "keeps its keys", do: cd},
		"a state directory":             {ws: home + "/.redactproxy/rp-old-1a2b3c", why: "keeps its keys", do: cd},
		"a state directory by a link":   {ws: base + "/state-link/rp-old-1a2b3c", why: "keeps its keys", do: cd},
		"a renamed one":                 {ws: home + "/moved", why: "belongs to redactproxy itself", do: cd},
		"a renamed one by a link":       {ws: base + "/moved-link", why: "belongs to redactproxy itself", do: cd},
		"inside a renamed one":          {ws: home + "/moved/trash/20261222T101112", why: "belongs to redactproxy itself", do: cd},
		"its own state inside":          {ws: home + "/work/proj", state: home + "/work/proj/.state", why: "keeps its keys", do: ": leave -state-dir out"},
		"its own state inside, by ..":   {ws: home + "/work/proj", state: home + "/work/../work/proj/x/y", why: "keeps its keys", do: ": leave -state-dir out"},
		"in its own state":              {ws: home + "/work/proj", state: home + "/work", why: "keeps its keys", do: cd},
		"its own state":                 {ws: home + "/work/proj", state: home + "/work/proj", why: "keeps its keys", do: cd},
		"one by its name below":         {ws: home + "/work/a", why: "lib/.RedactProxy is redactproxy's own folder", do: ": move it out of there"},
		"another project's store below": {ws: home + "/work/b", why: "b/x is redactproxy's own folder", do: ": move it out of there"},
		"a CA of the proxy's below":     {ws: home + "/work/c", why: "belongs to redactproxy itself", do: cd},
	} {
		t.Run(name, func(t *testing.T) {
			before := listing(t, base)
			_, docker, err := tryLaunch(t, home, Config{Workspace: c.ws, StateDir: c.state}, func(string) bool { t.Error("asked"); return true })
			if err == nil || !strings.Contains(err.Error(), c.why) || !strings.Contains(err.Error(), c.do) || strings.Contains(err.Error(), "\n") {
				t.Errorf("%v", err)
			}
			if len(docker.cmds) > 0 {
				t.Errorf("ran %v", docker.cmds)
			}
			if after := listing(t, base); after != before {
				t.Errorf("made something:\n%s\nwas\n%s", after, before)
			}
		})
	}
	for dir, want := range map[string]bool{os.TempDir(): true, "/usr/": true, "/mnt/c": true, "/mnt/C/Users": true, "/mnt/c/Windows/System32": true, "/mnt/c/Program Files (x86)": true,
		"/mnt/c/src": false, "/mnt/c/Users/u/app": false, "/mnt/data": false, "/usr/src/app": false} {
		if got := isSystem(dir); got != want {
			t.Errorf("%s is the system's: %v", dir, got)
		}
	}
	// And the project itself starts.
	if log, _, err := tryLaunch(t, home, Config{Workspace: home + "/work/proj"}, nil); err != nil {
		t.Fatalf("a project: %v\n%s", err, log)
	}
}

func listing(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	if err := filepath.WalkDir(dir, func(p string, _ fs.DirEntry, err error) error {
		b.WriteString(p + "\n")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// A filesystem that folds case (macOS, Windows' disk in WSL) knows a
// directory by several names: the home, the state directory and what holds
// it are told all the same, as the workspace and as a mounted directory.
func TestFolderInAnotherCase(t *testing.T) {
	base, home := folders(t)
	for _, d := range []string{"work/lib", "work/keep", "library"} {
		if err := os.MkdirAll(filepath.Join(home, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// The directories are in small letters, but for the test's own part.
	fold := func(p string) string {
		if rest, ok := strings.CutPrefix(strings.ToLower(p), strings.ToLower(base)); ok {
			return base + rest
		}
		return p
	}
	defer func() { stat = os.Stat }()
	stat = func(p string) (os.FileInfo, error) { return os.Stat(fold(p)) }
	hs := []string{home}
	cfg := Config{Workspace: home + "/work/proj", StateDir: home + "/work/keep/state"}
	for dir, want := range map[string]string{
		base + "/HOME":                       "is your home folder",
		base + "/home/.RedactProxy":          "keeps its keys",
		base + "/Home/.redactProxy/rp-x/new": "keeps its keys",
		base + "/home/Work":                  "keeps its keys", // it holds the state directory
		base + "/home/work/KEEP":             "keeps its keys",
		base + "/home/work/Lib":              "",
	} {
		if why, _ := cfg.unfit(dir, hs); want == "" && why != "" || !strings.Contains(why, want) {
			t.Errorf("%s: %q, want %q", dir, why, want)
		}
	}
	if d := doubtful(home+"/LIBRARY", hs); !strings.Contains(d.Why, "settings and logins") {
		t.Errorf("the folder Library: %+v", d)
	}
	if !holds(home+"/WORK/Proj", home+"/work/proj/sub") || holds(home+"/WORK/Lib", home+"/work/proj") {
		t.Error("an overlap is told by names")
	}
}

// What is hardly a project is taken when the user says so, and only then:
// the folders every desktop makes, by the names their language gives them,
// where programs keep their settings, somebody's home, a folder full of
// repositories. The answer is no by default, and a yes is remembered.
func TestFolderInDoubt(t *testing.T) {
	_, home := folders(t)
	write(t, home+"/.config/user-dirs.dirs", "# made by xdg-user-dirs\nXDG_DOWNLOAD_DIR=\"$HOME/İndirilenler\"\nXDG_PUBLICSHARE_DIR=\"$HOME/\"\nXDG_MUSIC_DIR=\"$HOME/Belgeler/Ses/\"\n")
	for _, d := range []string{"Desktop", "İndirilenler/proj", "Belgeler/Ses", ".ssh", "src/a/.git", "src/b/.git", "src/c/.git", "two/a/.git", "two/b/.git", "Documents/.git", "Documents/lib/.git", "work/dots/.git", "work/guest/.ssh", "Library"} {
		if err := os.MkdirAll(filepath.Join(home, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"work/dots/.bashrc", "work/dots/.zshrc", "work/guest/.bashrc"} {
		write(t, filepath.Join(home, f), "")
	}
	write(t, home+"/two/README.md", "x\n")
	for dir, why := range map[string]string{
		"Desktop":      "is your Desktop folder",
		"İndirilenler": "is your İndirilenler folder",
		"Belgeler/Ses": "is your Ses folder",
		".ssh":         "settings and logins",
		"Library":      "settings and logins",
		"src":          "holds 3 repositories",
		"work/guest":   "somebody's home folder",
	} {
		t.Run(dir, func(t *testing.T) {
			ws, asked := filepath.Join(home, dir), []string{}
			answer := func(a bool) func(string) bool {
				return func(q string) bool { asked = append(asked, q); return a }
			}
			if _, docker, err := tryLaunch(t, home, Config{Workspace: ws}, nil); err == nil || !strings.Contains(err.Error(), why) || !strings.Contains(err.Error(), "-any-folder") || len(docker.cmds) > 0 {
				t.Errorf("nobody to ask: %v, ran %v", err, docker.cmds)
			}
			if _, docker, err := tryLaunch(t, home, Config{Workspace: ws}, answer(false)); err == nil || !strings.Contains(err.Error(), "nothing was started: cd into "+map[bool]string{true: "one of them", false: "your project's folder"}[dir == "src"]+" and start redactproxy there") || len(docker.cmds) > 0 {
				t.Errorf("a no: %v, ran %v", err, docker.cmds)
			}
			if len(asked) != 1 || !strings.Contains(asked[0], why) || !strings.HasSuffix(asked[0], "\nGive it to the sandbox all the same?") {
				t.Errorf("asked %q", asked)
			}
			// What doesn't work there is said before a yes, and what does.
			if want := ws + " holds 3 repositories, it is hardly one project, and git doesn't work inside them from here. " +
				"To work on one: cd into one of them and start redactproxy there.\nThe agent could read and change everything in it.\nGive it to the sandbox all the same?"; dir == "src" && asked[0] != want {
				t.Errorf("asked\n%s\nwant\n%s", asked[0], want)
			}
			if state, _ := StateDir(ws); exists(state) {
				t.Error("a no left a state directory")
			}
			if log, _, err := tryLaunch(t, home, Config{Workspace: ws}, answer(true)); err != nil {
				t.Fatalf("a yes: %v\n%s", err, log)
			}
			if log, _, err := tryLaunch(t, home, Config{Workspace: ws}, nil); err != nil {
				t.Errorf("the launch after a yes: %v\n%s", err, log)
			}
			if _, _, err := tryLaunch(t, home, Config{Workspace: ws, Forget: true}, nil); err == nil {
				t.Error("-forget keeps the yes")
			}
			if log, _, err := tryLaunch(t, home, Config{Workspace: ws, AnyFolder: true, Given: map[string]bool{"any-folder": true}}, nil); err != nil {
				t.Errorf("-any-folder: %v\n%s", err, log)
			}
			if c := FolderCheck(Config{Workspace: ws}, home); c.Problem != "" {
				t.Errorf("doctor, after -any-folder: %+v", c)
			}
		})
	}
	// A project is one where it lies, and so is a repository. Where a few
	// repositories lie, nothing is asked, but it is said that git doesn't work.
	for _, dir := range []string{"İndirilenler/proj", "two", "Documents", "work/dots", "src"} {
		log, _, err := tryLaunch(t, home, Config{Workspace: filepath.Join(home, dir), AnyFolder: dir == "src", Given: map[string]bool{"any-folder": true}}, func(q string) bool { t.Errorf("%s: asked %s", dir, q); return false })
		if err != nil {
			t.Errorf("%s: %v\n%s", dir, err, log)
		}
		want := map[string]string{"two": "2", "src": "3"}[dir]
		if said := strings.Contains(log, "git doesn't work inside the repositories in this folder ("+want+"). To work on one: cd into one of them and start redactproxy there.\n"); said != (want != "") || want == "" && strings.Contains(log, "git doesn't") {
			t.Errorf("%s:\n%s", dir, log)
		}
	}
	if c := FolderCheck(Config{Workspace: home}, home); c.Problem == "" || c.Warning || !strings.HasPrefix(c.Fix, "cd ") {
		t.Errorf("doctor in the home: %+v", c)
	}
}

// A folder whose history lies in another one is refused with the way there;
// what npm and pip installed is said to stay out of the sandbox.
func TestHistoryElsewhere(t *testing.T) {
	_, home := folders(t)
	main := filepath.Join(home, "work", "proj")
	for _, d := range []string{main + "/.git/worktrees/fix", main + "/.git/modules/lib", main + "/lib", home + "/work/fix", home + "/work/apart"} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write(t, home+"/work/fix/.git", "gitdir: "+main+"/.git/worktrees/fix\n")
	write(t, main+"/lib/.git", "gitdir: ../.git/modules/lib\n")
	write(t, home+"/work/apart/.git", "gitdir: "+home+"/histories/apart.git\n") // git clone --separate-git-dir
	for dir, do := range map[string]string{
		home + "/work/fix":   "cd " + main + " and start redactproxy there",
		main + "/lib":        "cd " + main + " and start redactproxy there",
		home + "/work/apart": "clone it into a folder of its own, and start redactproxy there",
	} {
		_, docker, err := tryLaunch(t, home, Config{Workspace: dir}, nil)
		if err == nil || !strings.HasPrefix(err.Error(), dir+" keeps its git history in another folder") || !strings.HasSuffix(err.Error(), ": "+do) || len(docker.cmds) > 0 {
			t.Errorf("%s: %v, ran %v", dir, err, docker.cmds)
		}
		if c := FolderCheck(Config{Workspace: dir}, home); c.Problem == "" || c.Fix != do || c.Warning {
			t.Errorf("doctor in %s: %+v", dir, c)
		}
	}
	if log, _, err := tryLaunch(t, home, Config{Workspace: main}, nil); err != nil || strings.Contains(log, "Not shared") {
		t.Errorf("the main one: %v\n%s", err, log)
	}
	for _, d := range []string{"node_modules", ".venv"} {
		if err := os.Mkdir(filepath.Join(main, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if log, _, err := tryLaunch(t, home, Config{Workspace: main}, nil); err != nil || !strings.Contains(log, "Not shared: node_modules and .venv. The agent installs its own in the sandbox, the first time; they stay there.") {
		t.Errorf("installed packages: %v\n%s", err, log)
	}
}

// A repository of another user (a colleague's, a USB disk, C: in WSL for whoever
// isn't its default user) opens once the user's own git does, and not before. The
// proxy's git stopped there with "exit status 128", whatever the user told theirs.
func TestSomebodyElsesRepository(t *testing.T) {
	base, home := folders(t)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1") // GitHub's machines trust every folder in it
	t.Setenv("GIT_CONFIG_GLOBAL", filepath.Join(home, ".gitconfig"))
	ws, lib := filepath.Join(home, "work", "Ayşe's shop"), filepath.Join(base, "lib")
	for _, d := range []string{ws, lib} {
		if out, err := exec.Command("git", "init", "-q", d).CombinedOutput(); err != nil {
			t.Skipf("no git here: %v: %s", err, out)
		}
	}
	both := Config{Workspace: ws, Mounts: map[string]string{"/srv/lib": lib}}
	if log, _, err := tryLaunch(t, home, both, nil); err != nil {
		t.Fatalf("the user's own: %v\n%s", err, log)
	}
	// So git's own tests have it take a repository for somebody else's.
	t.Setenv("GIT_TEST_ASSUME_DIFFERENT_OWNER", "1")
	t.Setenv("GIT_DIR", filepath.Join(lib, ".git"))
	if somebodyElses(ws) == nil {
		t.Error("the user's GIT_DIR answers for the folder")
	}
	os.Unsetenv("GIT_DIR")
	for _, c := range []struct {
		cfg Config
		dir string
	}{{Config{Workspace: ws}, ws}, {both, lib}} {
		_, docker, err := tryLaunch(t, home, c.cfg, nil)
		if err == nil || len(docker.cmds) > 0 && c.dir == ws {
			t.Fatalf("%s: %v, ran %v", c.dir, err, docker.cmds)
		}
		said, typed, _ := strings.Cut(err.Error(), ": if you do, type this, then start again:\n  ")
		if want := c.dir + " belongs to somebody else, not to you, and your git doesn't work there until you tell it that you trust the folder"; !strings.HasSuffix(said, want) {
			t.Errorf("said\n%s\nwant\n%s", said, want)
		}
		if fc := FolderCheck(c.cfg, home); c.dir == ws && (fc.Problem == "" || fc.Warning || !strings.HasSuffix(fc.Fix, "\n  "+typed)) {
			t.Errorf("doctor: %+v", fc)
		}
		// Typed as it stands there, it opens this folder and no other.
		if out, err := exec.Command("sh", "-c", typed).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v: %s", typed, err, out)
		}
	}
	if log, _, err := tryLaunch(t, home, both, nil); err != nil {
		t.Errorf("after the command: %v\n%s", err, log)
	}
	if _, _, err := tryLaunch(t, home, Config{Workspace: filepath.Join(home, "work", "proj")}, nil); err != nil {
		t.Errorf("a folder that is no repository: %v", err)
	}

	theirs, name := "/", "root"
	if os.Getuid() == 0 {
		theirs, name = lib, "user 54321"
		if err := os.Lchown(filepath.Join(lib, ".git"), 54321, 54321); err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(lib, ".git/HEAD"), "")
		if u := somebodyElses(lib); u != nil {
			t.Errorf("trusted, and broken: %v", u)
		}
	}
	// With no git here nobody was asked: the user's own opens all the same.
	t.Setenv("PATH", base)
	if u := somebodyElses(ws); u != nil {
		t.Errorf("without a git, the user's own: %v", u)
	}
	if os.Getuid() == 0 {
		if u := somebodyElses(lib); u == nil || !strings.HasPrefix(u.Why, lib+"/.git belongs to user 54321, not to you") {
			t.Errorf("without a git, another user's: %v", u)
		}
		t.Setenv("SUDO_UID", "54321")
		if u := somebodyElses(lib); u != nil {
			t.Errorf("with sudo, of who typed it: %v", u)
		}
		t.Setenv("SUDO_UID", "")
	}
	if _, got := whose(theirs); got != name {
		t.Errorf("%s belongs to %q, want %q", theirs, got, name)
	}
}

func exists(p string) bool { _, err := os.Lstat(p); return err == nil }

// Nor does the sandbox get one of the proxy's own files with a flag: the
// scrub of a mounted file knows no key in it.
func TestOwnFilesAreNotMounted(t *testing.T) {
	base, home := folders(t)
	if err := os.Symlink(home+"/.redactproxy", filepath.Join(base, "s")); err != nil {
		t.Fatal(err)
	}
	write(t, home+"/work/lib/deep/kept/container-id", "rp-0123456789ab\n")
	write(t, home+"/copy/store-key", hex.EncodeToString([]byte(testkit.Entropy(32, 7104))))
	for name, cfg := range map[string]Config{
		"the store key":        {Mounts: map[string]string{"/etc/key": home + "/.redactproxy/store-key"}},
		"by a link":            {Mounts: map[string]string{"/etc/key": base + "/s/store-key"}},
		"a copy of it":         {Mounts: map[string]string{"/etc/key": home + "/copy/store-key"}},
		"of a renamed one":     {Mounts: map[string]string{"/etc/x": home + "/moved/trash/20261222T101112/main.go"}},
		"-env-file":            {EnvFile: home + "/.redactproxy/store-key"},
		"-ssh-known-hosts":     {SSHKnownHosts: home + "/moved/container-id"},
		"a directory over one": {Mounts: map[string]string{"/mnt/lib": home + "/work/lib"}},
		"the home":             {Mounts: map[string]string{"/mnt/home": home}},
		"a system folder":      {Mounts: map[string]string{"/mnt/etc": "/etc"}},
	} {
		cfg.Workspace = home + "/work/proj"
		if log, docker, err := tryLaunch(t, home, cfg, nil); err == nil || slices.ContainsFunc(docker.cmds, func(c string) bool { return strings.Contains(c, "build") }) {
			t.Errorf("%s: %v\n%s", name, err, log)
		} else if s := err.Error(); !strings.Contains(s, "redactproxy's own") && !strings.Contains(s, "home directory") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Whatever a launch leaves in its state directory, statedir tells it by
// that; and what the sandbox makes is no other account's to write.
func TestLaunchMarksItsState(t *testing.T) {
	_, home := folders(t)
	state := filepath.Join(home, "elsewhere")
	log, docker, err := tryLaunch(t, home, Config{Workspace: home + "/work/proj", StateDir: state}, nil)
	if err != nil {
		t.Fatalf("%v\n%s", err, log)
	}
	if !statedir.Is(os.DirFS(home), "elsewhere") {
		t.Errorf("a new state directory isn't told:\n%s", listing(t, state))
	}
	for _, lost := range []string{"container-id", "store.bin", "ca.bin"} {
		if err := os.Remove(filepath.Join(state, lost)); err != nil {
			t.Fatal(err)
		}
		if got := statedir.Is(os.DirFS(home), "elsewhere"); got != (lost != "ca.bin") {
			t.Errorf("told %v without %s", got, lost)
		}
	}
	umask, server := strings.Index(docker.entrypoint, "\numask 022\n"), strings.Index(docker.entrypoint, "cd /workspace")
	if umask < 0 || umask > server {
		t.Errorf("the sandbox's umask isn't set:\n%s", docker.entrypoint)
	}
}

// The store key is a value like any other: in a file the sandbox gets a copy
// of, it reads as its marker.
func TestStoreKeyIsHidden(t *testing.T) {
	_, home := folders(t)
	b, _ := os.ReadFile(home + "/.redactproxy/store-key")
	key, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	write(t, home+"/notes.txt", fmt.Sprintf("backup\n%x\n", key))
	state := t.TempDir()
	sc, err := scrubAll(Config{StateDir: state, Mounts: map[string]string{"/home/sandbox/notes.txt": home + "/notes.txt"}}, key, "c", proxyCA(t), func(string) string { return "" }, &strings.Builder{})
	if err != nil {
		t.Fatal(err)
	}
	for _, copied := range sc.files {
		got, _ := os.ReadFile(copied)
		testkit.AssertNoLeak(t, string(got), "the sandbox's copy", hex.EncodeToString(key))
		if testkit.Markers(string(got)) != 1 {
			t.Errorf("the copy: %q", got)
		}
	}
	if len(sc.files) != 1 {
		t.Errorf("%d copies", len(sc.files))
	}
}
