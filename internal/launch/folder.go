package launch

import (
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"redactproxy/internal/statedir"
	"redactproxy/internal/window"
)

// Unfit is the error for a folder the sandbox doesn't get: why, and what the
// user does instead.
type Unfit struct{ Why, Do string }

func (u Unfit) Error() string { return u.Why + ": " + u.Do }

// elsewhere is what to do in a folder that is no project, and inOne in one
// that holds some.
const (
	elsewhere = "cd into your project's folder and start redactproxy there"
	inOne     = "cd into one of them and start redactproxy there"
)

// Folder checks the folder the sandbox would work in. The error is for one
// it never gets: the home directory, a system folder, what holds the proxy's
// own directory or lies in it, a repository that the user's git doesn't trust.
// doubt is what speaks against one it gets if the user says so, because it is
// hardly a project; zero when nothing does.
//
// Directories are compared by what they are, not by their names: a link, a
// bind mount and a filesystem that folds case give one directory several.
func Folder(cfg Config, home string) (doubt Unfit, err error) {
	if fi, err := os.Stat(cfg.Workspace); err != nil || !fi.IsDir() {
		return doubt, nil // check says so
	}
	hs, usual := homes(home), ""
	if usual, err = StateDir(cfg.Workspace); err != nil {
		return doubt, err
	}
	cfg.StateDir = cmp.Or(cfg.StateDir, usual)
	if why, own := cfg.unfit(cfg.Workspace, hs); why != "" {
		do := elsewhere
		if own && cfg.StateDir != usual && holds(cfg.Workspace, cfg.StateDir) && !same(cfg.Workspace, cfg.StateDir) {
			do = "leave -state-dir out, or name a folder outside of the project"
		}
		return doubt, Unfit{cfg.Workspace + " " + why, do}
	}
	if u := historyElsewhere(cfg.Workspace); u != nil {
		return doubt, *u
	}
	if u := somebodyElses(cfg.Workspace); u != nil {
		return doubt, *u
	}
	if cfg.AnyFolder {
		return doubt, nil
	}
	return doubtful(cfg.Workspace, hs), nil
}

// historyElsewhere is what speaks against a folder whose .git is a file that
// names another folder: a second working tree, or a submodule. The sandbox
// would have no git in it. nil: it isn't one.
func historyElsewhere(dir string) *Unfit {
	file := filepath.Join(dir, ".git")
	fi, err := os.Lstat(file)
	if err != nil || fi.IsDir() {
		return nil
	}
	u := &Unfit{dir + " keeps its git history in another folder (.git is a file here), and the sandbox would have none", "clone it into a folder of its own, and start redactproxy there"}
	if !fi.Mode().IsRegular() {
		return u
	}
	b, _ := os.ReadFile(file)
	at := strings.TrimSpace(strings.TrimPrefix(string(b), "gitdir:"))
	if !filepath.IsAbs(at) {
		at = filepath.Join(dir, at)
	}
	if main, _, ok := strings.Cut(filepath.ToSlash(at), "/.git/"); ok {
		if _, err := os.Stat(filepath.Join(main, ".git")); err == nil {
			u.Do = "cd " + main + " and start redactproxy there"
		}
	}
	return u
}

// somebodyElses is what speaks against a repository of another user: a
// colleague's, or one on a disk or a share that is mounted for somebody else.
// Its settings can name programs, so git opens none before the user has said
// that they trust it (safe.directory). They say so to their own git, and that
// one is asked here. The proxy's git reads no settings of theirs and goes by
// this answer (-c safe.directory=). nil: git opens it, or it is no repository.
func somebodyElses(dir string) *Unfit {
	if fi, err := os.Lstat(filepath.Join(dir, ".git")); err != nil || !fi.IsDir() {
		return nil
	}
	cmd := exec.Command("git", "-C", dir, "rev-parse", "--git-dir")
	// A git that is told where its repository is doesn't ask whose this one is.
	cmd.Env = slices.DeleteFunc(os.Environ(), func(v string) bool { return strings.HasPrefix(v, "GIT_DIR=") })
	out, err := cmd.CombinedOutput()
	at, name := whose(dir)
	refused := strings.Contains(string(out), "safe.directory") // in every language
	// What else git finds wrong is no question of trust, and the proxy's git says
	// it too. Without a git here nobody has said anything.
	var ran *exec.ExitError
	if err == nil || !refused && (name == "" || errors.As(err, &ran)) {
		return nil
	}
	return &Unfit{at + " belongs to " + cmp.Or(name, "somebody else") + ", not to you, and your git doesn't work there until you tell it that you trust the folder",
		"if you do, type this, then start again:\n  " + window.ShellLine([]string{"git", "config", "--global", "--add", "safe.directory", resolve(dir)})}
}

// whose names the user that the repository dir belongs to, or its .git, whichever
// at is; "" if both are this user's. With sudo that is also who typed it, as git
// has it.
func whose(dir string) (at, name string) {
	for _, p := range []string{dir, filepath.Join(dir, ".git")} {
		uid, ok := owner(p)
		id := strconv.Itoa(uid)
		if !ok || uid == os.Geteuid() || os.Geteuid() == 0 && id == os.Getenv("SUDO_UID") {
			continue
		}
		if u, err := user.LookupId(id); err == nil {
			return p, u.Username
		}
		return p, "user " + id
	}
	return dir, ""
}

// installed names the folders of installed packages in the project. They are
// made for this computer, and the sandbox doesn't get them (fsproj).
func installed(dir string) []string {
	var out []string
	for _, n := range []string{"node_modules", ".venv", "venv"} {
		if fi, err := os.Stat(filepath.Join(dir, n)); err == nil && fi.IsDir() {
			out = append(out, n)
		}
	}
	return out
}

// FolderCheck is Folder for doctor, which asks nothing.
func FolderCheck(cfg Config, home string) Check {
	c := Check{Name: "folder"}
	if cfg.StateDir == "" {
		cfg.StateDir, _ = StateDir(cfg.Workspace) // Folder says what is wrong
	}
	if s, err := readSaved(cfg.StateDir); err == nil {
		cfg.AnyFolder = s.AnyFolder
	}
	doubt, err := Folder(cfg, home)
	var u Unfit
	switch {
	case errors.As(err, &u):
		c.Problem, c.Fix = u.Why, u.Do
	case err != nil:
		c.Problem = err.Error()
	case doubt.Why != "":
		c.Problem, c.Fix, c.Warning = cfg.Workspace+" "+doubt.Why, doubt.Do+"; launch asks before it takes this one", true
	}
	return c
}

// folder is Folder for a launch: the user is asked where there is doubt,
// once for each project, and the folder is searched for a directory of the
// proxy's own.
func (cfg *Config) folder(d Deps) error {
	if s, err := readSaved(cfg.StateDir); err == nil && !cfg.Forget && !cfg.Given["any-folder"] {
		cfg.AnyFolder = s.AnyFolder
	}
	doubt, err := Folder(*cfg, d.Home)
	if err != nil {
		return err
	}
	if doubt.Why != "" {
		why := cfg.Workspace + " " + doubt.Why
		if d.Ask == nil {
			return Unfit{why, doubt.Do + " (-any-folder takes it all the same)"}
		}
		what := "The agent could read and change everything in it."
		if doubt.Do == inOne {
			what = "To work on one: " + inOne + ".\n" + what
		}
		if !d.Ask(why + ". " + what + "\nGive it to the sandbox all the same?") {
			return Unfit{"nothing was started", doubt.Do}
		}
		if cfg.Given == nil {
			cfg.Given = map[string]bool{}
		}
		cfg.AnyFolder, cfg.Given["any-folder"] = true, true
	}
	return cfg.noOwnBelow(cfg.Workspace, d.Home)
}

// unfit says in half a sentence why the sandbox never gets dir, as its
// workspace or mounted; own: it is because of the proxy's own directories.
func (cfg Config) unfit(dir string, homes []string) (why string, own bool) {
	switch {
	case isHome(dir, homes):
		return "is your home folder, not a project", false
	case filepath.Dir(dir) == dir:
		return "is the whole disk, not a project", false
	case slices.ContainsFunc(homes, func(h string) bool { return holds(dir, h) }):
		return "holds your home folder, it is no project", false
	case isSystem(dir):
		return "is a system folder, not a project", false
	}
	for _, state := range cfg.own(homes) {
		if holds(state, dir) {
			return "lies in " + state + ", where redactproxy keeps its keys", true
		}
		if holds(dir, state) {
			return "holds " + state + ", where redactproxy keeps its keys", true
		}
	}
	if ownPath(dir) {
		return "belongs to redactproxy itself (a store and its keys)", true
	}
	return "", false
}

// own are the proxy's own directories as far as the launcher knows them by
// name: this project's, and the one in the home that holds every project's.
func (cfg Config) own(homes []string) []string {
	out := []string{cfg.StateDir}
	for _, h := range homes {
		out = append(out, filepath.Join(h, statedir.Home))
	}
	return out
}

// ownPath reports whether p, a file or a directory, is one of the proxy's
// own, or lies in one, by what is in it: a renamed one, or another
// project's.
func ownPath(p string) bool {
	p = resolve(p)
	root := filepath.VolumeName(p) + string(filepath.Separator)
	rel, err := filepath.Rel(root, p)
	return err == nil && statedir.Holds(os.DirFS(root), filepath.ToSlash(rel)) != ""
}

// noOwnBelow searches dir for a directory of the proxy's own, which would be
// the sandbox's with it.
func (cfg Config) noOwnBelow(dir, home string) error {
	var known []fs.FileInfo
	for _, p := range cfg.own(homes(home)) {
		if fi, err := stat(p); err == nil {
			known = append(known, fi)
		}
	}
	root := os.DirFS(dir)
	return filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() {
				return fs.SkipDir // unreadable for the proxy too
			}
			return nil
		}
		found := ""
		if d.IsDir() {
			// Git keeps no such directory in a form of its own, and what npm
			// installs is projected only where git tracks it (fsproj looks
			// there).
			if n := d.Name(); p != dir && (n == ".git" || n == "node_modules") {
				return fs.SkipDir
			}
			fi, err := d.Info()
			if err == nil && (statedir.Named(d.Name()) || slices.ContainsFunc(known, func(k fs.FileInfo) bool { return os.SameFile(k, fi) })) {
				found = p
			}
		} else if rel, err := filepath.Rel(dir, p); err == nil && statedir.Marked(root, filepath.ToSlash(rel)) {
			found = filepath.Dir(p)
		}
		if found != "" {
			return Unfit{found + " is redactproxy's own folder, with a store and its keys, and the sandbox would get it with " + dir, "move it out of there, then start again"}
		}
		return nil
	})
}

// stat is os.Stat; in a test it is a filesystem that folds case.
var stat = os.Stat

// same reports whether a and b are one directory.
func same(a, b string) bool {
	x, err := stat(a)
	if err != nil {
		return false
	}
	y, err := stat(b)
	return err == nil && os.SameFile(x, y)
}

// holds reports whether p is dir or lies in it. p need not exist yet.
func holds(dir, p string) bool {
	for p = resolve(p); ; p = filepath.Dir(p) {
		if same(dir, p) {
			return true
		}
		if p == filepath.Dir(p) {
			return false
		}
	}
}

// resolve is p without links, as far as it exists.
func resolve(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	if dir := filepath.Dir(p); dir != p {
		return filepath.Join(resolve(dir), filepath.Base(p))
	}
	return p
}

// homes are the user's home directories: the launcher's (Deps.Home), the
// environment's, the account's, and with sudo that of who typed it.
func homes(home string) []string {
	var out []string
	add := func(h string) {
		if h != "" && !slices.Contains(out, h) {
			out = append(out, h)
		}
	}
	add(home)
	if h, err := os.UserHomeDir(); err == nil {
		add(h)
	}
	if u, err := user.Current(); err == nil {
		add(u.HomeDir)
	}
	if name := os.Getenv("SUDO_USER"); name != "" {
		if u, err := user.Lookup(name); err == nil {
			add(u.HomeDir)
		}
	}
	return out
}

// isHome reports whether dir is one of the homes, or a Windows user's, which
// WSL shows below /mnt.
func isHome(dir string, homes []string) bool {
	return windowsHome(dir) || slices.ContainsFunc(homes, func(h string) bool { return same(h, dir) })
}

func windowsHome(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, "NTUSER.DAT"))
	return err == nil
}

// systemTrees are the machine's with everything in them; of systemFolders
// only the folder itself is no project: many keep theirs below /srv, /opt or
// /usr/src.
var (
	systemTrees   = []string{"/proc", "/sys", "/dev", "/boot", "/System"}
	systemFolders = []string{"/bin", "/etc", "/home", "/lib", "/lib32", "/lib64", "/media", "/mnt", "/opt", "/root", "/run", "/sbin", "/snap", "/srv", "/tmp",
		"/usr", "/usr/bin", "/usr/lib", "/usr/local", "/usr/sbin", "/usr/share", "/usr/src", "/var", "/var/lib", "/var/log", "/var/tmp",
		"/Applications", "/Library", "/Users", "/Volumes", "/opt/homebrew", "/private", "/private/etc", "/private/var"}
	// What WSL shows of Windows: a drive, and what is Windows' own on it.
	windowsRE = regexp.MustCompile(`(?i)^/mnt/[a-z](/(users|program ?files( \(x86\))?|programdata|windows(/.*)?))?$`)
)

func isSystem(dir string) bool {
	return windowsRE.MatchString(filepath.ToSlash(resolve(dir))) || same(os.TempDir(), dir) ||
		slices.ContainsFunc(systemTrees, func(s string) bool { return holds(s, dir) }) ||
		slices.ContainsFunc(systemFolders, func(s string) bool { return same(s, dir) })
}

// doubtful says in half a sentence what speaks against dir as a project, zero
// for nothing. A repository is one, wherever it lies.
func doubtful(dir string, homes []string) Unfit {
	if fi, err := os.Stat(filepath.Join(dir, ".git")); err == nil && fi.IsDir() {
		return Unfit{}
	}
	parent := filepath.Dir(resolve(dir))
	if windowsHome(parent) {
		homes = append(slices.Clip(homes), parent)
	}
	for _, h := range homes {
		for _, f := range userFolders(h) {
			if same(f, dir) {
				return Unfit{"is your " + filepath.Base(f) + " folder, hardly a project", elsewhere}
			}
		}
		if same(h, parent) && strings.HasPrefix(filepath.Base(resolve(dir)), ".") ||
			slices.ContainsFunc([]string{"Library", "AppData"}, func(n string) bool { return same(filepath.Join(h, n), dir) }) {
			return Unfit{"is where programs keep their settings and logins, hardly a project", elsewhere}
		}
	}
	ofHome := 0
	for _, f := range []string{".bashrc", ".profile", ".bash_profile", ".zshrc", ".bash_history", ".zsh_history", ".ssh", ".gnupg", ".config"} {
		if _, err := os.Lstat(filepath.Join(dir, f)); err == nil {
			ofHome++
		}
	}
	if ofHome > 1 {
		return Unfit{"looks like somebody's home folder, hardly a project", elsewhere}
	}
	if n := repositories(dir); n >= 3 {
		return Unfit{fmt.Sprintf("holds %d repositories, it is hardly one project, and git doesn't work inside them from here", n), inOne}
	}
	return Unfit{}
}

// repositories counts those that lie in dir, which is none itself: only a
// workspace's own history goes to the sandbox.
func repositories(dir string) (n int) {
	if _, err := os.Lstat(filepath.Join(dir, ".git")); err == nil {
		return 0
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if _, err := os.Lstat(filepath.Join(dir, e.Name(), ".git")); err == nil {
			n++
		}
	}
	return n
}

// userDirRE is a line of the desktop's list of the user's folders, which
// have their names in the user's language.
var userDirRE = regexp.MustCompile(`(?m)^\s*XDG_\w+_DIR="\$HOME/([^"\n]+)"`)

// userFolders are the folders every desktop makes in the home.
func userFolders(home string) []string {
	names := []string{"Desktop", "Downloads", "Documents", "Pictures", "Music", "Movies", "Videos", "Public", "Templates", "OneDrive", "Dropbox"}
	b, _ := os.ReadFile(filepath.Join(home, ".config", "user-dirs.dirs"))
	for _, m := range userDirRE.FindAllSubmatch(b, -1) {
		names = append(names, strings.TrimSuffix(string(m[1]), "/"))
	}
	for i, n := range names {
		names[i] = filepath.Join(home, n)
	}
	return names
}
