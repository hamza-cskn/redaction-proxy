//go:build unix

package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// site serves a release's files and notes which were asked for.
type site struct {
	*httptest.Server
	mu    sync.Mutex
	asked []string
	// change alters what is sent, or sends something else itself.
	change func(w http.ResponseWriter, name string, b []byte) []byte
}

func serve(t *testing.T, dist string) *site {
	s := &site{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := filepath.Base(r.URL.Path)
		s.mu.Lock()
		s.asked = append(s.asked, name)
		s.mu.Unlock()
		b, err := os.ReadFile(filepath.Join(dist, name))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		if s.change != nil {
			if b = s.change(w, name, b); b == nil {
				return
			}
		}
		w.Write(b)
	}))
	t.Cleanup(s.Close)
	return s
}

// computer is an invented one: its home, what its terminal looks into, and
// what uname says of it.
type computer struct {
	t     *testing.T
	home  string
	tools string // comes first in PATH: stand-ins for the system's programs
	tmp   string
	path  string
	env   []string
	// stdin has the script, as from "curl ... | sh".
	script string
}

func newComputer(t *testing.T, dist string) *computer {
	base := t.TempDir()
	c := &computer{t: t, home: base + "/home", tools: base + "/tools", tmp: base + "/tmp", script: read(t, dist+"/install.sh")}
	for _, d := range []string{c.home, c.tools, c.tmp} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	c.path = c.tools + ":/usr/bin:/bin"
	c.uname("Linux", "x86_64")
	return c
}

func (c *computer) tool(name, script string) {
	c.t.Helper()
	// A link here leads to the system's own program: it goes, that one stays.
	os.Remove(filepath.Join(c.tools, name))
	if err := os.WriteFile(filepath.Join(c.tools, name), []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
		c.t.Fatal(err)
	}
}

func (c *computer) uname(system, machine string) {
	c.tool("uname", `case $1 in -s) echo `+system+` ;; -m) echo `+machine+` ;; esac`)
}

// install runs install.sh against from, and returns what it said and
// whether it called itself done. It leaves no temporary file behind.
func (c *computer) install(from string) (string, bool) {
	c.t.Helper()
	cmd := exec.Command("/bin/sh")
	cmd.Stdin = strings.NewReader(c.script)
	cmd.Dir = c.home
	cmd.Env = append([]string{"HOME=" + c.home, "PATH=" + c.path, "TMPDIR=" + c.tmp, "SHELL=/bin/bash", "REDACTPROXY_FROM=" + from}, c.env...)
	b, err := cmd.CombinedOutput()
	if left, _ := os.ReadDir(c.tmp); len(left) > 0 {
		c.t.Errorf("left behind: %v", left)
	}
	filepath.WalkDir(c.home, func(p string, d os.DirEntry, _ error) error {
		if strings.HasPrefix(filepath.Base(p), ".redactproxy.") {
			c.t.Errorf("left behind: %s", p)
		}
		return nil
	})
	return string(b), err == nil
}

func (c *computer) wants(from string, done bool, says ...string) string {
	c.t.Helper()
	out, ok := c.install(from)
	if ok != done {
		c.t.Errorf("done=%v, want %v:\n%s", ok, done, out)
	}
	for _, s := range says {
		if !strings.Contains(out, s) {
			c.t.Errorf("it doesn't say %q:\n%s", s, out)
		}
	}
	return out
}

// has checks which release lies in dir: "" for none.
func (c *computer) has(dir, version string) {
	c.t.Helper()
	b, _ := exec.Command(dir+"/redactproxy", "version").Output()
	if got := strings.TrimSpace(strings.TrimPrefix(string(b), "redactproxy ")); got != version {
		c.t.Errorf("%s has %q, want %q", dir, got, version)
	}
}

func TestInstall(t *testing.T) {
	dist := invented(t, "v1.2.3", "")
	s := serve(t, dist)
	c := newComputer(t, dist)
	out := c.wants(s.URL, true, "redactproxy v1.2.3 is installed: "+c.home+"/.local/bin/redactproxy", "One line is left", "needs on this computer:\n\ndocker     ok\n\nThen, in your project's folder:\n\n  redactproxy\n")
	if strings.Contains(out, "fix:") || strings.Contains(out, "C:") {
		t.Error(out)
	}
	c.has(c.home+"/.local/bin", "v1.2.3")
	if fi, err := os.Stat(c.home + "/.local/bin/redactproxy"); err != nil || fi.Mode().Perm() != 0o755 {
		t.Errorf("%v %v", fi, err)
	}

	// The line it leaves works as it stands, now and in the next terminal.
	_, rest, _ := strings.Cut(out, "Paste this:\n\n  ")
	line, _, _ := strings.Cut(rest, "\n")
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	for _, script := range []string{line + "\nredactproxy version", ". ~/.bashrc; redactproxy version"} {
		cmd := exec.Command(bash, "-c", script)
		cmd.Env = []string{"HOME=" + c.home, "PATH=/usr/bin:/bin"}
		if b, err := cmd.CombinedOutput(); err != nil || !strings.HasPrefix(string(b), "redactproxy v1.2.3") {
			t.Errorf("%s: %v\n%s", script, err, b)
		}
	}
}

// Each shell is told in its own words, and in its own start-up file.
func TestInstallPathLine(t *testing.T) {
	dist := invented(t, "v1.2.3", "")
	for _, x := range []struct{ system, shell, want string }{
		{"Linux", "/bin/bash", `echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.bashrc; export PATH="$HOME/.local/bin:$PATH"`},
		{"Darwin", "/bin/bash", `>> ~/.bash_profile; export`},
		{"Darwin", "/bin/zsh", `>> ~/.zshrc; export PATH="$HOME/.local/bin:$PATH"`},
		{"Linux", "/usr/bin/fish", `fish_add_path "$HOME/.local/bin"`},
		{"Linux", "", "export PATH=\"$HOME/.local/bin:$PATH\"\n\n(for this terminal only"},
	} {
		c := newComputer(t, dist)
		c.uname(x.system, "arm64")
		c.env = []string{"SHELL=" + x.shell}
		c.wants(dist, true, x.want)
		// Nobody was there to ask, so nothing was written.
		for _, name := range []string{".bashrc", ".bash_profile", ".zshrc", ".config", ".profile"} {
			if _, err := os.Lstat(c.home + "/" + name); err == nil {
				t.Errorf("%+v: it made %s", x, name)
			}
		}
	}

	// A Mac's bash reads the first of its three files only: a new one before
	// the user's own would hide that.
	c := newComputer(t, dist)
	c.uname("Darwin", "arm64")
	os.WriteFile(c.home+"/.profile", []byte("# mine\n"), 0o644)
	c.wants(dist, true, `>> ~/.profile; export`)
}

// What else the computer needs is the program's to say; the installer hands
// it on, and is done all the same.
func TestInstallSaysWhatIsMissing(t *testing.T) {
	dist := invented(t, "v1.2.3", `#!/bin/sh
case $* in
version) echo redactproxy v1.2.3 ;;
"doctor -computer") echo "docker     Docker is not installed"; echo "           fix: get it"; echo "redactproxy: one thing to fix" >&2; exit 1 ;;
esac
`)
	c := newComputer(t, dist)
	missing := "docker     Docker is not installed\n           fix: get it\nredactproxy: one thing to fix\n\nDo what stands after \"fix:\". Then, in your project's folder:\n\n  redactproxy\n"
	c.wants(dist, true, "is installed: ", missing)
	c.wants(dist, true, "is installed already: ", missing)
}

// In WSL it says where a project belongs, as the README does.
func TestInstallInWSL(t *testing.T) {
	dist := invented(t, "v1.2.3", "")
	c := newComputer(t, dist)
	c.tool("uname", `case $1 in -s) echo Linux ;; -m) echo x86_64 ;; -r) echo 6.6.87.2-microsoft-standard-WSL2 ;; esac`)
	c.wants(dist, true, "Linux's own folders", "up to ten seconds late", "every file as changed")
}

// It goes where the terminal looks already, if that is the user's to write;
// then no line is left.
func TestInstallWhereTheTerminalLooks(t *testing.T) {
	dist := invented(t, "v1.2.3", "")
	c := newComputer(t, dist)
	if err := os.Mkdir(c.home+"/bin", 0o755); err != nil {
		t.Fatal(err)
	}
	c.path += ":" + c.home + "/bin"
	if out := c.wants(dist, true, c.home+"/bin/redactproxy"); strings.Contains(out, "One line is left") {
		t.Error(out)
	}
	c.has(c.home+"/bin", "v1.2.3")

	c = newComputer(t, dist)
	c.env = []string{"REDACTPROXY_INSTALL_DIR=" + c.home + "/my programs/"}
	c.wants(dist, true, `export PATH="$HOME/my programs:$PATH"`)
	c.has(c.home+"/my programs", "v1.2.3")
}

func TestInstallTellsOfAnotherOne(t *testing.T) {
	dist := invented(t, "v1.2.3", "")
	c := newComputer(t, dist)
	c.tool("redactproxy", "echo redactproxy v1.0.0")
	c.path += ":" + c.home + "/.local/bin"
	c.wants(dist, true, "Careful", c.tools+"/redactproxy")
}

func TestInstallEachSystem(t *testing.T) {
	dist := invented(t, "v1.2.3", "")
	s := serve(t, dist)
	for _, x := range []struct{ system, machine, translated, want string }{
		{"Linux", "x86_64", "", "linux/amd64"},
		{"Linux", "aarch64", "", "linux/arm64"},
		{"Darwin", "arm64", "0", "darwin/arm64"},
		{"Darwin", "x86_64", "0", "darwin/amd64"},
		{"Darwin", "x86_64", "1", "darwin/arm64"}, // a terminal under Rosetta
	} {
		c := newComputer(t, dist)
		c.uname(x.system, x.machine)
		c.tool("sysctl", `[ "$*" = "-n sysctl.proc_translated" ] && echo "`+x.translated+`"`)
		c.wants(s.URL, true)
		if b := read(t, c.home+"/.local/bin/redactproxy"); !strings.HasSuffix(b, "# "+x.want+"\n") {
			t.Errorf("%+v got %s", x, b)
		}
	}
	for _, x := range []struct{ system, machine, says string }{
		{"Linux", "riscv64", "processor (riscv64)"},
		{"Linux", "armv7l", "processor (armv7l)"},
		{"Linux", "i686", "processor (i686)"},
		{"FreeBSD", "amd64", "no redactproxy for FreeBSD"},
		{"MINGW64_NT-10.0-22631", "x86_64", "install.ps1 | iex"},
	} {
		c := newComputer(t, dist)
		c.uname(x.system, x.machine)
		s.asked = nil
		c.wants(s.URL, false, "Not installed", x.says)
		c.has(c.home+"/.local/bin", "")
		if s.asked != nil {
			t.Errorf("%+v: downloaded %v", x, s.asked)
		}
	}
}

// Whatever goes wrong, the program that was there stays and works.
func TestInstallFails(t *testing.T) {
	old, dist := invented(t, "v1.2.2", ""), invented(t, "v1.2.3", "")
	closed := httptest.NewServer(nil)
	closed.Close()
	for name, x := range map[string]struct {
		from   func(t *testing.T) string
		change func(w http.ResponseWriter, name string, b []byte) []byte
		says   string
	}{
		"another file": {change: func(_ http.ResponseWriter, _ string, b []byte) []byte {
			return append(bytes.Clone(b), 0)
		}, says: "not the file this release was made with"},
		"the archive of another release": {from: func(*testing.T) string { return old }, says: "not the file this release was made with"},
		"cut off": {change: func(w http.ResponseWriter, _ string, b []byte) []byte {
			w.Header().Set("Content-Length", "100000")
			return b
		}, says: "the download failed"},
		"no such file": {change: func(w http.ResponseWriter, _ string, _ []byte) []byte {
			w.WriteHeader(http.StatusNotFound)
			return nil
		}, says: "the download failed"},
		"no network":      {from: func(*testing.T) string { return closed.URL }, says: "Is this computer on the internet?"},
		"an empty folder": {from: func(t *testing.T) string { return t.TempDir() }, says: "redactproxy-linux-amd64.tar.gz isn't in"},
		"a program that doesn't start": {from: func(t *testing.T) string {
			return invented(t, "v1.2.3", "#!/bin/sh\necho no such library >&2; exit 1\n")
		}, says: "doesn't start"},
	} {
		t.Run(name, func(t *testing.T) {
			s := serve(t, dist)
			s.change = x.change
			from := s.URL
			if x.from != nil {
				from = x.from(t)
			}
			for _, had := range []string{"", "v1.2.2"} {
				c := newComputer(t, dist)
				if name == "a program that doesn't start" {
					c.script = read(t, from+"/install.sh")
				}
				if had != "" {
					c.script, c.env = read(t, old+"/install.sh"), nil
					c.wants(old, true)
					c.script = newComputer(t, dist).script
					if name == "a program that doesn't start" {
						c.script = read(t, from+"/install.sh")
					}
				}
				out := c.wants(from, false, "Not installed", x.says)
				if strings.Contains(out, "is installed") {
					t.Error(out)
				}
				c.has(c.home+"/.local/bin", had)
			}
		})
	}
}

func TestInstallNotAllowedToWrite(t *testing.T) {
	dist := invented(t, "v1.2.3", "")
	s := serve(t, dist)
	c := newComputer(t, dist)
	// Below a file nobody makes a folder, not even root.
	if err := os.WriteFile(c.home+"/.local", nil, 0o644); err != nil {
		t.Fatal(err)
	}
	c.wants(s.URL, false, "you may not write into "+c.home+"/.local/bin", "REDACTPROXY_INSTALL_DIR")
	if s.asked != nil {
		t.Error("it downloaded first")
	}
	if os.Getuid() == 0 {
		return // root may write where it says it may not
	}
	c = newComputer(t, dist)
	if err := os.MkdirAll(c.home+"/.local/bin", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(c.home+"/.local/bin", 0o555); err != nil {
		t.Fatal(err)
	}
	c.wants(s.URL, false, "you may not write into "+c.home+"/.local/bin")
	c.has(c.home+"/.local/bin", "")
}

func TestInstallAgain(t *testing.T) {
	old, dist := invented(t, "v1.2.2", ""), invented(t, "v1.2.3", "")
	s := serve(t, dist)
	c := newComputer(t, old)
	c.wants(old, true)
	c.script = read(t, dist+"/install.sh")
	c.wants(s.URL, true, "redactproxy is now v1.2.3 (it was v1.2.2)")
	c.has(c.home+"/.local/bin", "v1.2.3")
	s.asked = nil
	c.wants(s.URL, true, "redactproxy v1.2.3 is installed already", "\n  redactproxy\n")
	if s.asked != nil {
		t.Error("it downloaded what was there")
	}

	// A link to a build of the user's own is replaced, not what it leads to.
	mine := c.home + "/checkout"
	if err := os.WriteFile(mine, []byte("#!/bin/sh\necho redactproxy devel\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	os.Remove(c.home + "/.local/bin/redactproxy")
	if err := os.Symlink(mine, c.home+"/.local/bin/redactproxy"); err != nil {
		t.Fatal(err)
	}
	c.wants(s.URL, true, "(it was devel)")
	c.has(c.home+"/.local/bin", "v1.2.3")
	if !strings.Contains(read(t, mine), "devel") {
		t.Error("the user's own build was written over")
	}
}

// Without curl it takes wget, and says what to do where neither is.
func TestInstallWithoutCurl(t *testing.T) {
	dist := invented(t, "v1.2.3", "")
	s := serve(t, dist)
	t.Setenv("PATH", "/usr/bin:/bin") // the system's own programs, not a developer's
	for _, with := range []string{"wget", "", "apt-get"} {
		c := newComputer(t, dist)
		c.path = c.tools
		for _, name := range []string{"sh", "tar", "gzip", "sha256sum", "shasum", "perl", "mktemp", "rm", "mkdir", "chmod", "cp", "mv", "sed", "grep", with} {
			if with != "wget" && name == "gzip" || name == "apt-get" {
				continue // more than one thing is missing; apt-get is a stand-in
			}
			if p, err := exec.LookPath(name); err == nil && name != "" {
				if err := os.Symlink(p, filepath.Join(c.tools, name)); err != nil {
					t.Fatal(err)
				}
			} else if name == "wget" {
				t.Skip("no wget")
			}
		}
		switch with {
		case "":
			c.wants(s.URL, false, "this computer lacks curl or wget, gzip.", "with this system's package manager")
			continue
		case "apt-get":
			c.tool("apt-get", "exit 1")
			c.wants(s.URL, false, "this computer lacks curl or wget, gzip.", "\n  sudo apt-get install curl gzip\n")
			continue
		}
		c.wants(s.URL, true, "is installed")
		c.has(c.home+"/.local/bin", "v1.2.3")
	}
}

// A script that arrives in part does nothing: "curl | sh" runs what came.
func TestInstallCutOff(t *testing.T) {
	dist := invented(t, "v1.2.3", "")
	s := serve(t, dist)
	c := newComputer(t, dist)
	lines := strings.SplitAfter(c.script, "\n")
	whole := len(lines) - 1 // after the last line break is nothing
	for n := range whole {
		c.script = strings.Join(lines[:n], "")
		if out, _ := c.install(s.URL); s.asked != nil || strings.Contains(out, "installed") {
			t.Fatalf("the first %d lines ran:\n%s", n, out)
		}
	}
	if left, _ := os.ReadDir(c.home); len(left) > 0 {
		t.Errorf("made %v", left)
	}
}

// The repository's own copy belongs to no release: it has no checksums to
// go by.
func TestInstallNeedsARelease(t *testing.T) {
	c := newComputer(t, invented(t, "v1.2.3", ""))
	c.script = installSh
	c.wants("/", false, "names no release", "releases/latest/download/install.sh | sh")
}
