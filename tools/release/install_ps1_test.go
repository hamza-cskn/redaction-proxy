//go:build unix

package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"
)

// windows is an invented one for install.ps1: a wsl.exe that answers what
// the test says, and runs here what it is told to run in Linux.
type windows struct {
	*computer
	pwsh    string
	answers map[string]answer // by wsl.exe's first argument
	docker  string            // what docker does in Linux, as a script
	socket  bool              // Docker's socket is there
	desktop string            // docker.exe, as a script; "" for none
	text    string            // install.ps1
}

type answer struct {
	text string
	fail bool
}

const twoLinuxes = "  NAME              STATE           VERSION\r\n* Ubuntu-24.04      Running         2\r\n  docker-desktop    Running         2\r\n"

func newWindows(t *testing.T, dist string) *windows {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("no PowerShell")
	}
	return &windows{
		computer: newComputer(t, dist), pwsh: pwsh, text: read(t, dist+"/install.ps1"),
		answers: map[string]answer{"--version": {text: "WSL version: 2.6.1.0\r\nKernel version: 6.6.87.2-1\r\n"}, "--status": {}, "--list": {text: twoLinuxes}},
		docker:  "echo 28.0.1", socket: true,
	}
}

// run starts install.ps1 as a file, or as "irm | iex" does, and returns what
// it said and whether it called itself done.
func (w *windows) run(from string, pasted bool) (string, bool) {
	w.t.Helper()
	// Ubuntu's own start-up file, and the invented programs before all.
	profile := "if [ -d \"$HOME/.local/bin\" ] ; then PATH=\"$HOME/.local/bin:$PATH\"; fi\nPATH=\"" + w.tools + ":$PATH\"\n"
	if err := os.WriteFile(w.home+"/.profile", []byte(profile), 0o644); err != nil {
		w.t.Fatal(err)
	}
	w.tool("docker", w.docker)
	is := "exit 1"
	if w.socket {
		is = `[ "$*" = "-S /var/run/docker.sock" ]`
	}
	w.tool("test", is)
	outside := w.t.TempDir()
	script := "#!/bin/sh\ncase $1 in\n"
	for arg, a := range w.answers {
		name := filepath.Join(outside, "answer"+arg)
		if err := os.WriteFile(name, []byte(a.text), 0o644); err != nil {
			w.t.Fatal(err)
		}
		code := " exit 0"
		if a.fail {
			code = " exit 1"
		}
		script += arg + ") cat '" + name + "';" + code + " ;;\n"
	}
	script += "--cd) cd \"$2\" || exit 1; shift 2 ;;\nesac\n[ \"$1\" = --exec ] || exit 2\nshift\nexport HOME='" + w.home + "' PATH='" + w.path + "' TMPDIR='" + w.tmp + "'\nexec \"$@\"\n"
	programs := map[string]string{"wsl.exe": script}
	if w.answers == nil {
		delete(programs, "wsl.exe")
	}
	if w.desktop != "" {
		programs["docker.exe"] = "#!/bin/sh\n" + w.desktop + "\n"
	}
	for name, s := range programs {
		if err := os.WriteFile(filepath.Join(outside, name), []byte(s), 0o755); err != nil {
			w.t.Fatal(err)
		}
	}
	file := outside + "/install.ps1"
	if err := os.WriteFile(file, []byte(w.text), 0o644); err != nil {
		w.t.Fatal(err)
	}
	temp := w.t.TempDir()
	args := []string{"-NoLogo", "-NoProfile", "-File", file}
	if pasted {
		args = []string{"-NoLogo", "-NoProfile", "-Command", "Get-Content -Raw '" + file + "' | Invoke-Expression; 'the window is still open'"}
	}
	cmd := exec.Command(w.pwsh, args...)
	cmd.Env = []string{"HOME=" + w.t.TempDir(), "PATH=" + outside + ":/usr/bin:/bin", "TMPDIR=" + temp, "REDACTPROXY_FROM=" + from, "POWERSHELL_TELEMETRY_OPTOUT=1", "NO_COLOR=1", "TERM=dumb"}
	b, err := cmd.CombinedOutput()
	if left, _ := filepath.Glob(temp + "/redactproxy-*"); left != nil {
		w.t.Errorf("left behind: %v", left)
	}
	return string(b), err == nil
}

func (w *windows) wants(from string, done bool, says ...string) string {
	w.t.Helper()
	out, ok := w.run(from, false)
	if ok != done {
		w.t.Errorf("done=%v, want %v:\n%s", ok, done, out)
	}
	for _, s := range says {
		if !strings.Contains(out, s) {
			w.t.Errorf("it doesn't say %q:\n%s", s, out)
		}
	}
	version := "v1.2.3"
	if !done {
		version = ""
	}
	w.has(w.home+"/.local/bin", version)
	return out
}

func TestWindowsInstall(t *testing.T) {
	dist := invented(t, "v1.2.3", "")
	s := serve(t, dist)
	w := newWindows(t, dist)
	out := w.wants(s.URL, true, "redactproxy v1.2.3 is installed in Ubuntu-24.04.", "open Ubuntu-24.04 from the Start menu", "redactproxy launch")
	for _, no := range []string{"One thing is left", "export PATH", "One line is left"} {
		if strings.Contains(out, no) {
			t.Errorf("it says %q:\n%s", no, out)
		}
	}

	// On an ARM computer, in Turkish, from a WSL that writes UTF-16.
	w = newWindows(t, dist)
	w.uname("Linux", "aarch64")
	wide := func(s string) string {
		var b strings.Builder
		for _, u := range utf16.Encode([]rune(s)) {
			b.Write([]byte{byte(u), byte(u >> 8)})
		}
		return b.String()
	}
	w.answers["--version"] = answer{text: wide("WSL sürümü: 2.3.26.0\r\nÇekirdek sürümü: 5.15.167.4-1\r\n")}
	w.answers["--list"] = answer{text: wide("  AD        DURUM           SÜRÜM\r\n* Ubuntu    Çalışıyor       2\r\n")}
	w.wants(s.URL, true, "is installed in Ubuntu.")
	if b := read(t, w.home+"/.local/bin/redactproxy"); !strings.HasSuffix(b, "# linux/arm64\n") {
		t.Error(b)
	}

	// Another Linux, whose terminal doesn't look into ~/.local/bin.
	w = newWindows(t, dist)
	w.answers["--list"] = answer{text: "  NAME    STATE    VERSION\r\n* Arch    Running    2\r\n"}
	w.home += "/x"
	os.Mkdir(w.home, 0o755)
	w.tool("sh", `[ "$2" = 'command -v redactproxy' ] && exit 1; exec /bin/sh "$@"`)
	w.wants(s.URL, true, "is installed in Arch.", "export PATH=~/.local/bin:$PATH")
}

// What is missing is said in a sentence with what to do about it. Without a
// Linux nothing is installed; without Docker it is, since "redactproxy
// doctor" goes on from there.
func TestWindowsSaysWhatIsMissing(t *testing.T) {
	dist := invented(t, "v1.2.3", "")
	s := serve(t, dist)
	no := answer{text: "The Windows Subsystem for Linux is not installed. You can install by running 'wsl.exe --install'.\r\n", fail: true}
	list := func(l string) func(w *windows) {
		return func(w *windows) { w.answers["--list"] = answer{text: l, fail: !strings.Contains(l, "*")} }
	}
	for name, x := range map[string]struct {
		is        func(w *windows)
		installed bool
		says      []string
	}{
		"no WSL":                     {func(w *windows) { w.answers["--version"], w.answers["--status"] = no, no }, false, []string{"no Linux in it yet", "as administrator", "\n  wsl --install\n"}},
		"a WSL without a version":    {func(w *windows) { w.answers["--version"] = no }, false, []string{"too old", "wsl --update"}},
		"an old WSL":                 {func(w *windows) { w.answers["--version"] = answer{text: "WSL version: 2.0.14.0\r\n"} }, false, []string{"too old", "wsl --update"}},
		"no Linux in WSL":            {list("Windows Subsystem for Linux has no installed distributions.\r\n"), false, []string{"no Linux of yours", "wsl --install -d Ubuntu"}},
		"only Docker's own":          {list("  NAME    STATE    VERSION\r\n* docker-desktop    Running    2\r\n"), false, []string{"no Linux of yours"}},
		"WSL 1":                      {list("  NAME    STATE    VERSION\r\n* Ubuntu 22.04 LTS    Stopped    1\r\n"), false, []string{`wsl --set-version "Ubuntu 22.04 LTS" 2`}},
		"macOS or Linux":             {func(w *windows) { w.answers = nil }, false, []string{"this is the installer for Windows", "/install.sh | sh"}},
		"no Docker Desktop":          {func(w *windows) { w.docker = "exit 1" }, true, []string{"One thing is left", "Docker Desktop is missing", "https://www.docker.com/products/docker-desktop/"}},
		"Docker Desktop not running": {func(w *windows) { w.docker, w.desktop = "exit 1", "exit 1" }, true, []string{"One thing is left", "Docker Desktop isn't running"}},
		"not switched on for it":     {func(w *windows) { w.docker, w.desktop = "exit 1", "exit 0" }, true, []string{"WSL integration, switch on Ubuntu-24.04"}},
		"Docker's other engine":      {func(w *windows) { w.socket = false }, true, []string{"can't see the files in Ubuntu-24.04", "WSL 2 as the engine"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWindows(t, dist)
			x.is(w)
			if !x.installed {
				x.says = append(x.says, "Not installed")
			}
			w.wants(s.URL, x.installed, x.says...)
		})
	}
}

func TestWindowsInstallFails(t *testing.T) {
	dist := invented(t, "v1.2.3", "")
	other := func(which string) func(http.ResponseWriter, string, []byte) []byte {
		return func(_ http.ResponseWriter, name string, b []byte) []byte {
			if name == which {
				return append(b[:len(b):len(b)], '\n')
			}
			return b
		}
	}
	s := serve(t, dist)
	s.change = other("install.sh")
	newWindows(t, dist).wants(s.URL, false, "Not installed: what came is not the file this release was made with")
	s.change = other("redactproxy-linux-amd64.tar.gz")
	newWindows(t, dist).wants(s.URL, false, "Not installed: Ubuntu-24.04 says:", "what came is not the file this release was made with")
	closed := httptest.NewServer(nil)
	closed.Close()
	newWindows(t, dist).wants(closed.URL, false, "Not installed: the download failed", "on the internet?")
	w := newWindows(t, dist)
	w.text = installPs1
	w.wants(s.URL, false, "names no release", "releases/latest/download/install.ps1 | iex")

	// Pasted into a window it leaves the window open, whatever happened.
	if out, _ := newWindows(t, dist).run(closed.URL, true); !strings.Contains(out, "the download failed") || !strings.Contains(out, "the window is still open") {
		t.Error(out)
	}
	s.change = nil
	if out, _ := newWindows(t, dist).run(s.URL, true); !strings.Contains(out, "is installed in") || !strings.Contains(out, "the window is still open") {
		t.Error(out)
	}
}
