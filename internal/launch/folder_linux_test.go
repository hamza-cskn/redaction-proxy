package launch

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// A bind mount gives a directory a second path, with no link on the way to
// it: the home, a state directory and what holds one are told by it too, as
// the workspace, below it, and given to -mount. The mounts are made in a
// namespace of the test's own, which goes with its process.
func TestFolderBehindABindMount(t *testing.T) {
	const inside = "REDACTPROXY_TEST_BIND"
	if os.Getenv(inside) == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestFolderBehindABindMount$", "-test.v")
		cmd.Env = append(os.Environ(), inside+"=1")
		cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNS}
		if uid := os.Getuid(); uid != 0 {
			cmd.SysProcAttr.Cloneflags |= syscall.CLONE_NEWUSER
			cmd.SysProcAttr.UidMappings = []syscall.SysProcIDMap{{ContainerID: 0, HostID: uid, Size: 1}}
			cmd.SysProcAttr.GidMappings = []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}}
		}
		out, err := cmd.CombinedOutput()
		if out := string(out); err != nil && !strings.Contains(out, "--- FAIL") || strings.Contains(out, "--- SKIP") {
			t.Skipf("no mount namespace here: %v\n%s", err, out)
		} else if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	base, home := folders(t)
	if err := syscall.Mount("", "/", "", syscall.MS_REC|syscall.MS_PRIVATE, ""); err != nil {
		t.Skip(err)
	}
	for path, of := range map[string]string{
		"disk": home, "work2": home + "/work", "proj/vendor/x": home + "/empty", "state": home + "/.redactproxy/rp-old-1a2b3c", "code": home + "/work/proj",
	} {
		p := filepath.Join(base, path)
		for _, d := range []string{p, of} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := syscall.Mount(of, p, "", syscall.MS_BIND, ""); err != nil {
			t.Skip(err)
		}
		t.Cleanup(func() { syscall.Unmount(p, syscall.MNT_DETACH) }) // before the directory goes
	}
	for name, c := range map[string]struct{ ws, state, want string }{
		"the home":                 {ws: "disk", want: "is your home folder"},
		"below the home":           {ws: "disk/work", state: home + "/work/keep", want: "keeps its keys"},
		"a state directory":        {ws: "state", want: "belongs to redactproxy itself"},
		"holds the new state":      {ws: "work2", state: home + "/work/keep", want: "keeps its keys"},
		"in the new state":         {ws: "work2/proj", state: home + "/work", want: "keeps its keys"},
		"the new state is below":   {ws: "proj", state: home + "/empty", want: "is redactproxy's own folder"},
		"the project, from beside": {ws: "code"},
	} {
		_, docker, err := tryLaunch(t, home, Config{Workspace: filepath.Join(base, c.ws), StateDir: c.state}, nil)
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want) || len(docker.cmds) > 0) {
			t.Errorf("%s: %v, ran %v", name, err, docker.cmds)
		}
	}
	for host, want := range map[string]string{"disk": "home directory", "state": "state directory", "code": "overlaps the workspace"} {
		_, _, err := tryLaunch(t, home, Config{Workspace: home + "/work/proj", Mounts: map[string]string{"/mnt/x": filepath.Join(base, host)}}, nil)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("-mount %s: %v", host, err)
		}
	}
}
