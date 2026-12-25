package launch

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/statedir"
)

var (
	ubuntu = Machine{OS: "linux", Distro: "ubuntu", Name: "Ubuntu 24.04.3 LTS"}
	mac    = Machine{OS: "darwin", Desktop: true}
	wsl    = Machine{OS: "linux", WSL: "Ubuntu-24.04"}
)

// What Docker says when it can't, each as it was printed: one cause and one
// thing to do on this computer.
func TestTroubles(t *testing.T) {
	for said, want := range map[string]struct {
		on         Machine
		cause, fix string
	}{
		"null\npermission denied while trying to connect to the docker API at unix:///var/run/docker.sock":                                                                                                                                        {ubuntu, "your user may not use Docker", `sudo usermod -aG docker "$USER"`},
		"permission denied while trying to connect to the Docker daemon socket at unix:///var/run/docker.sock: Get \"http://%2Fvar%2Frun%2Fdocker.sock/v1.47/version\": dial":                                                                     {wsl, "your user may not use Docker", "all that root can"},
		"null\nfailed to connect to the docker API at unix:///var/run/docker.sock; check if the path is correct and if the daemon is running: dial unix":                                                                                          {ubuntu, "Docker is not running", "sudo systemctl start docker"},
		"Cannot connect to the Docker daemon at unix:///Users/me/.docker/run/docker.sock. Is the docker daemon running?":                                                                                                                          {mac, "Docker is not running", "open -a Docker"},
		"Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?":                                                                                                                                       {wsl, "Docker is not running", "from the Windows start menu"},
		"\nThe command 'docker' could not be found in this WSL 2 distro.\nWe recommend to activate the WSL integration in Docker Desktop settings.":                                                                                               {wsl, "not switched on for this Linux (Ubuntu-24.04)", "WSL integration, switch on Ubuntu-24.04"},
		" Network rp-x_sandbox  Creating\n Network rp-x_sandbox  Error\nfailed to create network rp-x_sandbox: Error response from daemon: operation not supported":                                                                               {ubuntu, "can't make the sandbox's network", "sudo modprobe -a macvlan dummy"},
		"Error response from daemon: operation not supported\n":                                                                                                                                                                                   {ubuntu, "can't make the sandbox's network", "linux-modules-extra"},
		"Error response from daemon: failed to set up container networking: driver failed programming external connectivity on endpoint x (32ab): failed to bind host port 127.0.0.1:7177/tcp: address already in use\n\nRun 'docker run --help'": {ubuntu, "port 7177 was taken", "next free port"},
		"Error response from daemon: driver failed programming external connectivity on endpoint x: Bind for 127.0.0.1:7100 failed: port is already allocated":                                                                                    {ubuntu, "port 7100 was taken", "next free port"},
		"Error response from daemon: ports are not available: exposing port TCP 127.0.0.1:7100 -> 127.0.0.1:0: listen tcp 127.0.0.1:7100: bind: address already in use":                                                                           {mac, "port 7100 was taken", "next free port"},
		"Error response from daemon: Mounts denied: \nThe path /opt/shop is not shared from the host and is not known to Docker.":                                                                                                                 {mac, "may not read this project's folder", "File sharing"},
		`Error response from daemon: invalid mount config for type "bind": bind source path does not exist: /opt/shop`:                                                                                                                            {mac, "may not read this project's folder", "File sharing"},
		`Error response from daemon: invalid mount config for type "bind": bind source path does not exist: /host_mnt/Users/me/a/p`:                                                                                                               {mac, "doesn't see this project's folder", "restart Docker Desktop"},
		"Error response from daemon: error while creating mount source path '/host_mnt/Users/me/a/p': mkdir /host_mnt/Users/me/a/p: no such file or directory":                                                                                    {mac, "doesn't see this project's folder", "restart Docker Desktop"},
		"failed to register layer: write /usr/lib/x: no space left on device":                                                                                                                                                                     {ubuntu, "the disk is full", "docker system df"},
		"failed to create network rp-x_default: Error response from daemon: all predefined address pools have been fully subnetted":                                                                                                               {ubuntu, "no addresses left", "docker network prune"},
		"Error response from daemon: No such image: redactproxy-proxy:latest":                                                                                                                                                                     {ubuntu, "image redactproxy-proxy:latest is gone", "built again"},
	} {
		got := want.on.explain(said)
		if got == nil || !strings.Contains(got.Cause, want.cause) || !strings.Contains(got.Fix, want.fix) || strings.ContainsAny(got.Cause+got.Fix, "\n$") && !strings.Contains(got.Fix, `"$USER"`) && !strings.Contains(got.Fix, "$(uname") {
			t.Errorf("%s\n  %+v, want %q and %q", said, got, want.cause, want.fix)
		}
	}
	for _, said := range []string{"", "Error response from daemon: Conflict. The container name \"/x\" is already in use by container", "mkdir /x: operation not permitted"} {
		if got := ubuntu.explain(said); got != nil {
			t.Errorf("%q: %+v", said, got)
		}
	}
}

// brokenAt is a Docker that works up to a command with word in it.
func brokenAt(word, out string, log string) (*fakeDocker, Runner) {
	d := &fakeDocker{}
	return d, func(ctx context.Context, in io.Reader, env []string, name string, args ...string) ([]byte, error) {
		b, err := d.run(ctx, in, env, name, args...)
		switch {
		case slices.Contains(args, "logs"):
			return []byte(log), nil
		case slices.Contains(args, word):
			return []byte(out), errors.New("exit status 1")
		}
		return b, err
	}
}

// A launch that fails says one cause and one remedy, never what Compose
// printed or a line of the log: those are in a file it names. Nothing is
// left of it, the volumes neither, unless they were there before.
func TestFailedLaunchInPlainWords(t *testing.T) {
	const dump = " Network rp-x_default  Created\n Volume rp-x_home  Created\n Container rp-x-proxy-1  Started\n"
	for name, c := range map[string]struct {
		at, out, log string
		want         string
	}{
		"the network": {"up", dump + "failed to create network rp-x_sandbox: Error response from daemon: operation not supported", "",
			"Docker can't make the sandbox's network here (macvlan on a dummy interface)\n  fix: sudo modprobe"},
		"the proxy": {"up", dump + "dependency failed to start: container rp-x-proxy-1 exited (1)",
			"proxy-1  | {\"time\":\"2026-12-22T21:50:00Z\",\"level\":\"INFO\",\"msg\":\"starting\"}\nproxy-1  | {\"time\":\"2026-12-22T21:50:01Z\",\"level\":\"ERROR\",\"msg\":\"redactproxy failed\",\"err\":\"firewall: iptables-restore: exit status 3\"}\n",
			"the proxy stopped: firewall: iptables-restore: exit status 3\n  fix: start it once more"},
		"the proxy, by its last words": {"up", dump + "dependency failed to start: container rp-x-proxy-1 is unhealthy", "proxy-1  | exec /usr/local/bin/redactproxy: exec format error\n\n",
			"the proxy stopped: exec /usr/local/bin/redactproxy: exec format error\n"},
		"nobody knows": {"up", dump + "no such luck", "", "starting the containers failed: no such luck\n"},
		"the image": {"build", "#5 1.2 Could not resolve 'deb.debian.org'\nERROR: failed to solve: process \"/bin/sh -c apt-get update\" did not complete successfully: exit code: 100", "",
			"a part of the sandbox can't be downloaded from deb.debian.org: its name isn't found: no internet, or a filter on DNS\n  fix: check this computer's connection"},
	} {
		t.Run(name, func(t *testing.T) {
			state := filepath.Join(t.TempDir(), "state")
			docker, run := brokenAt(c.at, c.out, c.log)
			_, err := Launch(context.Background(), Config{Workspace: t.TempDir(), StateDir: state, ProxyImage: "proxy:t", SandboxBase: "base:t"},
				Deps{Run: run, Log: io.Discard, Getenv: func(string) string { return "" }, Keys: &memKeys{}, Machine: ubuntu})
			log := filepath.Join(state, logFile)
			if err == nil || !strings.HasPrefix(err.Error(), c.want) || !strings.HasSuffix(err.Error(), "\n  everything it said: "+log) ||
				strings.Contains(err.Error(), "Created") || strings.Contains(err.Error(), "{") {
				t.Fatalf("said:\n%v", err)
			}
			b, _ := os.ReadFile(log)
			if fi, err := os.Stat(log); err != nil || fi.Mode().Perm() != 0o600 || !strings.Contains(string(b), strings.TrimSpace(c.out)) || !strings.Contains(string(b), strings.TrimSpace(c.log)) {
				t.Errorf("%v, the log has:\n%s", err, b)
			}
			if down := slices.ContainsFunc(docker.cmds, func(s string) bool { return strings.HasSuffix(s, " down -t 5 -v") }); down != (c.at == "up") {
				t.Errorf("taken down with its volumes: %v\n%s", down, strings.Join(docker.cmds, "\n"))
			}
		})
	}
	// Volumes that were there have the agent's sessions.
	docker, broken := brokenAt("up", "no such luck", "")
	run := func(ctx context.Context, in io.Reader, env []string, name string, args ...string) ([]byte, error) {
		if slices.Contains(args, "volume") {
			return []byte("rp-x_home\nrp-x_projection\n"), nil
		}
		return broken(ctx, in, env, name, args...)
	}
	if _, err := Launch(context.Background(), Config{Workspace: t.TempDir(), StateDir: t.TempDir(), ProxyImage: "proxy:t", SandboxBase: "base:t"},
		Deps{Run: run, Log: io.Discard, Getenv: func(string) string { return "" }, Keys: &memKeys{}}); err == nil || slices.ContainsFunc(docker.cmds, func(s string) bool { return strings.Contains(s, " -v") }) {
		t.Errorf("%v\n%s", err, strings.Join(docker.cmds, "\n"))
	}
}

// Ctrl-C on the way says that it stopped and nothing is left, whatever was
// going on, and what to type when that isn't so.
func TestStoppedOnTheWay(t *testing.T) {
	for _, at := range []string{"build", "up", "routes", "selftest"} {
		for _, stuck := range []bool{false, true} {
			ctx, cancel := context.WithCancel(context.Background())
			docker := &fakeDocker{}
			run := func(c context.Context, in io.Reader, env []string, name string, args ...string) ([]byte, error) {
				b, err := docker.run(c, in, env, name, args...)
				if slices.Contains(args, at) {
					cancel()
					return []byte(" Network rp-x_sandbox  Creating"), errors.New("signal: killed")
				}
				if stuck && slices.Contains(args, "down") {
					return []byte("Cannot connect to the Docker daemon"), errors.New("exit status 1")
				}
				return b, err
			}
			_, err := Launch(ctx, Config{Workspace: t.TempDir(), StateDir: t.TempDir(), ProxyImage: "proxy:t", SandboxBase: "base:t"},
				Deps{Run: run, Log: io.Discard, Getenv: func(string) string { return "" }, Keys: &memKeys{}})
			left := stuck && at != "build"
			if !left && !errors.Is(err, ErrStopped) || left && (err == nil || !strings.Contains(err.Error(), "didn't take the containers down: Cannot connect") || !strings.Contains(err.Error(), "fix: redactproxy stop")) {
				t.Errorf("%s, stuck %v: %v", at, stuck, err)
			}
			cancel()
		}
	}
}

// A sandbox that runs already is said to, with both ways to stop it; a state
// locked with another key says what starts it over.
func TestLaunchOverAnother(t *testing.T) {
	_, home := folders(t)
	ws, state := home+"/work/proj", filepath.Join(home, "st")
	start := func(run Runner, keys Keystore) error {
		_, err := Launch(context.Background(), Config{Workspace: ws, StateDir: state, ProxyImage: "proxy:t", SandboxBase: "base:t"},
			Deps{Run: run, Log: io.Discard, Getenv: func(string) string { return "" }, Keys: keys})
		return err
	}
	docker := &fakeDocker{}
	if err := start(docker.run, &memKeys{}); err != nil {
		t.Fatal(err)
	}
	if err := start(docker.run, &memKeys{}); err == nil || !strings.HasPrefix(err.Error(), "what this project's sandbox has kept was locked with another key") || !strings.Contains(err.Error(), "fix: redactproxy reset") {
		t.Errorf("another key: %v", err)
	}
	running := func(ctx context.Context, in io.Reader, env []string, name string, args ...string) ([]byte, error) {
		if slices.Contains(args, "ps") {
			return []byte("0123456789ab\n"), nil
		}
		return docker.run(ctx, in, env, name, args...)
	}
	if err := start(running, &memKeys{}); err == nil || err.Error() != "the sandbox of "+ws+" is running already\n  fix: redactproxy tui opens OpenCode in it; Ctrl-C in its own window stops it, and so does: redactproxy stop" {
		t.Errorf("running: %v", err)
	}
	// So it is with another mode or policy: the one that runs isn't taken for the one asked for.
	for _, c := range []Config{{Paranoid: true}, {PolicyFile: "/other.json", Given: map[string]bool{"policy-file": true}}} {
		c.Workspace, c.StateDir = ws, t.TempDir()
		if _, err := Launch(context.Background(), c, Deps{Run: running, Log: io.Discard, Getenv: func(string) string { return "" }, Keys: &memKeys{}}); err == nil || !strings.Contains(err.Error(), "is running already") {
			t.Errorf("running, and %+v: %v", c, err)
		}
	}
}

// stop takes a sandbox down and leaves its state; it says when there is none.
func TestStop(t *testing.T) {
	for _, c := range []struct {
		ps, down string
		was      bool
		err      string
	}{
		{ps: "0123456789ab\n", was: true},
		{},
		{ps: "0123456789ab\n", down: "Error response from daemon: no luck", err: "stopping the sandbox failed: Error response from daemon: no luck"},
	} {
		var cmds []string
		run := func(_ context.Context, _ io.Reader, _ []string, name string, args ...string) ([]byte, error) {
			cmds = append(cmds, strings.Join(args, " "))
			if slices.Contains(args, "ps") {
				return []byte(c.ps), nil
			}
			if c.down != "" {
				return []byte(c.down), errors.New("exit status 1")
			}
			return nil, nil
		}
		was, err := Stop(context.Background(), t.TempDir(), Deps{Run: run, Machine: ubuntu})
		if was != c.was || (err == nil) != (c.err == "") || err != nil && err.Error() != c.err {
			t.Errorf("%+v: %v, %v", c, was, err)
		}
		if all := strings.Join(cmds, "\n"); strings.Contains(all, "-v") || strings.Contains(all, "down") != (c.ps != "") {
			t.Errorf("%+v ran:\n%s", c, all)
		}
	}
}

// reset says beforehand what of the user's own goes with it, and keeps off a
// folder that is none of the launcher's.
func TestWhatIsKept(t *testing.T) {
	_, home := folders(t)
	ws := home + "/work/proj"
	if k, err := WhatIsKept(ws, "", Deps{}); err != nil || k.There || k.StateDir != filepath.Join(home, statedir.Home, projectName(ws)) {
		t.Errorf("nothing there: %+v, %v", k, err)
	}
	if k, err := WhatIsKept(ws, home+"/moved", Deps{}); err != nil || !k.There || k.Files != 1 {
		t.Errorf("a state directory: %+v, %v", k, err)
	}
	write(t, home+"/early/launch.json", "{}")
	if _, err := WhatIsKept(ws, home+"/early", Deps{}); err != nil {
		t.Errorf("a launch that didn't get far: %v", err)
	}
	for _, wrong := range []string{ws, home + "/work", home} {
		run := func(context.Context, io.Reader, []string, string, ...string) ([]byte, error) {
			t.Errorf("%s: Docker was called", wrong)
			return nil, nil
		}
		if _, err := Reset(context.Background(), ws, wrong, false, Deps{Run: run}); err == nil || !strings.Contains(err.Error(), "is no state directory of redactproxy's, and stays as it is") {
			t.Errorf("%s: %v", wrong, err)
		}
		if !exists(ws + "/main.go") {
			t.Fatal("reset removed the project")
		}
	}
}
