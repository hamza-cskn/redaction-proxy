package launch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

const goodInfo = `{"ServerVersion":"29.0.1","OperatingSystem":"Ubuntu 24.04.5 LTS","OSType":"linux","DockerRootDir":"/var/lib/docker","SecurityOptions":["name=seccomp,profile=builtin"],"ClientInfo":{"Plugins":[{"Name":"buildx"},{"Name":"compose"}]}}` + "\n"

// said is what a Docker command prints, and whether it fails; a command that
// is not there at all when missing is set.
type said struct {
	out     string
	fails   bool
	missing bool
	hangs   bool // until it is stopped
}

// fakeRun answers a command by the first of its answers whose key is in it.
// What no answer is for works and says nothing. It keeps what was run.
func fakeRun(answers map[string]said, ran *[]string) Runner {
	keys := make([]string, 0, len(answers))
	for k := range answers {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b string) int { return len(b) - len(a) })
	return func(ctx context.Context, _ io.Reader, _ []string, name string, args ...string) ([]byte, error) {
		line := name + " " + strings.Join(args, " ")
		if ran != nil {
			*ran = append(*ran, line)
		}
		for _, k := range keys {
			if a := answers[k]; strings.Contains(line, k) {
				switch {
				case a.missing:
					return nil, &exec.Error{Name: name, Err: exec.ErrNotFound}
				case a.hangs:
					<-ctx.Done()
					return nil, errors.New("signal: killed")
				case a.fails:
					return []byte(a.out), errors.New("exit status 1")
				}
				return []byte(a.out), nil
			}
		}
		return nil, nil
	}
}

// noImage is Docker's answer about an image that isn't there.
var noImage = said{out: "Error response from daemon: No such image: x", fails: true}

// Everything that keeps a launch from working is found before it starts, all
// of it at once, each with what to do on this computer.
func TestPreflight(t *testing.T) {
	info := func(from, to string) said { return said{out: strings.Replace(goodInfo, from, to, 1)} }
	for name, c := range map[string]struct {
		on      Machine
		answers map[string]said
		free    int64
		full    bool
		want    map[string]string // a check → part of its problem, and of its fix after a |
		note    map[string]string
	}{
		"all there": {on: ubuntu, full: true},
		"no Docker": {on: ubuntu, answers: map[string]said{"docker": {missing: true}},
			want: map[string]string{"docker": "Docker is not installed|install Docker Engine: https://docs.docker.com/engine/install/ubuntu/\nor "}},
		"no Docker in another Linux": {on: Machine{OS: "linux", Distro: "linuxmint", Name: "Linux Mint 22"}, answers: map[string]said{"docker": {missing: true}},
			want: map[string]string{"docker": "Docker is not installed|its pages for each system (this one is Linux Mint 22): https://docs.docker.com/engine/install/"}},
		"no Docker in a Linux without a name": {on: Machine{OS: "linux"}, answers: map[string]said{"docker": {missing: true}},
			want: map[string]string{"docker": "Docker is not installed|install Docker Engine: https://docs.docker.com/engine/install/"}},
		"a Mac's Docker Desktop never opened": {on: Machine{OS: "darwin", Desktop: true, App: true}, answers: map[string]said{"docker": {missing: true}},
			want: map[string]string{"docker": "Docker Desktop is there|open -a Docker"}},
		"another engine in WSL": {on: Machine{OS: "linux", WSL: "Ubuntu-24.04", NoSocket: true}, answers: map[string]said{"docker info": info("Ubuntu 24.04.5 LTS", "Docker Desktop")},
			want: map[string]string{"docker": "can't see the files in this Linux (Ubuntu-24.04)|choose WSL 2 as the engine"}},
		"Docker Desktop in WSL":             {on: wsl, answers: map[string]said{"docker info": info("Ubuntu 24.04.5 LTS", "Docker Desktop")}},
		"a Docker elsewhere, used from WSL": {on: Machine{OS: "linux", WSL: "Ubuntu-24.04", NoSocket: true}},
		"no Docker on a Mac": {on: mac, answers: map[string]said{"docker": {missing: true}},
			want: map[string]string{"docker": "Docker is not installed|install Docker Desktop and open it once"}},
		"no Docker in WSL": {on: wsl, answers: map[string]said{"docker": {missing: true}},
			want: map[string]string{"docker": "Docker is not installed|on Windows"}},
		"WSL without integration": {on: wsl, answers: map[string]said{"docker": {out: "\nThe command 'docker' could not be found in this WSL 2 distro.\nWe recommend to activate the WSL integration", fails: true}},
			want: map[string]string{"docker": "Docker Desktop is not running, or not switched on for this Linux (Ubuntu-24.04)|WSL integration, switch on Ubuntu-24.04"}},
		"stopped": {on: ubuntu, answers: map[string]said{"docker info": {out: `{"ID":"","ServerVersion":"","ServerErrors":["x"],"ClientInfo":{"Plugins":[]}}` + "\nfailed to connect to the docker API at unix:///var/run/docker.sock; check if the path is correct", fails: true}},
			want: map[string]string{"docker": "Docker is not running|sudo systemctl start docker"}},
		"no permission": {on: ubuntu, answers: map[string]said{"docker info": {out: "permission denied while trying to connect to the docker API at unix:///var/run/docker.sock", fails: true}},
			want: map[string]string{"docker": "your user may not use Docker|all that root can"}},
		"something else": {on: ubuntu, answers: map[string]said{"docker info": {out: "docker: out of cheese\n", fails: true}},
			want: map[string]string{"docker": "Docker doesn't answer: docker: out of cheese|sudo systemctl start docker"}},
		"rootless": {on: ubuntu, answers: map[string]said{"docker info": info(`"name=seccomp,profile=builtin"`, `"name=rootless"`)},
			want: map[string]string{"docker": "Docker runs rootless|docker context use default"}},
		"Windows containers": {on: wsl, answers: map[string]said{"docker info": info(`"OSType":"linux"`, `"OSType":"windows"`)},
			want: map[string]string{"docker": "set to Windows containers|Switch to Linux containers"}},
		"Podman's own command": {on: ubuntu, answers: map[string]said{"docker info": {out: `{"host":{"arch":"amd64"},"store":{},"version":{"Version":"5.2.0"}}`}},
			want: map[string]string{"docker": "this is Podman|install Docker Engine"}},
		"Podman behind Docker's command": {on: ubuntu, answers: map[string]said{"docker info": info("/var/lib/docker", "/var/lib/containers/storage")},
			want: map[string]string{"docker": "this is Podman|install Docker Engine"}},
		"no Compose": {on: ubuntu, answers: map[string]said{"docker info": info(`,{"Name":"compose"}`, "")},
			want: map[string]string{"compose": `"compose" is missing|sudo apt-get install docker-compose-v2 (Docker from docker.com: docker-compose-plugin)`}},
		"no Compose on Fedora": {on: Machine{OS: "linux", Distro: "fedora", Name: "Fedora Linux 43"}, answers: map[string]said{"docker info": info(`,{"Name":"compose"}`, "")},
			want: map[string]string{"compose": `"compose" is missing|sudo dnf install docker-compose-plugin`}},
		"no Compose on Debian": {on: Machine{OS: "linux", Distro: "debian", Name: "Debian GNU/Linux 13"}, answers: map[string]said{"docker info": info(`,{"Name":"compose"}`, "")},
			want: map[string]string{"compose": `"compose" is missing|sudo apt-get install docker-compose-plugin`}},
		"no Compose elsewhere": {on: Machine{OS: "linux", Distro: "arch", Name: "Arch Linux"}, answers: map[string]said{"docker info": info(`,{"Name":"compose"}`, "")},
			want: map[string]string{"compose": `"compose" is missing|as docker.com calls it: https://docs.docker.com/engine/install/`}},
		"a broken Compose": {on: mac, answers: map[string]said{"docker info": info(`{"Name":"compose"}`, `{"Name":"compose","Err":"no such file"}`)},
			want: map[string]string{"compose": `"compose" is missing|update Docker Desktop`}},
		"the first start": {on: ubuntu, answers: map[string]said{"image inspect": noImage}, free: 9 << 30,
			note: map[string]string{"images": "the next start makes them: some minutes, about 2.5 GB"}},
		"the first start, all wrong": {on: ubuntu, free: 3 << 29, answers: map[string]said{"image inspect": noImage, "docker info": info(`{"Name":"buildx"},`, ""),
			"network create": {out: "Error response from daemon: operation not supported", fails: true}},
			want: map[string]string{"buildx": `"buildx", which makes images|docker-buildx`, "disk": "only 1.5 GB are free, and the images need 4|docker system df",
				"network": "can't make the sandbox's network|sudo modprobe -a macvlan dummy"},
			note: map[string]string{"images": "the next start makes them"}},
		"another version": {on: ubuntu, answers: map[string]said{"redactproxy-proxy:": noImage}, note: map[string]string{"images": "the next start makes the proxy's"}},
		"a network of no kind known": {on: ubuntu, full: true, answers: map[string]said{"network create": {out: "Error response from daemon: plugin \"macvlan\" not found", fails: true}},
			want: map[string]string{"network": `Docker can't make the sandbox's network: Error response from daemon: plugin "macvlan" not found|restart Docker`}},
		"a folder that isn't shared": {on: mac, full: true, answers: map[string]said{"-A /try": {out: "docker: Error response from daemon: Mounts denied: \nThe path /opt/shop is not shared from the host", fails: true}},
			want: map[string]string{"files": "may not read this project's folder|File sharing"}},
		"a folder that looks empty": {on: mac, full: true, answers: map[string]said{"-A /try": {}},
			want: map[string]string{"files": "sees the project's folder empty|File sharing"}},
		"no way out": {on: ubuntu, full: true, answers: map[string]said{" reach ": {out: "redactproxy: can't reach api.anthropic.com: it doesn't answer: a slow network, or a firewall\n", fails: true}},
			want: map[string]string{"internet": "inside a container: can't reach api.anthropic.com: it doesn't answer|restart Docker"}},
	} {
		t.Run(name, func(t *testing.T) {
			answers := map[string]said{"docker info": {out: goodInfo}, "-A /try": {out: "main.go\n"}}
			for k, v := range c.answers {
				if k == "docker" { // every command of it
					delete(answers, "docker info")
				}
				answers[k] = v
			}
			_, home := folders(t)
			var ran []string
			d := Deps{Run: fakeRun(answers, &ran), Machine: c.on, Home: home, Getenv: func(k string) string { return map[string]string{"ANTHROPIC_API_KEY": "k"}[k] },
				LinuxBuild: func() ([]byte, error) { return []byte("v1"), nil }, FreeSpace: func(string) (int64, bool) { return c.free, true }}
			cs := Preflight(context.Background(), Config{Workspace: home + "/work/proj", HostPort: freePort(t)}, d, c.full)
			for _, k := range cs {
				problem, fix, _ := strings.Cut(c.want[k.Name], "|")
				if (k.Problem == "") != (problem == "") || !strings.Contains(k.Problem, problem) || !strings.Contains(k.Fix, fix) || (k.Problem == "") != (k.Fix == "") || strings.Contains(k.Problem, "\n") || strings.Contains(k.Fix, "\n") && !strings.Contains(k.Fix, "\n  sudo sh get-docker.sh\n") {
					t.Errorf("%s: %q, fix %q; want %q", k.Name, k.Problem, k.Fix, c.want[k.Name])
				}
				if note := c.note[k.Name]; k.Name != "tools" && ((k.Note == "") != (note == "") || !strings.Contains(k.Note, note)) { // TestToolsCheck
					t.Errorf("%s notes %q, want %q", k.Name, k.Note, note)
				}
				delete(c.want, k.Name)
				delete(c.note, k.Name)
			}
			if len(c.want)+len(c.note) > 0 {
				t.Errorf("not said: %v %v", c.want, c.note)
			}
			// What was made to try is gone.
			made, removed := 0, 0
			for _, l := range ran {
				if strings.Contains(l, "network create") {
					made++
				}
				if strings.Contains(l, "network rm") {
					removed++
				}
				if strings.Contains(l, "docker run") && !strings.Contains(l, "--rm") {
					t.Errorf("left behind: %s", l)
				}
			}
			if failed := strings.Contains(name, "wrong") || strings.Contains(name, "no kind"); made > 0 && !failed && removed != 2 {
				t.Errorf("made %d networks, removed %d", made, removed)
			}
		})
	}
}

// Without a workspace the computer alone is looked at: no project is asked
// for, and no folder of one is made or read.
func TestPreflightOfTheComputer(t *testing.T) {
	_, home := folders(t)
	t.Setenv("HOME", home)
	var ran []string
	d := Deps{Run: fakeRun(map[string]said{"docker info": {out: goodInfo}, "image inspect": noImage}, &ran), Machine: ubuntu, Home: home, Getenv: func(string) string { return "" },
		LinuxBuild: func() ([]byte, error) { return []byte("v1"), nil }, FreeSpace: func(string) (int64, bool) { return 1 << 30, true }}
	got := map[string]string{}
	for _, c := range Preflight(context.Background(), Config{}, d, false) {
		got[c.Name] = c.Problem
	}
	if _, ok := got["network"]; !ok || got["docker"] != "" || !strings.HasPrefix(got["disk"], "only 1.0 GB") {
		t.Errorf("%v", got)
	}
	for _, l := range ran {
		if strings.Contains(l, " ps ") || strings.Contains(l, "docker run") {
			t.Errorf("it ran: %s", l)
		}
	}
}

// What a Linux says of itself, as Ubuntu, Fedora and Arch write it.
func TestOSRelease(t *testing.T) {
	for text, want := range map[string][2]string{
		"PRETTY_NAME=\"Ubuntu 24.04.3 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nID=ubuntu\nID_LIKE=debian\n": {"ubuntu", "Ubuntu 24.04.3 LTS"},
		"NAME=\"Fedora Linux\"\nID=fedora\nPRETTY_NAME='Fedora Linux 43'":                                        {"fedora", "Fedora Linux 43"},
		"ID=\"centos\"\nID_LIKE=\"rhel fedora\"\n":                                                               {"centos", ""},
		"": {"", ""},
	} {
		if id, name := osRelease(text); id != want[0] || name != want[1] {
			t.Errorf("%q: %q, %q", text, id, name)
		}
	}
}

// A Docker that hangs says nothing, for ever: the user is told what is waited
// for, then to restart it. A stop by the user is no word against Docker.
func TestDockerHangs(t *testing.T) {
	defer func(h, l time.Duration) { hint, tooLong = h, l }(hint, tooLong)
	hint, tooLong = 10*time.Millisecond, 100*time.Millisecond
	for name, m := range map[string]struct {
		on  Machine
		fix string
	}{"mac": {mac, "the whale in the menu bar, then Restart"}, "ubuntu": {ubuntu, "sudo systemctl restart docker"}, "wsl": {wsl, "wsl --shutdown"}} {
		var log strings.Builder
		d := Deps{Run: fakeRun(map[string]said{"docker info": {hangs: true}}, nil), Machine: m.on, Log: &log}
		if c := d.Docker(context.Background()); !strings.Contains(c.Problem, "it hangs") || !strings.Contains(c.Fix, m.fix) || c.Start != nil {
			t.Errorf("%s: %+v", name, c)
		}
		if n := strings.Count(log.String(), "Waiting for it"); n != 1 {
			t.Errorf("%s: %q", name, log.String())
		}
	}
	ctx, stop := context.WithCancel(context.Background())
	stop()
	if c := (Deps{Run: fakeRun(map[string]said{"docker info": {hangs: true}}, nil), Machine: mac}).Docker(ctx); strings.Contains(c.Problem, "it hangs") {
		t.Errorf("stopped by the user: %+v", c)
	}
	// One that answers in time is not spoken of.
	var log strings.Builder
	if c := (Deps{Run: fakeRun(map[string]said{"docker info": {out: goodInfo}}, nil), Machine: mac, Log: &log}).Docker(context.Background()); c.Problem != "" || log.Len() > 0 {
		t.Errorf("%+v, %q", c, log.String())
	}
}

// Exec ends with its context, though something that the command started lives
// on and holds its output open.
func TestExecEnds(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	begin := time.Now()
	if _, err := Exec(ctx, nil, nil, "sh", "-c", "sleep 30 & sleep 30"); err == nil || time.Since(begin) > 20*time.Second {
		t.Errorf("%v after %v", err, time.Since(begin))
	}
}

// Only macOS' Docker is started for the user: elsewhere it takes a password.
func TestOffersToStartDocker(t *testing.T) {
	stopped := map[string]said{"docker info": {out: "Cannot connect to the Docker daemon at unix:///x. Is the docker daemon running?", fails: true}}
	for _, m := range []Machine{mac, ubuntu, wsl} {
		if c := (Deps{Run: fakeRun(stopped, nil), Machine: m}).Docker(context.Background()); c.Problem != notRunning || slices.Equal(c.Start, []string{"open", "-a", "Docker"}) != (m.OS == "darwin") {
			t.Errorf("%+v: %+v", m, c)
		}
	}
	denied := map[string]said{"docker info": {out: "permission denied while trying to connect to the docker API", fails: true}}
	if c := (Deps{Run: fakeRun(denied, nil), Machine: mac}).Docker(context.Background()); c.Start != nil {
		t.Errorf("no permission: %+v", c)
	}
}

// A port that is taken is no reason to stop: the project gets the next free
// one and keeps it, unless the user named the port now.
func TestTakesAFreePort(t *testing.T) {
	_, home := folders(t)
	ws := home + "/work/proj"
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	taken := busy.Addr().(*net.TCPAddr).Port
	keys := &memKeys{}
	start := func(cfg Config) (string, *Running, error) {
		var log strings.Builder
		cfg.Workspace, cfg.StateDir, cfg.ProxyImage, cfg.SandboxBase = ws, home+"/st", "proxy:t", "base:t"
		r, err := Launch(context.Background(), cfg, Deps{Run: (&fakeDocker{}).run, Log: &log, Getenv: func(string) string { return "" }, Keys: keys, PortFree: PortFree})
		return log.String(), r, err
	}
	if _, _, err := start(Config{HostPort: taken, Given: map[string]bool{"port": true}}); err == nil || !strings.HasPrefix(err.Error(), fmt.Sprintf("port %d is in use by another program or project\n  fix: leave -port out", taken)) {
		t.Errorf("a port that was asked for: %v", err)
	}
	log, r, err := start(Config{HostPort: taken})
	if err != nil {
		t.Fatal(err)
	}
	if r.HostPort <= taken || !strings.Contains(log, fmt.Sprintf("Port %d is in use, so this project gets %d. It keeps it.\n", taken, r.HostPort)) {
		t.Errorf("port %d instead of %d:\n%s", r.HostPort, taken, log)
	}
	if ui, err := ReadUI(ws, home+"/st"); err != nil || ui.Port != r.HostPort {
		t.Errorf("tui goes to %d: %v", ui.Port, err)
	}
	if log, again, err := start(Config{}); err != nil || again.HostPort != r.HostPort || strings.Contains(log, "is in use") {
		t.Errorf("the next start: %v\n%s", err, log)
	}
}
