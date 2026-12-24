package launch

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"redactproxy/internal/vendor"
)

// Check is one thing a launch needs of this machine. Problem is "" when it
// is there; Fix says in one line what to do when it isn't. A launch goes on
// past a problem that is only a warning. Note says what the launch itself
// does about it: nothing is left to the user.
type Check struct {
	Name, Problem, Fix string
	Warning            bool
	Note               string
	// Start is the command that brings Docker up, where one does it
	// without asking for a password.
	Start []string
}

// dockerInfo is what "docker info" tells, as far as a launch asks.
type dockerInfo struct {
	ServerVersion, OperatingSystem, OSType, DockerRootDir string
	SecurityOptions                                       []string
	ClientInfo                                            struct {
		Plugins []struct {
			Name string
			Err  any
		}
	}
}

// has reports whether Docker's command has this plugin, in working order.
func (i dockerInfo) has(plugin string) bool {
	for _, p := range i.ClientInfo.Plugins {
		if p.Name == plugin && p.Err == nil {
			return true
		}
	}
	return false
}

// A Docker that hangs takes the question and never answers it, and its
// command waits without a word. One that is only slow, because the computer
// has just started, is waited for: after hint the user is told what for, and
// after tooLong what to do.
var hint, tooLong = 5 * time.Second, time.Minute

// askDocker is "docker info", and whether it was given up.
func (d Deps) askDocker(ctx context.Context) (out []byte, hung bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, tooLong)
	defer cancel()
	done, said := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(said)
		select {
		case <-done:
		case <-time.After(hint):
			if d.Log != nil {
				fmt.Fprintln(d.Log, "Docker is slow to answer. Waiting for it, a minute at most ...")
			}
		}
	}()
	out, err = d.Run(ctx, nil, nil, "docker", "info", "--format", "{{json .}}")
	close(done)
	<-said
	return out, err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded), err
}

// Docker is why Docker can't be used, no Problem when it can.
func (d Deps) Docker(ctx context.Context) Check {
	_, c := d.docker(ctx)
	return c
}

func (d Deps) docker(ctx context.Context) (dockerInfo, Check) {
	m := d.machine()
	c := Check{Name: "docker"}
	var info dockerInfo
	out, hung, err := d.askDocker(ctx)
	switch {
	case errors.Is(err, exec.ErrNotFound):
		c.Problem, c.Fix = m.noDocker()
		return info, c
	case hung:
		c.Problem, c.Fix = "Docker is there, but it hangs: it doesn't answer", m.restartDocker()
		return info, c
	}
	// The answer is one line; an error stands beside it.
	for _, line := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(line, "{") {
			json.Unmarshal([]byte(line), &info)
		}
	}
	switch t := m.explain(string(out)); {
	case info.ServerVersion != "" && info.OSType == "windows":
		c.Problem, c.Fix = "Docker Desktop is set to Windows containers", "right-click the whale in Windows' taskbar, then: Switch to Linux containers"
	case info.ServerVersion != "" && slices.Contains(info.SecurityOptions, "name=rootless"):
		// The containers' user is another one than the user's own there: the
		// proxy couldn't open its state, or write the project.
		c.Problem = "Docker runs rootless, and the proxy can't use the project's files then"
		c.Fix = "use the Docker of the whole system: docker context use default (if it isn't there, " + m.getDocker() + ")"
	case info.ServerVersion != "" && strings.Contains(info.DockerRootDir, "containers/storage"):
		c.Problem, c.Fix, c.Warning = "this is Podman under Docker's name: redactproxy is made for Docker only", m.getDocker(), true
	case info.OperatingSystem == "Docker Desktop" && m.WSL != "" && m.NoSocket:
		// It answers in there all the same, but sees only the files of C:.
		c.Problem = "Docker Desktop can't see the files in this Linux (" + m.WSL + "): its engine is not WSL 2"
		c.Fix = "in Docker Desktop on Windows: Settings > General, choose WSL 2 as the engine, Apply"
	case info.ServerVersion != "" && err == nil:
	case t != nil:
		c.Problem, c.Fix = t.Cause, t.Fix
		if t.Cause == notRunning && m.OS == "darwin" {
			c.Start = []string{"open", "-a", "Docker"}
		}
	case strings.Contains(string(out), `"host":{`) || strings.Contains(strings.ToLower(string(out)), "podman"):
		c.Problem, c.Fix = "this is Podman under Docker's name: redactproxy is made for Docker only", m.getDocker()
	default:
		c.Problem, c.Fix = "Docker doesn't answer: "+clean(lastLine(string(out), cmp.Or(err, errors.New("no word")))), m.startDocker()
	}
	return info, c
}

// needed is the disk space that making the images takes, for a moment more
// than they keep.
const needed = 4 << 30

// Preflight checks what a launch of the workspace needs, with the
// project's saved settings: Docker and its plugins, the images, a model
// key, the port. Before the images are made, which takes long, and when full
// is asked for (doctor), it also tries what only trying tells: the sandbox's
// network, the project's folder in a container, a way out from one. It says
// all that is wrong at once, and leaves nothing changed. Without a workspace
// it checks the computer alone, for any project.
func Preflight(ctx context.Context, cfg Config, d Deps, full bool) []Check {
	if cfg.StateDir == "" && cfg.Workspace != "" {
		cfg.StateDir, _ = StateDir(cfg.Workspace)
	}
	if !cfg.Forget && cfg.Workspace != "" {
		remember(&cfg) // a bad launch.json is the launch's to say
	}
	a, ok := agents[cmp.Or(cfg.Agent, "opencode")]
	if !ok {
		return []Check{{Name: "agent", Problem: fmt.Sprintf("there is no agent %q", cfg.Agent), Fix: "use -agent opencode or -agent claude"}}
	}
	cfg.SandboxBase = cmp.Or(cfg.SandboxBase, a.base)
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	running := false
	info, c := d.docker(ctx)
	cs := []Check{c}
	if c.Problem == "" || c.Warning {
		more, up := cfg.withDocker(ctx, d, info, full)
		cs, running = append(cs, more...), up
	}
	keys, key := a.modelKeys(), Check{Name: "model key"}
	if kept, _, _ := d.keptModelKey(); slices.Contains(keys, kept) {
		key.Note = "kept on this computer (" + makerOf(kept) + ")"
	} else if !d.hasModelKey(keys) && d.Secret != nil {
		key.Note = "the start asks for it"
	} else if !d.hasModelKey(keys) {
		key.Problem = "no model key in this terminal's environment"
		key.Fix = "export one of " + strings.Join(keys, ", ") + ", then run this again"
	}
	cs = append(cs, key)
	// A running sandbox holds its own port; launch says it runs.
	if port := cmp.Or(cfg.HostPort, 7100); !running {
		c := Check{Name: fmt.Sprintf("port %d", port)}
		if !PortFree(port) {
			if next := freePortAfter(port); cfg.Given["port"] || next == 0 {
				c.Problem, c.Fix = "another program, or another project's sandbox, uses it", "leave -port out: a free one is taken then"
			} else {
				c.Note = fmt.Sprintf("in use by another program or project: %d is taken instead", next)
			}
		}
		cs = append(cs, c)
	}
	return cs
}

// withDocker are the checks that ask Docker, and whether the project's
// sandbox runs already.
func (cfg Config) withDocker(ctx context.Context, d Deps, info dockerInfo, full bool) (cs []Check, running bool) {
	m := d.machine()
	if !info.has("compose") {
		return []Check{{Name: "compose", Problem: "Docker's part \"compose\" is missing", Fix: m.plugin("compose")}}, false
	}
	cs = append(cs, Check{Name: "compose"})
	project := "redactproxy"
	if cfg.Workspace != "" {
		project = projectOf(cfg.Workspace)
		out, _ := d.Run(ctx, nil, nil, "docker", "compose", "-p", project, "ps", "-q")
		running = strings.TrimSpace(string(out)) != ""
	}

	images := Check{Name: "images"}
	proxy, own, err := d.proxyImage(cfg.ProxyImage)
	if err != nil {
		images.Problem, images.Fix = "this program can't be read: "+clean(err.Error()), "install it again"
		return append(cs, images), running
	}
	_, there := d.madeOf(ctx, proxy)
	first := false // the big one is to be made
	if base := madeImages[cfg.SandboxBase]; base != nil {
		_, ok := d.madeOf(ctx, base.tag)
		first = !ok
	}
	switch {
	case !there && own == nil && proxy == CheckoutProxyImage:
		images.Problem = "the proxy's image is not made, and this build of redactproxy can't make it"
		images.Fix = "in the redaction-proxy checkout: make build (or install a release)"
	case !there && own == nil:
		images.Problem, images.Fix = "there is no image "+clean(proxy)+" on this computer", "leave -proxy-image out, or name one that is there"
	case first:
		images.Note = "the next start makes them: some minutes, about 2.5 GB, once"
	case !there:
		images.Note = "the next start makes the proxy's: some seconds"
	}
	cs = append(cs, images)
	if first || !there && own != nil {
		if !info.has("buildx") {
			cs = append(cs, Check{Name: "buildx", Problem: "Docker's part \"buildx\", which makes images, is missing", Fix: m.plugin("buildx")})
		}
	}
	if first {
		if free, ok := d.free(d.disk(info)); ok && free < needed {
			cs = append(cs, Check{Name: "disk", Problem: fmt.Sprintf("only %.1f GB are free, and the images need %d", float64(free)/(1<<30), needed>>30),
				Fix: "free some space; docker system df shows what Docker's own images take, docker image prune removes those that nothing uses"})
		} else {
			cs = append(cs, Check{Name: "disk"})
		}
	}
	if full {
		cs = append(cs, cfg.toolsCheck())
	}
	if full || first {
		cs = append(cs, d.tryNetwork(ctx, project+"-try"))
	}
	if full && there {
		cs = append(cs, d.tryFolder(ctx, proxy, cfg.Workspace), d.tryOutside(ctx, proxy))
	}
	return cs, running
}

// disk is a folder on the disk that Docker's images take.
func (d Deps) disk(info dockerInfo) string {
	if m := d.machine(); m.OS == "darwin" || m.WSL != "" || info.DockerRootDir == "" {
		return d.Home // Docker Desktop's disk is a file in there
	}
	return info.DockerRootDir
}

func (d Deps) free(dir string) (int64, bool) {
	if d.FreeSpace != nil {
		return d.FreeSpace(dir)
	}
	return freeSpace(dir)
}

// tryNetwork makes a network as the sandbox's and removes it: whether this
// kernel, or the one of Docker's own machine, has what it takes shows only
// then.
func (d Deps) tryNetwork(ctx context.Context, name string) Check {
	c := Check{Name: "network"}
	// One of a check that was cut off would be in the way.
	d.Run(ctx, nil, nil, "docker", "network", "rm", name)
	out, err := d.Run(ctx, nil, nil, "docker", "network", "create", "-d", "macvlan", "--internal", name)
	if err == nil {
		out, err = d.Run(context.WithoutCancel(ctx), nil, nil, "docker", "network", "rm", name)
	}
	if err == nil {
		return c
	}
	if t := d.machine().explain(string(out)); t != nil {
		c.Problem, c.Fix = t.Cause, t.Fix
	} else {
		c.Problem, c.Fix = "Docker can't make the sandbox's network: "+clean(lastLine(string(out), err)), "restart Docker, then run redactproxy doctor"
	}
	return c
}

// tryFolder looks whether a container sees the project's folder: Docker
// Desktop shares some of the disk only.
func (d Deps) tryFolder(ctx context.Context, image, workspace string) Check {
	c := Check{Name: "files"}
	out, err := d.Run(ctx, nil, nil, "docker", "run", "--rm", "--network", "none", "--mount", bindMount(workspace, "/try", "readonly"), "--entrypoint", "/bin/ls", image, "-A", "/try")
	t := d.machine().explain(string(out))
	switch entries, rerr := os.ReadDir(workspace); {
	case err != nil && t != nil:
		c.Problem, c.Fix = t.Cause, t.Fix
	case err != nil:
		c.Problem, c.Fix = "a container can't open the project's folder: "+clean(lastLine(string(out), err)), "restart Docker, then run redactproxy doctor"
	case rerr == nil && len(entries) > 0 && strings.TrimSpace(string(out)) == "":
		c.Problem, c.Fix = "a container sees the project's folder empty", d.machine().shareFolder()
	}
	return c
}

// tryOutside looks whether a container reaches the model's maker: the proxy
// is in one, and a firewall may treat it otherwise than this computer.
func (d Deps) tryOutside(ctx context.Context, image string) Check {
	c := Check{Name: "internet"}
	hosts := []string{}
	for _, v := range vendor.Vendors {
		if u, err := url.Parse(v.Upstream); err == nil && strings.TrimSpace(d.Getenv(v.Env)) != "" && !slices.Contains(hosts, u.Host+":443") {
			hosts = append(hosts, u.Host+":443")
		}
	}
	if len(hosts) == 0 {
		hosts = []string{"registry.npmjs.org:443"}
	}
	// It gets the way out that a launch gives the proxy.
	dir, err := os.MkdirTemp("", "redactproxy-try-")
	if err != nil {
		c.Problem, c.Fix = clean(err.Error()), "see to it that your user can write there"
		return c
	}
	defer os.RemoveAll(dir)
	nw, err := d.hostNetwork(ctx, dir)
	var t *Trouble
	if errors.As(err, &t) || err == nil && len(nw.wrong) > 0 {
		if err == nil {
			t, c.Warning = nw.wrong[0], true
			nw.close()
		}
		c.Problem, c.Fix = t.Cause, t.Fix
		return c
	} else if err != nil {
		c.Problem, c.Fix = clean(err.Error()), "start again; if it stays so, unset HTTPS_PROXY for redactproxy"
		return c
	}
	defer nw.close()
	for _, h := range hosts {
		if name, _, err := net.SplitHostPort(h); err == nil && nw.proxy.Covers(name, 443) {
			c.Note = "ok, through your network's proxy, " + nw.proxy.Addr()
		}
	}
	args := append([]string{"run", "--rm", "-i", "--mount", bindMount(dir, stateMount, "readonly"), "--entrypoint", "/usr/local/bin/redactproxy", image, "reach"}, nw.flags("/dev/stdin")...)
	if out, err := d.Run(ctx, strings.NewReader(nw.Proxy), nil, "docker", append(args, hosts...)...); err != nil {
		c.Problem = "inside a container: " + clean(strings.TrimPrefix(lastLine(string(out), err), "redactproxy: "))
		c.Fix = "if a browser on this computer reaches it, restart Docker; a VPN or a firewall may shut containers out"
		c.Warning = true // the sandbox works on without it, the model may not
	}
	return c
}

// OpenCodeCheck says when the host's OpenCode, the TUI, is missing or not
// the version of the sandbox's base image: the UI face knows that
// version's requests and refuses any other's. No Name: nothing to check
// (a base image of the user's own naming), or nothing known (an answer
// that is no version).
func OpenCodeCheck(ctx context.Context, run Runner, sandboxBase string) Check {
	i := strings.LastIndexByte(sandboxBase, ':')
	if i < 0 || versionRE.FindString(sandboxBase[i+1:]) != sandboxBase[i+1:] {
		return Check{}
	}
	want := sandboxBase[i+1:]
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := run(ctx, nil, nil, "opencode", "--version")
	have := versionRE.FindString(string(out))
	c := Check{Name: "opencode", Fix: "npm install -g @opencode/cli@" + want}
	switch {
	case errors.Is(err, exec.ErrNotFound):
		c.Problem = "OpenCode is not installed on this machine; the TUI needs " + want
	case err != nil || have == "":
		return Check{}
	case have != want:
		c.Problem = fmt.Sprintf("OpenCode on this machine is %s; the sandbox's is %s, and the TUI must be the same", have, want)
	default:
		c.Fix = ""
	}
	return c
}

// PortFree reports whether nobody listens on this computer's port.
func PortFree(port int) bool {
	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return false
	}
	l.Close()
	return true
}

// freePortAfter is the first free port after port; 0: none.
func freePortAfter(port int) int {
	for p := port + 1; p < port+100 && p < 65536; p++ {
		if PortFree(p) {
			return p
		}
	}
	return 0
}
