package launch

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"slices"
	"strings"
	"time"

	"redactproxy/internal/vendor"
)

// DefaultProxyImage is the proxy's image, from make images.
const DefaultProxyImage = "redactproxy-proxy:latest"

// Check is one thing a launch needs of this machine. Problem is "" when it
// is there; Fix says in one line what to do when it isn't. A launch goes on
// past a problem that is only a warning.
type Check struct {
	Name, Problem, Fix string
	Warning            bool
}

// Preflight checks what a launch of the workspace needs, with the
// project's saved settings: Docker and its compose, the images, the
// host's OpenCode for its TUI, a model key, the port. It changes nothing.
func Preflight(ctx context.Context, cfg Config, d Deps) []Check {
	if cfg.StateDir == "" {
		cfg.StateDir, _ = StateDir(cfg.Workspace)
	}
	if !cfg.Forget {
		remember(&cfg) // a bad launch.json is the launch's to say
	}
	a, ok := agents[cmp.Or(cfg.Agent, "opencode")]
	if !ok {
		return []Check{{Name: "agent", Problem: fmt.Sprintf("there is no agent %q", cfg.Agent), Fix: "use -agent opencode or -agent claude"}}
	}
	base := cmp.Or(cfg.SandboxBase, a.base)
	var cs []Check
	running := false
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if out, err := d.Run(ctx, nil, nil, "docker", "version", "--format", "{{.Server.Version}}"); errors.Is(err, exec.ErrNotFound) {
		cs = append(cs, Check{Name: "docker", Problem: "Docker is not installed",
			Fix: "install Docker Desktop (macOS) or Docker Engine (Linux): https://docs.docker.com/get-docker/"})
	} else if err != nil {
		cs = append(cs, Check{Name: "docker", Problem: "Docker doesn't answer: " + firstLine(out),
			Fix: "start Docker Desktop, or on Linux: sudo systemctl start docker"})
	} else {
		cs = append(cs, Check{Name: "docker"})
		if _, err := d.Run(ctx, nil, nil, "docker", "compose", "version"); err != nil {
			cs = append(cs, Check{Name: "compose", Problem: "docker compose is missing",
				Fix: "install the Compose plugin: https://docs.docker.com/compose/install/"})
		} else {
			cs = append(cs, Check{Name: "compose"})
			out, _ := d.Run(ctx, nil, nil, "docker", "compose", "-p", projectName(cfg.Workspace), "ps", "-q")
			running = strings.TrimSpace(string(out)) != ""
		}
		missing := Check{Name: "images"}
		for _, img := range []string{cmp.Or(cfg.ProxyImage, DefaultProxyImage), base} {
			if _, err := d.Run(ctx, nil, nil, "docker", "image", "inspect", "--format", "{{.Id}}", img); err != nil {
				missing.Problem = strings.TrimPrefix(missing.Problem+", "+img, ", ")
			}
		}
		if missing.Problem != "" {
			missing.Problem += " not built"
			missing.Fix = "in the redaction-proxy checkout: make images"
			if a.acp {
				missing.Fix = "in the redaction-proxy checkout: make images image-claude"
			}
		}
		cs = append(cs, missing)
	}
	if !a.acp {
		if c := OpenCodeCheck(ctx, d.Run, base); c.Name != "" {
			c.Warning = true // the sandbox works without it; tui says so again
			cs = append(cs, c)
		}
	}
	keys := a.keys
	if len(keys) == 0 {
		for _, v := range vendor.Vendors {
			keys = append(keys, v.Env)
		}
	}
	key := Check{Name: "model key"}
	if !slices.ContainsFunc(keys, func(k string) bool { return strings.TrimSpace(d.Getenv(k)) != "" }) {
		key.Problem = "no model key in this terminal's environment"
		key.Fix = "export one of " + strings.Join(keys, ", ") + ", then run this again"
	}
	cs = append(cs, key)
	// A running sandbox holds its own port; launch says it runs.
	if port := cmp.Or(cfg.HostPort, 7100); !running {
		c := Check{Name: fmt.Sprintf("port %d", port)}
		if !portFree(port) {
			c.Problem = "in use, by another project's sandbox or another program"
			c.Fix = "redactproxy launch -port " + freePortAfter(port)
		}
		cs = append(cs, c)
	}
	return cs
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

func portFree(port int) bool {
	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return false
	}
	l.Close()
	return true
}

// freePortAfter is the first free port after port, as the -port value.
func freePortAfter(port int) string {
	for p := port + 1; p < port+100 && p < 65536; p++ {
		if portFree(p) {
			return fmt.Sprint(p)
		}
	}
	return "PORT"
}

// firstLine is the first line of a command's output, without control
// characters, for a one-line message.
func firstLine(out []byte) string {
	s, _, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
	return clean(s)
}
