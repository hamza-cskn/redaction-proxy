package launch

import (
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// OpenCode's TUI runs in a container of its own, made from the sandbox's
// base image: nothing has to be installed on the computer, and the version
// always fits. The container is thrown away with the window. It has no
// workspace and no secret but the TUI's password, and a network on which the
// proxy's UI face is all that answers: the firewall in the proxy shuts its
// other ports there, and there is no way out. It is not a program in the
// sandbox (docker exec): the agent could change what that shows.

const (
	// tuiLabel marks the TUIs' containers and their network with the project.
	tuiLabel = "redactproxy.tui"
	// tuiHome is where the TUI's container has the project's TUI settings.
	tuiHome = "/tui"
)

func tuiNetwork(project string) string { return project + "-tui" }

// openForTUI puts the running proxy on a second network, for the TUIs. It
// can't be one of Compose's: the proxy's firewall takes its only network
// beside the one to the outside for the agent's when it starts.
func (d docker) openForTUI(ctx context.Context) error {
	name := tuiNetwork(d.project)
	d.run(ctx, nil, nil, "docker", "network", "rm", name) // of a launch that was cut off
	id, err := d.compose(ctx, nil, "ps", "-q", "proxy")
	if err == nil && id == "" {
		err = errors.New("the proxy is gone")
	}
	if err != nil {
		return &commandError{"looking for the proxy", id, err}
	}
	for _, args := range [][]string{
		{"network", "create", "-d", "macvlan", "--internal", "--label", tuiLabel + "=" + d.project, name},
		{"network", "connect", "--alias", "proxy", name, id},
	} {
		if out, err := d.run(ctx, nil, nil, "docker", args...); err != nil {
			return &commandError{"making the network for OpenCode's window", string(out), err}
		}
	}
	return nil
}

// takeDown ends what runs of the project: its TUIs, the containers ("compose
// down" with args), and the network between the two, which Docker keeps
// while somebody is on it.
func (d docker) takeDown(ctx context.Context, args ...string) (string, error) {
	out, err := d.run(ctx, nil, nil, "docker", "ps", "-q", "--filter", "label="+tuiLabel+"="+d.project)
	if ids := strings.Fields(string(out)); err == nil && len(ids) > 0 {
		d.run(ctx, nil, nil, "docker", append([]string{"stop", "-t", "3"}, ids...)...)
	}
	said, err := d.compose(ctx, nil, append([]string{"down"}, args...)...)
	if err != nil {
		// An impatient second Ctrl-C reaches Docker's command too.
		said, err = d.compose(ctx, nil, append([]string{"down"}, args...)...)
	}
	if err == nil {
		d.run(ctx, nil, nil, "docker", "network", "rm", tuiNetwork(d.project)) // an editor's sandbox has none
	}
	return said, err
}

// Terminal is the docker command that opens OpenCode's TUI on the sandbox.
type Terminal struct {
	Name string // the container
	Args []string
	Env  []string
}

// kept are the variables of the user's terminal that tell the TUI what it
// can draw, and in which language to sort and count.
var kept = []string{"TERM", "COLORTERM", "TERM_PROGRAM", "TERM_PROGRAM_VERSION", "NO_COLOR", "LANG", "LC_ALL", "LC_CTYPE"}

// Container is the TUI for the workspace, run as the user.
func (u UI) Container(workspace string, uid, gid int, getenv func(string) string) (Terminal, error) {
	// Its choices (the model, the theme) and the prompts typed, which
	// OpenCode on the host would keep in ~/.config and ~/.local/state. Of
	// this project alone: nothing goes from one sandbox's TUI to another's.
	keep := filepath.Join(u.StateDir, "tui")
	if err := os.MkdirAll(keep, 0o700); err != nil {
		return Terminal{}, err
	}
	t := Terminal{Name: tuiNetwork(u.Project) + "-" + randomHex(3), Env: []string{"OPENCODE_PASSWORD=" + u.Password}}
	t.Args = []string{"run", "--rm", "-it", "--pull", "never", "--name", t.Name, "--label", tuiLabel + "=" + u.Project,
		"--network", tuiNetwork(u.Project),
		"--dns", ServiceAddr, // nobody is there: only the proxy's name is known, to Docker itself
		// Docker takes Ctrl-P, Ctrl-Q for itself unless told otherwise, and
		// Ctrl-P opens OpenCode's menu.
		"--detach-keys", "ctrl-^,ctrl-^,ctrl-^",
		"--read-only", "--tmpfs", "/tmp:exec,mode=1777", "--mount", bindMount(keep, tuiHome),
		"--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "512", "--memory", "2g",
		"--user", fmt.Sprintf("%d:%d", uid, gid), "-w", workspace,
		"-e", "HOME=/tmp/home", "-e", "XDG_CONFIG_HOME=" + tuiHome + "/config", "-e", "XDG_STATE_HOME=" + tuiHome + "/state",
		"-e", "OPENCODE_DISABLE_AUTOUPDATE=1", "-e", "OPENCODE_PASSWORD"}
	for _, v := range kept {
		if getenv(v) != "" {
			t.Args = append(t.Args, "-e", v)
		}
	}
	t.Args = append(t.Args, "--entrypoint", "opencode", u.Base, "--server", fmt.Sprintf("http://proxy:%d", hostPort))
	return t, nil
}

// bindMount is the value of docker's --mount for a folder: CSV, so that a
// path may have a comma.
func bindMount(source, target string, options ...string) string {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	w.Write(append([]string{"type=bind", "source=" + source, "target=" + target}, options...))
	w.Flush()
	return strings.TrimSpace(b.String())
}

// TUIFailed is why the TUI's container ended with an error, from what docker
// itself said; nil: it said nothing that is known.
func (d Deps) TUIFailed(said string) error {
	if strings.Contains(said, "network") && strings.Contains(said, "not found") {
		return &Trouble{Cause: "the sandbox was started by an older version of redactproxy", Fix: "redactproxy stop, then redactproxy"}
	}
	if t := d.machine().explain(said); t != nil {
		return t
	}
	return nil
}
