package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"redactproxy/internal/alarm"
	"redactproxy/internal/launch"
	"redactproxy/internal/linuxbuild"
	"redactproxy/internal/statedir"
	"redactproxy/internal/window"

	"golang.org/x/term"
)

// launchFlags parses the launcher's command line.
func launchFlags(args []string) (launch.Config, error) {
	fs := newFlags("launch")
	var c launch.Config
	var mounts, sshKeys, env stringList
	fs.StringVar(&c.Workspace, "workspace", ".", "the workspace OpenCode works in; the sandbox sees a projection of it")
	fs.StringVar(&c.PolicyFile, "policy-file", "", "the gateway policy (JSON): mode, allow, downloads, passthrough, uninspected, registries, data_hosts, public_github (default: the public package registries, and GitHub for downloads without a login)")
	fs.BoolVar(&c.Paranoid, "paranoid", false, "hide what is only perhaps a secret too: the policy's mode is paranoid for this launch, whatever its file says, and the rest of it stays (docs/opencode.md, \"Paranoid mode\")")
	fs.BoolVar(&c.Proxied, "proxied", false, "start no sandbox: your own agent runs on this computer, with your real secrets and the whole network, and only what it sends to its model is searched for secrets; for this launch, never remembered (docs/opencode.md, \"Proxied mode\")")
	fs.StringVar(&c.StateDir, "state-dir", "", "where the store, the CA and the compose file live (default ~/.redactproxy/<project>)")
	fs.StringVar(&c.ProxyImage, "proxy-image", "", "the proxy's image (default: made of this very program; one built in a checkout that can't be: "+launch.CheckoutProxyImage+", from make images)")
	fs.StringVar(&c.Agent, "agent", "", "the agent in the sandbox: opencode, in a window of its own (default), or claude, Claude Code for an editor that speaks ACP (docs/acp.md)")
	fs.StringVar(&c.SandboxBase, "sandbox-base", "", "the agent's image; the CA is added on top (default redactproxy-opencode-base:2.2.7 or redactproxy-claude-base:0.115.1, made at the first launch)")
	fs.StringVar(&c.EnvFile, "env-file", "", "the sandbox's environment (NAME=value lines), scrubbed before use")
	fs.IntVar(&c.HostPort, "port", 7100, "the host loopback port for the TUI and the console; without this flag the next free one when it is taken")
	fs.Var(&mounts, "mount", "host-path:sandbox-path: a credential file the sandbox gets as a scrubbed copy, or a directory (a sibling repository, a shared library) it gets as the workspace is, a projection written back to (repeatable)")
	fs.Var(&sshKeys, "ssh-key", "an unencrypted SSH private key for the sandbox's ssh-agent socket (repeatable)")
	fs.StringVar(&c.SSHKnownHosts, "ssh-known-hosts", "", "a known_hosts file for the sandbox's ssh: host keys go as they are, names scrubbed")
	fs.StringVar(&c.UpstreamCA, "upstream-ca-file", "", "PEM certificates of private CAs for allowlisted hosts")
	fs.StringVar(&c.DeclaredFile, "declared-file", "", "declared secrets (a JSON array of exact strings, as discover -out writes) for the proxy; the sandbox never sees the file")
	fs.StringVar(&c.AllowedURL, "allowed-url", "", "an allowlisted HTTPS URL; the self-test checks which tools trust the CA with it")
	fs.Var(&env, "env", "the name of a variable of this environment the sandbox gets too, scrubbed (repeatable)")
	fs.StringVar(&c.DeclaredDomains, "declared-domains", "", "comma-separated domains whose names are secrets")
	fs.StringVar(&c.KubeContext, "kube-context", "", "a kubectl context whose Secrets are read into the store as declared values (this launch only)")
	fs.StringVar(&c.SandboxDockerfile, "sandbox-dockerfile", "", "Dockerfile lines (RUN, ENV, COPY --from) added to the sandbox's image, for tools that the project's files don't ask for; no secrets")
	fs.BoolVar(&c.NoTools, "no-tools", false, "don't bring the languages and tools that the project's files ask for (go.mod, pom.xml, .nvmrc, ...) into the sandbox; remembered (-no-tools=false brings them again)")
	fs.StringVar(&c.SandboxMemory, "sandbox-memory", "", "the sandbox's memory limit, like 16g, for a build that needs more (default 8g)")
	fs.BoolVar(&c.Forget, "forget", false, "forget the project's saved settings and answers before this launch")
	fs.BoolVar(&c.AnyFolder, "any-folder", false, "work in this folder though it is hardly a project (Downloads, a folder with many repositories), without asking; remembered")
	fs.BoolVar(&c.NoWindow, "no-window", false, "don't open OpenCode in a second window, only say how; remembered (-no-window=false opens it again)")
	fs.BoolVar(&c.HomeCredentials, "home-credentials", false, "give the sandbox scrubbed copies of your home's credential files (~/.kube/config, ~/.npmrc, ...), and allow the hosts they name; remembered")
	if err := parseFlags(fs, args); err != nil {
		return c, err
	}
	// What the command line leaves out, the project's earlier launches
	// say (launch.Saved).
	c.Given = map[string]bool{}
	fs.Visit(func(f *flag.Flag) { c.Given[f.Name] = true })
	c.Env = env
	if err := absolute(&c.Workspace, &c.PolicyFile, &c.StateDir, &c.EnvFile, &c.UpstreamCA, &c.SSHKnownHosts, &c.DeclaredFile, &c.SandboxDockerfile); err != nil {
		return c, err
	}
	c.Workspace = launch.OnDisk(c.Workspace)
	for _, k := range sshKeys {
		abs, err := filepath.Abs(k)
		if err != nil {
			return c, err
		}
		c.SSHKeys = append(c.SSHKeys, abs)
	}
	for _, m := range mounts {
		i := strings.LastIndexByte(m, ':')
		if i <= 0 || i == len(m)-1 {
			return c, fmt.Errorf("launch: -mount %q: want host-path:sandbox-path", m)
		}
		host, err := filepath.Abs(m[:i])
		if err != nil {
			return c, err
		}
		if c.Mounts == nil {
			c.Mounts = map[string]string{}
		}
		c.Mounts[m[i+1:]] = host
	}
	return c, nil
}

// launchCmd starts a sandbox and stays in the foreground as its console:
// alarms and notices are printed here, never in the TUI.
// Ctrl-C, or closing the terminal, stops the sandbox.
func launchCmd(args []string) error {
	c, err := launchFlags(args)
	if err != nil {
		return err
	}
	if c.Proxied {
		return proxiedCmd(c)
	}
	// A folder the sandbox never gets: nothing else matters then.
	home, _ := os.UserHomeDir()
	if _, err := launch.Folder(c, home); err != nil {
		return err
	}
	// A closed terminal stops it as Ctrl-C does: no sandbox is left up
	// without its console. Nor does a pipe that is closed first end the
	// launcher before it has: "launch | tee log", stopped with Ctrl-C.
	closed, release := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGHUP)
	defer release()
	ctx, stop := signal.NotifyContext(closed, os.Interrupt)
	defer stop()
	signal.Ignore(syscall.SIGPIPE)
	out := screen{os.Stdout}
	d := deps(launch.Exec, out)
	typed := typedIn(os.Stdin)
	person := terminal(os.Stdin)
	if person {
		d.Ask = func(q string) bool { return typed.yes(ctx, out, q) }
		d.Fine = func(ctx context.Context, q string) bool { return typed.fine(ctx, out, q) }
		d.Line = func(ctx context.Context, q string) string { return typed.line(ctx, out, q) }
		d.Secret = func(ctx context.Context, q string) (string, error) { return secret(ctx, os.Stdout, q) }
	}
	// What is missing is said before anything is asked or built.
	var r *launch.Running
	if err = checked(ctx, c, d, typed, person); err == nil {
		r, err = launch.Launch(ctx, c, d)
	}
	if errors.Is(err, launch.ErrStopped) {
		fmt.Println("\nStopped. Nothing is left running.")
		return nil
	} else if err != nil {
		return err
	}
	opened := ""
	if len(r.TUI) > 0 && !r.NoWindow && person && terminal(os.Stdout) {
		if w, err := window.Open(ctx, here(), forWindow(r, os.Getenv)); err == nil {
			opened, r.Back = w.Name, w.Back
		}
	}
	fmt.Fprint(out, ready(r, opened))
	left, gone := attend(ctx, stop, closed, r, typed, person)
	if gone == nil {
		fmt.Println("\nStopping the sandbox ...")
	}
	if err := r.Down(); err != nil {
		return err
	}
	switch left = r.Left(left); {
	case left.Any():
		fmt.Fprintln(out, "Stopped. "+left.Stopped())
	case gone == nil:
		fmt.Println("Stopped. Your project stays as it is.")
	}
	return gone
}

// attend is the console's time. It ends when the user stops the sandbox, or with
// the reason why that is gone. closed: this program has to end, whoever is there.
// A stop that would lose what the sandbox wrote is asked about first, where
// somebody can answer. left is what can't be written at the end.
func attend(ctx context.Context, stop func(), closed context.Context, r *launch.Running, typed *lines, person bool) (left launch.Unwritten, gone error) {
	out := screen{os.Stdout}
	for {
		heard := make(chan struct{})
		go func() {
			defer close(heard)
			for line, ok := typed.next(ctx); ok; line, ok = typed.next(ctx) {
				if slices.Contains([]string{"stop", "exit", "quit"}, strings.TrimSpace(line)) {
					stop()
					return
				}
				if said := r.Command(line); said != "" {
					fmt.Fprintln(out, said)
				}
			}
		}()
		if gone = r.Watch(ctx, out, notify); gone != nil {
			return left, gone
		}
		select {
		case <-heard:
		case <-time.After(patience): // the proxy doesn't answer what was typed last
			return left, nil
		}
		left = r.Unwritten()
		if !left.Lost() || !person || closed.Err() != nil {
			return left, nil
		}
		ctx, stop = signal.NotifyContext(closed, os.Interrupt)
		defer stop()
		if !typed.stay(ctx, out, "\n"+left.Question()) {
			return left, nil
		}
		fmt.Fprintln(out, "It goes on. You are told here when it is written.")
	}
}

// patience is how long a stop waits for the last command that was typed.
var patience = 5 * time.Second

// deps is what the launcher's commands work with on this computer.
func deps(run launch.Runner, out io.Writer) launch.Deps {
	home, _ := os.UserHomeDir()
	here := machine()
	d := launch.Deps{Run: run, Lines: launch.ExecLines, Log: out, Getenv: os.Getenv, Kubectl: kubectl, Home: home,
		PortFree: launch.PortFree, LinuxBuild: linuxBuild, FreeSpace: freeSpace, Machine: here, TryModel: tryModel}
	if home != "" {
		d.Vault = launch.HostVault(here, run, filepath.Join(home, statedir.Home))
		d.Keys = launch.HostKeystore(here.OS, run, filepath.Join(home, statedir.Home))
	}
	return d
}

// For tests: this program for Linux, the computer it runs on, and what is
// free on its disk (nil: look).
var (
	linuxBuild = linuxbuild.Binary
	machine    = launch.ThisMachine
	freeSpace  func(dir string) (int64, bool)
	// again is how long is waited before Docker is asked once more.
	again = 2 * time.Second
	// tryModel: a start looks from here whether the model can be reached.
	tryModel = true
)

// checked prints what a launch misses here, all at once. A Docker that is
// only not started is started, if the user says so.
func checked(ctx context.Context, c launch.Config, d launch.Deps, typed *lines, person bool) error {
	cs := launch.Preflight(ctx, c, d, false)
	if start := cs[0].Start; start != nil && person && typed.fine(ctx, screen{os.Stdout}, cs[0].Problem+". Start it now?") {
		fmt.Println("Waiting for Docker, which can take a minute ...")
		if out, err := d.Run(ctx, nil, nil, start[0], start[1:]...); err != nil {
			fmt.Printf("%s failed: %s\n", strings.Join(start, " "), strings.TrimSpace(string(out)))
		} else {
			quiet := d // it is waited for already
			quiet.Log = nil
			for end := time.Now().Add(3 * time.Minute); ctx.Err() == nil && time.Now().Before(end) && quiet.Docker(ctx).Problem != ""; {
				select {
				case <-ctx.Done():
				case <-time.After(again):
				}
			}
		}
		cs = launch.Preflight(ctx, c, d, false)
	}
	if ctx.Err() != nil {
		return launch.ErrStopped
	}
	if _, fatal := printChecks(screen{os.Stdout}, cs, false); fatal > 0 {
		return errors.New("do what stands after \"fix:\", then type the same again")
	}
	return nil
}

// ready is what the console says when the sandbox is up: what to do next,
// and what this window is for. opened is where OpenCode's was opened, if so.
func ready(r *launch.Running, opened string) string {
	const stay = "Leave this window open: the proxy asks you here when it needs you. Ctrl-C stops everything.\n"
	line := "\n\n  " + byHand(r.TUI) + "\n\n"
	switch {
	case len(r.TUI) == 0:
		return "\nReady. " + stay
	case opened == "":
		return "\nReady. To work with OpenCode, open a new terminal window and type:" + line + stay
	}
	return "\nReady. Work with OpenCode in " + opened + ", which opens now. " + stay + "If it doesn't, open a terminal window yourself and type:" + line
}

// forWindow is the command for the window that opens by itself: with where
// the state is, and which Docker is meant, if this terminal's environment
// says so and that one's may not.
func forWindow(r *launch.Running, getenv func(string) string) []string {
	var command []string
	for _, v := range []string{"DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "DOCKER_CERT_PATH", "DOCKER_TLS_VERIFY"} {
		if s := getenv(v); s != "" {
			command = append(command, v+"="+s)
		}
	}
	if len(command) > 0 {
		command = append([]string{"env"}, command...)
	}
	return append(append(append(command, self()), r.Window()...), "-hold")
}

// here is what tells how to open a window on this computer.
var here = func() window.Here {
	m := machine()
	cols, rows, _ := term.GetSize(int(os.Stdout.Fd()))
	return window.Here{OS: m.OS, WSL: m.WSL, Getenv: os.Getenv, Rows: rows, Cols: cols, Has: func(p string) bool { _, err := exec.LookPath(p); return err == nil }}
}

// self is this program's own path: a new window may not find it by name.
func self() string {
	exe, err := os.Executable()
	if err != nil {
		return "redactproxy"
	}
	return exe
}

// notify shows an alarm, or a request that waits for approval, as a
// desktop notification, where there is one. Whether it shows never
// matters to the console, and it is not waited for: while a few are on
// their way, a further one is left out.
func notify(e alarm.Event) {
	args := notifyArgs(runtime.GOOS, launch.Describe(e))
	p, err := exec.LookPath(args[0])
	if err != nil {
		return
	}
	select {
	case notifying <- struct{}{}:
	default:
		return
	}
	go func() {
		defer func() { <-notifying }()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		exec.CommandContext(ctx, p, args[1:]...).Run()
	}()
}

var notifying = make(chan struct{}, 4)

// notifyArgs is the command that shows text as a notification: osascript
// on macOS, notify-send elsewhere. The text is an argument of its own, the
// script's argv on macOS, never a part of the script.
func notifyArgs(goos, text string) []string {
	if goos == "darwin" {
		return []string{"osascript", "-e", "on run argv", "-e", `display notification (item 1 of argv) with title "redaction proxy"`, "-e", "end run", text}
	}
	return []string{"notify-send", "-u", "critical", "redaction proxy", text}
}
