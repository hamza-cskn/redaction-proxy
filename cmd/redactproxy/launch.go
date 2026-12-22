package main

import (
	"bufio"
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
	"strings"
	"syscall"
	"time"

	"redactproxy/internal/alarm"
	"redactproxy/internal/launch"
	"redactproxy/internal/statedir"
)

// launchFlags parses the launcher's command line.
func launchFlags(args []string) (launch.Config, error) {
	fs := flag.NewFlagSet("launch", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var c launch.Config
	var mounts, sshKeys, env stringList
	fs.StringVar(&c.Workspace, "workspace", ".", "the workspace OpenCode works in; the sandbox sees a projection of it")
	fs.StringVar(&c.PolicyFile, "policy-file", "", "the gateway policy (JSON): mode, allow, passthrough, uninspected, registries, data_hosts (default: the public package registries)")
	fs.StringVar(&c.StateDir, "state-dir", "", "where the store, the CA and the compose file live (default ~/.redactproxy/<project>)")
	fs.StringVar(&c.ProxyImage, "proxy-image", launch.DefaultProxyImage, "the proxy image (make images)")
	fs.StringVar(&c.Agent, "agent", "", "the agent in the sandbox: opencode, with its TUI on this machine (default), or claude, Claude Code for an editor that speaks ACP (docs/acp.md)")
	fs.StringVar(&c.SandboxBase, "sandbox-base", "", "the agent's image; the CA is added on top (default redactproxy-opencode-base:2.2.7 from make images, or redactproxy-claude-base:0.115.1 from make image-claude)")
	fs.StringVar(&c.EnvFile, "env-file", "", "the sandbox's environment (NAME=value lines), scrubbed before use")
	fs.IntVar(&c.HostPort, "port", 7100, "the host loopback port for the TUI and the console")
	fs.Var(&mounts, "mount", "host-path:sandbox-path: a credential file the sandbox gets as a scrubbed copy, or a directory (a sibling repository, a shared library) it gets as the workspace is, a projection written back to (repeatable)")
	fs.Var(&sshKeys, "ssh-key", "an unencrypted SSH private key for the sandbox's ssh-agent socket (repeatable)")
	fs.StringVar(&c.SSHKnownHosts, "ssh-known-hosts", "", "a known_hosts file for the sandbox's ssh: host keys go as they are, names scrubbed")
	fs.StringVar(&c.UpstreamCA, "upstream-ca-file", "", "PEM certificates of private CAs for allowlisted hosts")
	fs.StringVar(&c.DeclaredFile, "declared-file", "", "declared secrets (a JSON array of exact strings, as discover -out writes) for the proxy; the sandbox never sees the file")
	fs.StringVar(&c.AllowedURL, "allowed-url", "", "an allowlisted HTTPS URL; the self-test checks which tools trust the CA with it")
	fs.Var(&env, "env", "the name of a variable of this environment the sandbox gets too, scrubbed (repeatable)")
	fs.StringVar(&c.DeclaredDomains, "declared-domains", "", "comma-separated domains whose names are secrets")
	fs.StringVar(&c.KubeContext, "kube-context", "", "a kubectl context whose Secrets are read into the store as declared values (this launch only)")
	fs.StringVar(&c.SandboxDockerfile, "sandbox-dockerfile", "", "Dockerfile lines (RUN, ENV) added to the sandbox's image: more tools; no secrets")
	fs.StringVar(&c.SandboxMemory, "sandbox-memory", "", "the sandbox's memory limit, like 16g, for a build that needs more (default 8g)")
	fs.BoolVar(&c.Forget, "forget", false, "forget the project's saved settings and answers before this launch")
	fs.BoolVar(&c.AnyFolder, "any-folder", false, "work in this folder though it is hardly a project (Downloads, a folder with many repositories), without asking; remembered")
	fs.BoolVar(&c.HomeCredentials, "home-credentials", false, "give the sandbox scrubbed copies of your home's credential files (~/.kube/config, ~/.npmrc, ...), and allow the hosts they name; remembered")
	if err := parseFlags(fs, args); err != nil {
		return c, err
	}
	// What the command line leaves out, the project's earlier launches
	// say (launch.Saved).
	c.Given = map[string]bool{}
	fs.Visit(func(f *flag.Flag) { c.Given[f.Name] = true })
	c.Env = env
	for _, p := range []*string{&c.Workspace, &c.PolicyFile, &c.StateDir, &c.EnvFile, &c.UpstreamCA, &c.SSHKnownHosts, &c.DeclaredFile, &c.SandboxDockerfile} {
		if *p != "" {
			abs, err := filepath.Abs(*p)
			if err != nil {
				return c, err
			}
			*p = abs
		}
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
// alarms and notices are printed here, never in the TUI (brief §5.1).
// Ctrl-C, or closing the terminal, stops the sandbox.
func launchCmd(args []string) error {
	c, err := launchFlags(args)
	if err != nil {
		return err
	}
	// A folder the sandbox never gets: nothing else matters then.
	home, _ := os.UserHomeDir()
	if _, err := launch.Folder(c, home); err != nil {
		return err
	}
	// What is missing is said before anything is asked or built.
	cs := launch.Preflight(context.Background(), c, launch.Deps{Run: launch.Exec, Getenv: os.Getenv})
	if _, fatal := printChecks(os.Stdout, cs, false); fatal > 0 {
		return errors.New("fix the above, then launch again; redactproxy doctor checks without starting anything")
	}
	// A closed terminal stops it as Ctrl-C does: no sandbox is left up
	// without its console.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	d := launch.Deps{Run: launch.Exec, Log: os.Stdout, Getenv: os.Getenv, Kubectl: kubectl, Home: home}
	if home != "" {
		d.Keys = launch.HostKeystore(runtime.GOOS, launch.Exec, filepath.Join(home, statedir.Home))
	}
	typed := lines{bufio.NewReader(os.Stdin)}
	if terminal(os.Stdin) {
		d.Ask = func(q string) bool { return typed.yes(ctx, os.Stdout, q) }
	}
	r, err := launch.Launch(ctx, c, d)
	if err != nil {
		return err
	}
	fmt.Printf("ready: %s. This terminal is the proxy's console; %s.\n", r.Project, launch.Commands)
	go func() {
		for line, ok := typed.next(ctx); ok; line, ok = typed.next(ctx) {
			if out := r.Command(line); out != "" {
				fmt.Println(out)
			}
		}
	}()
	r.Watch(ctx, os.Stdout, notify)
	fmt.Println("stopping", r.Project)
	return r.Down()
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

// resetCmd removes a sandbox's containers, volumes and state: for a store
// key that is lost or changed.
func resetCmd(args []string) error {
	fs := flag.NewFlagSet("reset", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	ws := fs.String("workspace", ".", "the workspace whose sandbox is removed")
	state := fs.String("state-dir", "", "its state directory (default ~/.redactproxy/<project>)")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	abs, err := filepath.Abs(*ws)
	if err != nil {
		return err
	}
	return launch.Reset(context.Background(), abs, *state, launch.Deps{Run: launch.Exec, Log: os.Stdout, Getenv: os.Getenv})
}
