package main

import (
	"cmp"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"redactproxy/internal/gitexec"
	"redactproxy/internal/launch"
	"redactproxy/internal/netproxy"
	"redactproxy/internal/vendor"
	"redactproxy/internal/window"
)

// proxiedCmd is launch -proxied: no sandbox, and this program is the proxy itself.
// It stays in the foreground as the console, as launch does.
func proxiedCmd(c launch.Config) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	signal.Ignore(syscall.SIGPIPE)
	out := screen{os.Stdout}
	r, err := launch.Proxied(ctx, c, deps(launch.Exec, out), launch.ProxiedDeps{Git: gitexec.Lister, Client: proxiedClient})
	if errors.Is(err, launch.ErrStopped) {
		fmt.Println("\nStopped. Nothing is left running.")
		return nil
	} else if err != nil {
		return err
	}
	fmt.Fprint(out, launch.ProxiedNotice+"\n"+addresses(r, os.Getenv))
	go func() {
		typed := typedIn(os.Stdin)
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
	r.Watch(ctx, out, notify)
	if err := r.Stop(); err != nil {
		return err
	}
	fmt.Println("\nStopped. An agent that still runs doesn't reach its model any more.")
	return nil
}

func proxiedClient(p *netproxy.Proxy, caFile string) (*http.Client, error) {
	var roots *x509.CertPool
	if caFile != "" {
		var err error
		if roots, err = readRoots("the network's CAs", caFile); err != nil {
			return nil, err
		}
	}
	return modelClient(p, roots, (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext), nil
}

// addresses says where the agent finds its model now.
func addresses(r *launch.ProxiedRun, getenv func(string) string) string {
	var b strings.Builder
	claude := "ANTHROPIC_BASE_URL=" + strings.TrimSuffix(r.URL, "/") + "/anthropic claude"
	if s := netproxy.FromEnv(getenv); s.URL != "" { // or the agent asks that proxy for this address
		claude = "NO_PROXY=" + window.ShellLine([]string{strings.TrimPrefix(cmp.Or(getenv("NO_PROXY"), getenv("no_proxy"))+",127.0.0.1", ",")}) + " " + claude
	}
	fmt.Fprintf(&b, "\nReady. Start Claude Code in another terminal window:\n\n  %s\n\nAnother agent gets the address of its model's maker as its base URL:\n\n", claude)
	for _, v := range vendor.Vendors {
		if v.ID != "claude-agent" { // Anthropic's address takes a subscription too
			fmt.Fprintf(&b, "  %-11s %s\n", v.ID, r.BaseURL(v))
		}
	}
	b.WriteString("\nThe agent keeps its own key. Keep these addresses to yourself: who has one can ask for your secrets' values. They stay the same for this project.\nLeave this window open: Ctrl-C stops it, and the agent reaches its model no longer.\n")
	return b.String()
}
