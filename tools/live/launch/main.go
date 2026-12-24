// launch: the live-test harness. "up" calls launch.Launch (the same
// code "redactproxy launch" runs) with extra Compose files, writes what the
// test needs to run.json and leaves the containers up. "down" is Reset.
// -home, -yes and -key-dir stand in for what "redactproxy launch" takes
// from the user's home directory, terminal and keychain.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"redactproxy/internal/launch"
)

type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(s string) error { *l = append(*l, s); return nil }

func main() {
	var c launch.Config
	var mounts, keys, extra list
	out := flag.String("out", "run.json", "")
	flag.StringVar(&c.Workspace, "workspace", "", "")
	flag.StringVar(&c.PolicyFile, "policy-file", "", "")
	flag.StringVar(&c.StateDir, "state-dir", "", "")
	flag.StringVar(&c.ProxyImage, "proxy-image", "", "")
	flag.StringVar(&c.SandboxBase, "sandbox-base", "", "")
	flag.StringVar(&c.EnvFile, "env-file", "", "")
	flag.StringVar(&c.DeclaredFile, "declared-file", "", "")
	flag.StringVar(&c.UpstreamCA, "upstream-ca-file", "", "")
	flag.StringVar(&c.SSHKnownHosts, "ssh-known-hosts", "", "")
	flag.StringVar(&c.SandboxDockerfile, "sandbox-dockerfile", "", "")
	flag.BoolVar(&c.NoTools, "no-tools", false, "")
	flag.IntVar(&c.HostPort, "port", 7100, "")
	flag.Var(&mounts, "mount", "host:sandbox")
	flag.Var(&keys, "ssh-key", "")
	flag.Var(&extra, "extra", "")
	home := flag.String("home", "", "a home directory whose credential files are offered")
	yes := flag.Bool("yes", false, "give them to the sandbox (-home-credentials)")
	keyDir := flag.String("key-dir", "", "keep the store key in a key file here")
	flag.Parse()
	c.SSHKeys, c.Extra = keys, extra
	c.Given = map[string]bool{}
	flag.Visit(func(f *flag.Flag) { c.Given[f.Name] = true })
	c.Mounts = map[string]string{}
	for _, m := range mounts {
		i := strings.LastIndexByte(m, ':')
		c.Mounts[m[i+1:]] = m[:i]
	}
	d := launch.Deps{Run: launch.Exec, Log: os.Stdout, Getenv: os.Getenv, Home: *home}
	c.HomeCredentials = *yes
	if *keyDir != "" {
		d.Keys = launch.KeyFile{Dir: *keyDir}
	}
	if flag.Arg(0) == "down" {
		if _, err := launch.Reset(context.Background(), c.Workspace, c.StateDir, true, d); err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		return
	}
	r, err := launch.Launch(context.Background(), c, d)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	b, _ := json.Marshal(map[string]any{"project": r.Project, "compose": r.ComposeFile, "console_token": r.ConsoleToken})
	os.WriteFile(*out, b, 0o600)
}
