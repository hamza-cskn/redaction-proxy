package launch

import (
	"context"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
)

// The TUI's container has what draws the TUI and nothing to steal or to
// break: no workspace, no way out, no rights, and the password not on the
// command line.
func TestTUIContainer(t *testing.T) {
	state := t.TempDir() + "/a,b"
	u := UI{Port: 7105, Password: "f00dfeedcafe", Base: "base:1", Project: "rp-x-123456", StateDir: state}
	env := map[string]string{"TERM": "xterm-kitty", "LANG": "de_DE.UTF-8", "ANTHROPIC_API_KEY": "k", "HOME": "/home/me"}
	c, err := u.Container("/home/me/my shop", 501, 20, func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	line := strings.Join(c.Args, " ")
	for _, want := range []string{"run --rm -it ", " --name " + c.Name + " ", " --network rp-x-123456-tui ", " --dns 192.0.2.1 ", " --read-only ", " --cap-drop ALL ",
		" --security-opt no-new-privileges ", " --user 501:20 ", " -w /home/me/my shop ", " --pull never ", " -e TERM -e LANG ",
		` --mount type=bind,"source=` + state + `/tui",target=/tui `, " --entrypoint opencode base:1 --server http://proxy:7100"} {
		if !strings.Contains(line, want) {
			t.Errorf("no %q in: docker %s", want, line)
		}
	}
	if n := strings.Count(line, "source="); n != 1 || strings.Contains(line, "-v ") || strings.Contains(line, "docker.sock") {
		t.Errorf("more than its settings is mounted: %s", line)
	}
	if strings.Contains(line, u.Password) || strings.Contains(line, "ANTHROPIC") || !slices.Equal(c.Env, []string{"OPENCODE_PASSWORD=f00dfeedcafe"}) {
		t.Errorf("%q, docker %s", c.Env, line)
	}
	if fi, err := os.Stat(state + "/tui"); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("the settings' folder: %v", err)
	}
	if again, _ := u.Container("/w", 501, 20, os.Getenv); again.Name == c.Name {
		t.Error("two windows have containers of one name")
	}
}

// The network for the TUI joins the proxy once its firewall is up, and goes
// with the sandbox, after the windows on it. A sandbox for an editor has none.
func TestTUINetwork(t *testing.T) {
	at := func(cmds []string, part string) int {
		return slices.IndexFunc(cmds, func(s string) bool { return strings.Contains(s, part) })
	}
	docker := &fakeDocker{}
	var later []string
	run := func(ctx context.Context, in io.Reader, env []string, name string, args ...string) ([]byte, error) {
		line := strings.Join(args, " ")
		later = append(later, line)
		if strings.HasPrefix(line, "ps -q --filter label=redactproxy.tui=") {
			return []byte("aa\nbb\n"), nil
		}
		return docker.run(ctx, in, env, name, args...)
	}
	r, err := Launch(context.Background(), Config{Workspace: t.TempDir(), StateDir: t.TempDir(), ProxyImage: "proxy:t", SandboxBase: "base:t"},
		Deps{Run: run, Log: io.Discard, Getenv: func(string) string { return "" }, Keys: &memKeys{}})
	if err != nil {
		t.Fatal(err)
	}
	up, made, joined, tested := at(later, " up "), at(later, "network create -d macvlan --internal --label redactproxy.tui="), at(later, "network connect --alias proxy "+tuiNetwork(r.Project)+" 0123456789ab"), at(later, "selftest")
	if up < 0 || made < up || joined < made || tested < joined {
		t.Errorf("up %d, made %d, joined %d, tested %d:\n%s", up, made, joined, tested, strings.Join(later, "\n"))
	}
	later = nil
	if err := r.Down(); err != nil {
		t.Fatal(err)
	}
	ended, down, gone := at(later, "stop -t 3 aa bb"), at(later, " down -t 10"), at(later, "network rm "+tuiNetwork(r.Project))
	if ended < 0 || down < ended || gone < down {
		t.Errorf("ended %d, down %d, gone %d:\n%s", ended, down, gone, strings.Join(later, "\n"))
	}
}
