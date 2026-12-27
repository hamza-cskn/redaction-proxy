package launch

import (
	"context"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/store"
)

// A mounted directory is a projection of its own: only the proxy binds the
// host's directory, the sandbox mounts the volume the proxy fills at the
// path the user gave, and what the image has there is never copied into
// it (it would be written back).
func TestComposeDirs(t *testing.T) {
	p := project()
	p.Dirs = map[string]string{"/src/api": "/home/u/api", "/mnt/lib": "/home/u/lib"}
	m := composeOf(t, p)
	proxy, sandbox := svc(m, "proxy"), svc(m, "sandbox")
	pm := mountsOf(proxy)
	if pm["/real-1"] != "bind:/home/u/lib:rw" || pm["/projection-1"] != "volume:projection-1:rw" ||
		pm["/real-2"] != "bind:/home/u/api:rw" || pm["/projection-2"] != "volume:projection-2:rw" {
		t.Fatalf("the proxy's mounts: %v", pm)
	}
	cmd := strs(proxy["command"])
	if !slices.Contains(cmd, "-dir=/real-1=/projection-1=/mnt/lib") || !slices.Contains(cmd, "-dir=/real-2=/projection-2=/src/api") {
		t.Fatalf("the proxy's command: %v", cmd)
	}
	if got := proxy["environment"].(map[string]any)["REDACTPROXY_CHOWN"]; got != "/projection /projection-1 /projection-2" {
		t.Fatalf("the volumes given to the launcher's user: %v", got)
	}
	sm := mountsOf(sandbox)
	if sm["/mnt/lib"] != "volume:projection-1:rw" || sm["/src/api"] != "volume:projection-2:rw" {
		t.Fatalf("the sandbox's mounts: %v", sm)
	}
	for target, v := range sm {
		if strings.Contains(v, "/home/u/lib") || strings.Contains(v, "/home/u/api") {
			t.Errorf("the sandbox mounts the host's directory at %s: %s", target, v)
		}
	}
	for _, v := range sandbox["volumes"].([]any) {
		mt := v.(map[string]any)
		if mt["target"] == "/mnt/lib" {
			if o, _ := mt["volume"].(map[string]any); o["nocopy"] != true {
				t.Errorf("the image's files would be copied into the projection: %v", mt)
			}
		}
	}
	for _, v := range []string{"projection-1", "projection-2"} {
		if _, ok := m["volumes"].(map[string]any)[v]; !ok {
			t.Errorf("no volume %s", v)
		}
	}
	for name, dirs := range map[string]map[string]string{
		"a relative path":           {"lib": "/home/u/lib"},
		"the root":                  {"/": "/home/u/lib"},
		"an unclean path":           {"/mnt/../lib": "/home/u/lib"},
		"the workspace":             {"/workspace": "/home/u/lib"},
		"inside the workspace":      {"/workspace/lib": "/home/u/lib"},
		"the sandbox's home":        {"/home/sandbox": "/home/u/lib"},
		"over the sandbox's home":   {"/home": "/home/u/lib"},
		"over the agent's socket":   {"/run": "/home/u/lib"},
		"over resolv.conf":          {"/etc": "/home/u/lib"},
		"a relative host directory": {"/mnt/lib": "lib"},
		"one inside another":        {"/mnt/lib": "/home/u/lib", "/mnt/lib/x": "/home/u/x"},
		"over a credential file":    {"/home/sandbox/.kube": "/home/u/lib"},
	} {
		p := project()
		p.Dirs = dirs
		if _, err := p.Compose(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func launchDirs(t *testing.T, home string, cfg Config) (string, *fakeDocker, error) {
	t.Helper()
	docker := &fakeDocker{}
	var log strings.Builder
	d := Deps{Run: docker.run, Log: &log, Getenv: func(string) string { return "" }, Keys: &memKeys{}, Home: home}
	cfg.ProxyImage, cfg.SandboxBase, cfg.Given = "proxy:t", "base:t", map[string]bool{"mount": true}
	_, err := Launch(context.Background(), cfg, d)
	return log.String(), docker, err
}

// What a mounted directory may not be, each with its reason: the home
// directory or what holds it, the state directory, the workspace or
// anything that overlaps it, another mounted directory, a linked worktree.
// Nothing is built or started.
func TestMountDirRefused(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	home, ws, state := filepath.Join(base, "home"), filepath.Join(base, "home", "work", "proj"), filepath.Join(base, "home", ".redactproxy", "proj")
	lib, worktree := filepath.Join(base, "home", "work", "lib"), filepath.Join(base, "home", "work", "wt")
	for _, d := range []string{ws + "/sub", state + "/trash", lib + "/inner", worktree} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write(t, worktree+"/.git", "gitdir: /elsewhere\n")
	if err := os.Symlink(ws, filepath.Join(base, "link")); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		mounts map[string]string
		why    string
	}{
		"the home directory":           {map[string]string{"/mnt/x": home}, "home directory"},
		"what holds the home":          {map[string]string{"/mnt/x": base}, "home directory"},
		"the root":                     {map[string]string{"/mnt/x": "/"}, "home directory"},
		"the state directory":          {map[string]string{"/mnt/x": state}, "state directory"},
		"inside the state directory":   {map[string]string{"/mnt/x": state + "/trash"}, "state directory"},
		"what holds the state":         {map[string]string{"/mnt/x": filepath.Dir(state)}, "state directory"},
		"the workspace":                {map[string]string{"/mnt/x": ws}, "overlaps the workspace"},
		"the workspace through a link": {map[string]string{"/mnt/x": filepath.Join(base, "link")}, "overlaps the workspace"},
		"what holds the workspace":     {map[string]string{"/mnt/x": filepath.Dir(ws)}, "overlaps the workspace"},
		"inside the workspace":         {map[string]string{"/mnt/x": ws + "/sub"}, "overlaps the workspace"},
		"one inside another":           {map[string]string{"/mnt/x": lib, "/mnt/y": lib + "/inner"}, "overlap"},
		"a linked worktree":            {map[string]string{"/mnt/x": worktree}, ".git is a file"},
		"into the workspace":           {map[string]string{"/workspace/lib": lib}, "sandbox path"},
		"a relative sandbox path":      {map[string]string{"lib": lib}, "sandbox path"},
		"a file inside it":             {map[string]string{"/mnt/x": lib, "/mnt/x/.netrc": worktree + "/.git"}, "inside the mounted directory"},
	} {
		log, docker, err := launchDirs(t, home, Config{Workspace: ws, StateDir: state, Mounts: c.mounts})
		if err == nil || !strings.Contains(err.Error(), c.why) || !strings.Contains(err.Error(), "-mount") {
			t.Errorf("%s: %v\n%s", name, err, log)
		}
		if slices.ContainsFunc(docker.cmds, func(c string) bool { return strings.Contains(c, "build") || strings.Contains(c, " up ") }) {
			t.Errorf("%s: something was built or started: %v", name, docker.cmds)
		}
	}
}

// A launch with a directory and a credential file: the directory is said,
// the proxy projects it, its configuration's secrets are in the store
// under its name in the sandbox, the file is a scrubbed copy as before,
// and the next launch, with no flag, has both again.
func TestLaunchMountDir(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	home, ws, state, lib := filepath.Join(base, "home"), filepath.Join(base, "proj"), filepath.Join(base, "state"), filepath.Join(base, "lib")
	write(t, ws+"/main.txt", "main\n")
	write(t, lib+"/.env", "DB_PASSWORD="+envSecret+"\n")
	write(t, lib+"/customer-4111111111111111.txt", "x\n")
	write(t, home+"/netrc", "machine git.corp.example login ci password "+npmToken+"\n")
	if err := os.Symlink(lib, filepath.Join(base, "lib-link")); err != nil {
		t.Fatal(err)
	}
	docker, keys := &fakeDocker{}, &memKeys{}
	var log strings.Builder
	d := Deps{Run: docker.run, Log: &log, Getenv: func(string) string { return "" }, Keys: keys, Home: home}
	cfg := Config{Workspace: ws, StateDir: state, ProxyImage: "proxy:t", SandboxBase: "base:t", Given: map[string]bool{"mount": true},
		Mounts: map[string]string{"/mnt/lib": filepath.Join(base, "lib-link"), "/home/sandbox/.netrc": home + "/netrc"}}
	check := func() {
		t.Helper()
		if _, err := Launch(context.Background(), cfg, d); err != nil {
			t.Fatal(err)
		}
		if got := log.String(); !strings.Contains(got, lib+" is the sandbox's /mnt/lib: a projection, as the workspace is\n") ||
			!strings.Contains(got, "Found 1 secret in the project's settings files") || !strings.Contains(got, "/mnt/lib/customer-4111111111111111.txt") {
			t.Fatalf("the launch said:\n%s", got)
		}
		b, _ := os.ReadFile(filepath.Join(state, "compose.json"))
		compose := string(b)
		for _, s := range []string{`"-dir=/real-1=/projection-1=/mnt/lib"`, `"source": "` + lib + `"`, homeFiles + "/.netrc", `"-workspace-real=/real"`} {
			if !strings.Contains(compose, s) {
				t.Errorf("the Compose file has no %s", s)
			}
		}
		// The credential file: a scrubbed copy, as without the directory.
		copies, _ := filepath.Glob(filepath.Join(state, "mounts", "*-.netrc"))
		if len(copies) != 1 {
			t.Fatalf("the file's copies: %v", copies)
		}
		if b, _ := os.ReadFile(copies[0]); !strings.Contains(string(b), "machine git.corp.example login ci password __redacted_") {
			t.Errorf("the sandbox's .netrc: %s", b)
		}
		// Beside the file's copy the folder has what the agent is told (agentNote), and
		// nothing of the directory.
		m, _ := filepath.Glob(filepath.Join(state, "mounts", "*"))
		m = slices.DeleteFunc(m, func(f string) bool { return filepath.Base(f) == agentNoteName })
		if len(m) != 1 {
			t.Errorf("the directory was copied: %v", m)
		}
		grepState(t, state, envSecret, npmToken)
	}
	check()
	saved, _ := os.ReadFile(filepath.Join(state, savedFile))
	if !strings.Contains(string(saved), `"/mnt/lib"`) || !strings.Contains(string(saved), `"/home/sandbox/.netrc"`) {
		t.Fatalf("saved: %s", saved)
	}
	// The value of the directory's .env is in the store, found there.
	key, _ := hex.DecodeString(keys.items[StoreKeyAccount])
	id, _ := containerID(state)
	st, err := store.Open(filepath.Join(state, "store.bin"), key, id)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(st.Entries(), func(e store.Entry) bool { return e.Value == envSecret && e.Ref == "/mnt/lib/.env" }) {
		t.Fatal("the directory's secret is not in the store under its name")
	}
	// The next launch, with no flag: the same.
	cfg.Mounts, cfg.Given = nil, nil
	log.Reset()
	check()
}
