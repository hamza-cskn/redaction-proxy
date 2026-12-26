package gitexec

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/alarm"
	"redactproxy/internal/database"
	"redactproxy/internal/detect"
	"redactproxy/internal/fsproj"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// projected is a repository the sandbox sees as a projection: git runs on
// the real one, and the server syncs the two around each command.
type projected struct {
	t          *testing.T
	s          *Server
	st         *store.Store
	real, proj string
	databases  *database.Book // what the files name, as the proxy has it
}

// newProjected commits files on main, lets prepare go on as the host, and
// projects the result.
func newProjected(t *testing.T, tree map[string]string, prepare func(p *projected)) *projected {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p := &projected{t: t, real: filepath.Join(dir, "real"), proj: filepath.Join(testkit.Volume(t), "proj")}
	for _, d := range []string{p.proj, filepath.Join(dir, "state")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	p.init(tree)
	if prepare != nil {
		prepare(p)
	}
	p.launch()
	return p
}

// newProjectedIn is newProjected for a repository in the directory dir of the
// workspace, which has one of its own.
func newProjectedIn(t *testing.T, dir string, tree map[string]string, prepare func(p *projected)) *projected {
	t.Helper()
	if dir == "." {
		return newProjected(t, tree, prepare)
	}
	var in *projected
	all := newProjected(t, map[string]string{"top.txt": "hello\n"}, func(p *projected) {
		in = &projected{t: t, real: filepath.Join(p.real, dir), proj: filepath.Join(p.proj, dir)}
		in.init(tree)
		prepare(in)
	})
	in.s, in.st = all.s, all.st
	return in
}

// init makes the real repository, with the files of tree on main.
func (p *projected) init(tree map[string]string) {
	p.t.Helper()
	if err := os.MkdirAll(p.real, 0o755); err != nil {
		p.t.Fatal(err)
	}
	p.host("init", "-q", "-b", "main")
	for f, c := range tree {
		p.write(p.real, f, c)
	}
	p.host("add", "-A")
	p.host("commit", "-q", "-m", "init")
}

// launch projects the repository and starts the server.
func (p *projected) launch() {
	t := p.t
	t.Helper()
	state := filepath.Join(filepath.Dir(p.real), "state")
	st, err := store.Open(filepath.Join(state, "store.bin"), bytes.Repeat([]byte{7}, 32), "c1")
	if err != nil {
		t.Fatal(err)
	}
	p.st = st
	eng := detect.New(st, readers)
	quiet := slog.New(slog.DiscardHandler)
	p.databases = database.NewBook(database.Config{})
	files, err := fsproj.New(fsproj.Config{Real: p.real, Proj: p.proj, State: state, Engine: eng, Store: st, Databases: p.databases.Names,
		Alarms: alarm.New(alarm.Config{Log: quiet}), Log: quiet,
		Git: func(ctx context.Context, args ...string) ([]byte, error) {
			return exec.CommandContext(ctx, "git", append([]string{"-C", p.real}, args...)...).Output()
		}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(files.Close)
	if err := files.Initial(context.Background()); err != nil {
		t.Fatal(err)
	}
	p.s = New(Config{WorkTree: p.real, Sandbox: p.proj, UserName: "Agent Smith", UserEmail: "smith@example.com",
		Sync: files.Sync, WhileGit: files.WhileGit, Secret: files.Secret, Ref: files.Ref, Reads: files.Reads, Stays: files.Stays, CleanOwn: files.CleanOwn, Log: quiet}, eng)
}

// relaunch is the next run: another process, with the store from the disk.
func (p *projected) relaunch() *projected {
	n := &projected{t: p.t, real: p.real, proj: testkit.Volume(p.t)}
	n.launch()
	return n
}

// host runs the user's own git on the real repository.
func (p *projected) host(args ...string) string {
	p.t.Helper()
	// Without what a commit starts in the background: its lock comes and goes
	// in .git/objects while the test looks.
	cmd := exec.Command("git", append([]string{"-c", "user.name=Host", "-c", "user.email=host@example.com",
		"-c", "gc.auto=0", "-c", "maintenance.auto=false"}, args...)...)
	cmd.Dir = p.real
	out, err := cmd.CombinedOutput()
	if err != nil {
		p.t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return string(out)
}

// git is the sandbox's git, run in the projection.
func (p *projected) git(args ...string) Reply {
	p.t.Helper()
	r := p.s.git(p.t, p.proj, args...)
	if r.Code != 0 {
		p.t.Fatalf("git %v: %+v", args, r)
	}
	return r
}

func (p *projected) write(root, f, content string) {
	p.t.Helper()
	path := filepath.Join(root, f)
	os.MkdirAll(filepath.Dir(path), 0o755)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		p.t.Fatal(err)
	}
}

func (p *projected) read(root, f string) string {
	p.t.Helper()
	b, err := os.ReadFile(filepath.Join(root, f))
	if err != nil {
		p.t.Fatal(err)
	}
	return string(b)
}

// The sandbox edits its projection and commits: the commit holds the real
// file, with the value wherever the sandbox kept or wrote its marker.
func TestProjectionCommitHoldsRealValues(t *testing.T) {
	token := testkit.GitHub(7201)
	p := newProjected(t, map[string]string{"deploy/app.env": "DEBUG=false\nGITHUB_TOKEN=" + token + "\n", "README.md": "hello\n"}, nil)
	seen := p.read(p.proj, "deploy/app.env")
	testkit.AssertNoLeak(t, seen, "the projection", token)
	mark := strings.TrimPrefix(strings.Split(seen, "\n")[1], "GITHUB_TOKEN=")
	if !strings.HasPrefix(mark, "__redacted_") {
		t.Fatalf("the projection: %q", seen)
	}
	// Right after the write, with no sync in between but the server's own.
	p.write(p.proj, "deploy/app.env", "DEBUG=true\nGITHUB_TOKEN="+mark+"\nMIRROR_TOKEN="+mark+"\n")
	p.write(p.proj, "src/new.go", "package src\n")
	if r := p.git("status", "--short"); !strings.Contains(r.Stdout, " M deploy/app.env") || !strings.Contains(r.Stdout, "?? src/") {
		t.Fatalf("status: %+v", r)
	}
	if r := p.git("diff"); !strings.Contains(r.Stdout, "+MIRROR_TOKEN="+mark) || !strings.Contains(r.Stdout, "+DEBUG=true") {
		t.Fatalf("diff: %+v", r)
	} else {
		testkit.AssertNoLeak(t, r.Stdout, "git diff", token)
	}
	p.git("add", "-A")
	p.git("commit", "-m", "debug on")
	want := "DEBUG=true\nGITHUB_TOKEN=" + token + "\nMIRROR_TOKEN=" + token + "\n"
	if got := p.host("show", "HEAD:deploy/app.env"); got != want {
		t.Fatalf("the commit holds %q, want %q", got, want)
	}
	if got := p.host("log", "-1", "--format=%an <%ae> %s"); got != "Agent Smith <smith@example.com> debug on\n" {
		t.Fatalf("the commit: %q", got)
	}
	if got := p.host("status", "--porcelain"); got != "" {
		t.Fatalf("the host's status after the commit: %q", got)
	}
	// The sandbox reads its own commit as it reads the file.
	if r := p.git("show", "HEAD:deploy/app.env"); r.Stdout != p.read(p.proj, "deploy/app.env") {
		t.Fatalf("git show: %q, the projection: %q", r.Stdout, p.read(p.proj, "deploy/app.env"))
	}
	// From a subdirectory, and the top is the sandbox's path.
	if r := p.s.git(t, filepath.Join(p.proj, "src"), "rev-parse", "--show-toplevel", "--show-prefix"); r.Stdout != p.proj+"\nsrc/\n" {
		t.Fatalf("rev-parse in src: %+v", r)
	}
}

// After an update the agent's session goes on with markers that no file has any
// more: other rules took a word for a token (store.SetRules). What it writes
// with one is committed with the word, and git shows that as the file does.
func TestProjectionCommitAfterAnUpdate(t *testing.T) {
	var mark string
	p := newProjected(t, map[string]string{"a.go": "// all characters count\n"}, func(p *projected) {
		st, err := store.Open(filepath.Join(filepath.Dir(p.real), "state", "store.bin"), bytes.Repeat([]byte{7}, 32), "c1")
		if err != nil {
			t.Fatal(err)
		}
		st.SetRules("others")
		mark, _ = st.Register("characters", marker.Token, store.Origin{Source: store.SourceFile, Ref: "README.md", Rule: "slack-webhook"})
		if err := st.Flush(); err != nil {
			t.Fatal(err)
		}
	})
	if got := p.read(p.proj, "a.go"); got != "// all characters count\n" {
		t.Fatalf("the projection: %q", got)
	}
	p.write(p.proj, "a.go", "// all "+mark+" count\n// some "+mark+" more\n")
	if r := p.git("diff"); !strings.Contains(r.Stdout, "\n+// some characters more") || strings.Contains(r.Stdout, "\n-//") {
		t.Errorf("diff: %s", r.Stdout)
	}
	p.git("commit", "-q", "-am", "more")
	if got := p.host("show", "HEAD:a.go"); got != "// all characters count\n// some characters more\n" {
		t.Errorf("committed: %q", got)
	}
}

// Another branch's files reach the sandbox redacted, secrets no scrub has
// seen included.
func TestProjectionCheckoutReprojects(t *testing.T) {
	token, other := testkit.GitHub(7202), testkit.GitHub(7203)
	p := newProjected(t, map[string]string{"deploy/app.env": "GITHUB_TOKEN=" + token + "\n", "README.md": "main\n"}, func(p *projected) {
		p.host("checkout", "-q", "-b", "other")
		p.write(p.real, "deploy/app.env", "GITHUB_TOKEN="+other+"\n")
		p.write(p.real, "docs/other.md", "only here\n")
		p.write(p.real, "README.md", "other\n")
		p.host("rm", "-q", "--cached", "README.md")
		p.host("add", "-A")
		p.host("commit", "-q", "-m", "other")
		p.host("checkout", "-q", "main")
	})
	onMain := p.read(p.proj, "deploy/app.env")
	p.git("checkout", "other")
	if got := p.read(p.real, "deploy/app.env"); got != "GITHUB_TOKEN="+other+"\n" {
		t.Fatalf("the real file on other: %q", got)
	}
	seen := p.read(p.proj, "deploy/app.env")
	if !strings.HasPrefix(seen, "GITHUB_TOKEN=__redacted_") || seen == onMain {
		t.Fatalf("the projection on other: %q (on main: %q)", seen, onMain)
	}
	if got := p.read(p.proj, "README.md") + p.read(p.proj, "docs/other.md"); got != "other\nonly here\n" {
		t.Fatalf("the projection on other: %q", got)
	}
	filepath.WalkDir(p.proj, func(path string, d os.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			b, _ := os.ReadFile(path)
			testkit.AssertNoLeak(t, string(b), path, token, other)
		}
		return nil
	})
	// And back: the file only the other branch has is gone.
	p.git("switch", "-")
	if got := p.read(p.proj, "deploy/app.env"); got != onMain {
		t.Fatalf("the projection back on main: %q, want %q", got, onMain)
	}
	if _, err := os.Stat(filepath.Join(p.proj, "docs", "other.md")); err == nil {
		t.Fatal("the other branch's file is still projected")
	}
}

// The history of a secret file shows markers, never a value.
func TestProjectionLogShowsMarkers(t *testing.T) {
	first, second := testkit.GitHub(7204), testkit.GitHub(7205)
	p := newProjected(t, map[string]string{".env": "API_TOKEN=" + first + "\n"}, func(p *projected) {
		p.write(p.real, ".env", "API_TOKEN="+second+"\n")
		p.host("commit", "-q", "-am", "rotate")
	})
	r := p.git("log", "-p", "--", ".env")
	if !strings.Contains(r.Stdout, "-API_TOKEN=__redacted_") || !strings.Contains(r.Stdout, "+API_TOKEN=__redacted_") {
		t.Fatalf("log -p: %+v", r)
	}
	testkit.AssertNoLeak(t, r.Stdout+r.Stderr, "git log -p", first, second)
	if !strings.Contains(r.Stdout, strings.TrimSpace(p.read(p.proj, ".env"))) {
		t.Fatalf("log -p doesn't show the current value as the projection does: %+v", r)
	}
}

// Undoing an edit and the stash, through the real working tree and back.
func TestProjectionRestoreAndStash(t *testing.T) {
	token := testkit.GitHub(7206)
	p := newProjected(t, map[string]string{"config.env": "MODE=a\nGITHUB_TOKEN=" + token + "\n"}, nil)
	clean := p.read(p.proj, "config.env")
	edited := strings.Replace(clean, "MODE=a", "MODE=b", 1)
	p.write(p.proj, "config.env", edited)
	p.git("stash")
	if got := p.read(p.proj, "config.env"); got != clean {
		t.Fatalf("after stash: %q", got)
	}
	p.git("stash", "pop")
	if got := p.read(p.proj, "config.env"); got != edited {
		t.Fatalf("after stash pop: %q", got)
	}
	if got := p.read(p.real, "config.env"); got != "MODE=b\nGITHUB_TOKEN="+token+"\n" {
		t.Fatalf("the real file after stash pop: %q", got)
	}
	p.git("restore", "config.env")
	if got := p.read(p.proj, "config.env"); got != clean {
		t.Fatalf("after restore: %q", got)
	}
}

// A secret file the repository ignores is not forced into a commit.
func TestProjectionForcedAddOfIgnoredSecret(t *testing.T) {
	token := testkit.GitHub(7207)
	p := newProjected(t, map[string]string{".gitignore": ".env\nbuild/\n"}, func(p *projected) {
		p.write(p.real, ".env", "API_TOKEN="+token+"\n")
		p.write(p.real, "build/out.txt", "built\n")
	})
	for _, args := range [][]string{{"add", "-f", ".env"}, {"add", "--force", "."}, {"add", "-f", "-A"}} {
		if r := p.s.git(t, p.proj, args...); r.Code != refused || !strings.Contains(r.Stderr, ".env is a secret file") {
			t.Fatalf("git %v: %+v", args, r)
		}
	}
	p.git("add", "-f", "build/out.txt")
	if got := p.host("diff", "--cached", "--name-only"); got != "build/out.txt\n" {
		t.Fatalf("staged: %q", got)
	}
}

// A format puts what the sandbox likes around a value. An address is hidden in
// what git prints then, also as a piece of an open one (the multicast
// 234.120.5.6) and where it would be a number of a drawing, which it is in a
// file.
func TestFormatAroundAnAddress(t *testing.T) {
	const addr = "34.120.5.6"
	p := newProjected(t, map[string]string{"hosts.txt": "db " + addr + "\n"}, func(p *projected) {
		p.host("commit", "-q", "--allow-empty", "-m", addr, "-m", "is the new database")
	})
	for _, format := range []string{"%s %b", "2%s %b", "23%s %b", "%s/2 %b", "d=\"M%s\" %b", "<polygon points=\"1 %s\"/> %b"} {
		out := p.git("log", "-1", "--format="+format).Stdout
		if strings.Contains(out, addr) || !strings.Contains(out, "is the new database") {
			t.Errorf("--format=%s prints %q", format, out)
		}
	}
}
