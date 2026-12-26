package launch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/tools"
)

// dockerd is a Docker with images: what each is made of, and what stands on
// what. A build fails where fail says so, by a part of the Dockerfile.
type dockerd struct {
	t      *testing.T
	images map[string]*fakeImage
	unused []*fakeImage // without a name
	fail   map[string]string
	free   int64
	built  []string // the lines of each build, without those of every one
	busy   *fakeImage
}

type fakeImage struct {
	id     string
	labels []string
}

func newDockerd(t *testing.T) *dockerd {
	return &dockerd{t: t, images: map[string]*fakeImage{opencodeBase: {id: "sha256:base"}}, fail: map[string]string{}, free: 100 << 30}
}

func (f *dockerd) deps(log io.Writer) Deps {
	return Deps{Run: f.run, Log: log, Machine: ubuntu, Getenv: func(string) string { return "" }, FreeSpace: func(string) (int64, bool) { return f.free, true }}
}

func (f *dockerd) run(ctx context.Context, _ io.Reader, _ []string, _ string, args ...string) ([]byte, error) {
	last := args[len(args)-1]
	switch strings.Join(args[:2], " ") {
	case "info --format":
		return []byte(`{"ServerVersion":"29.0.0","OSType":"linux","DockerRootDir":"/var/lib/docker"}`), nil
	case "image inspect":
		if i := f.images[last]; i != nil {
			return []byte(i.id + "\n"), nil
		}
		return []byte("Error: No such image: " + last), errors.New("exit status 1")
	case "image ls":
		return f.list(args), nil
	case "image rm":
		if i := f.images[last]; i != nil {
			delete(f.images, last)
			return nil, nil
		}
		f.unused = slices.DeleteFunc(f.unused, func(i *fakeImage) bool { return i.id == last && i != f.busy })
		return nil, nil
	}
	if args[0] != "build" {
		f.t.Errorf("unexpected: %q", args)
		return nil, errors.New("exit status 1")
	}
	return f.build(args, last)
}

// list is "image ls" with a repository or filters.
func (f *dockerd) list(args []string) []byte {
	var out []string
	label, dangling := "", slices.Contains(args, "dangling=true")
	for _, a := range args {
		if l, ok := strings.CutPrefix(a, "label="); ok {
			label = l
		}
	}
	for tag, i := range f.images {
		repo, _, _ := strings.Cut(tag, ":")
		if !dangling && (label != "" && slices.Contains(i.labels, label) || label == "" && repo == args[len(args)-1]) {
			out = append(out, tag)
		}
	}
	for _, i := range f.unused {
		if slices.Contains(i.labels, label) {
			if dangling {
				out = append(out, i.id)
			} else {
				out = append(out, "<none>:<none>")
			}
		}
	}
	return []byte(strings.Join(out, "\n") + "\n")
}

var fromLineRE = regexp.MustCompile(`(?m)^FROM (\S+)$`)

func (f *dockerd) build(args []string, dir string) ([]byte, error) {
	b, err := os.ReadFile(filepath.Join(dir, "Dockerfile"))
	if err != nil {
		f.t.Error(err)
	}
	from := f.images[fromLineRE.FindStringSubmatch(string(b))[1]]
	if from == nil {
		f.t.Errorf("a build on an image that isn't there:\n%s", b)
		return nil, errors.New("exit status 1")
	}
	f.built = append(f.built, string(b))
	for part, said := range f.fail {
		if strings.Contains(string(b), part) {
			return []byte(said), errors.New("exit status 1")
		}
	}
	tag := args[slices.Index(args, "-t")+1]
	if old := f.images[tag]; old != nil {
		f.unused = append(f.unused, old)
	}
	i := &fakeImage{id: fmt.Sprintf("sha256:%d", len(f.built)), labels: slices.Clone(from.labels)}
	if at := slices.Index(args, "--label"); at > 0 {
		label, _, _ := strings.Cut(args[at+1], "=")
		i.labels = append(i.labels, label)
	}
	f.images[tag] = i
	return nil, nil
}

// start is what a launch does with the tools of a project: it brings them,
// makes the sandbox's image, and clears up. It returns what was said, and the
// image that the sandbox's stands on.
func (f *dockerd) start(cfg Config, s *Saved, extra string) (said, base string) {
	f.t.Helper()
	var log strings.Builder
	d := f.deps(&log)
	had := s.Tools
	base, err := cfg.tools(context.Background(), d, s, extra)
	if err != nil {
		f.t.Fatal(err)
	}
	dir := f.t.TempDir()
	os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte("FROM "+base+"\n"), 0o600)
	built := f.built
	if _, err := f.run(context.Background(), nil, nil, "docker", "build", "-q", "-t", sandboxTag(filepath.Base(cfg.Workspace)), dir); err != nil {
		f.t.Fatal(err)
	}
	f.built = built
	d.dropTools(context.Background(), had, s.Tools)
	return secondsRE.ReplaceAllString(log.String(), ": 0 s\n"), base
}

var secondsRE = regexp.MustCompile(`: \d+ s\n`)

// project is a workspace with these files.
func toolsProject(t *testing.T, files map[string]string) Config {
	t.Helper()
	dir := t.TempDir()
	for name, text := range files {
		if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return Config{Workspace: dir, StateDir: t.TempDir(), SandboxBase: opencodeBase}
}

func (f *dockerd) toolImages() (n int) {
	for tag := range f.images {
		if strings.HasPrefix(tag, toolsRepo+":") {
			n++
		}
	}
	return n
}

// A project gets what it needs at its first start, and is told of it once. The
// next start does nothing, one with a changed version what stands on that, and
// another project with the same needs shares the images.
func TestToolsOfAProject(t *testing.T) {
	f := newDockerd(t)
	first := toolsProject(t, map[string]string{"go.mod": "module x\n\ngo 1.26\n", "web/package.json": "{}", "web/pnpm-lock.yaml": "lockfileVersion: '6.0'\n"})
	var s Saved
	said, base := f.start(first, &s, "")
	want := `This project needs Go 1.26 and pnpm 8: the sandbox gets them, once, about a minute.
   1 of 2  Go 1.26: 0 s
   2 of 2  pnpm 8: 0 s
`
	if said != want {
		t.Errorf("said:\n%s\nwant:\n%s", said, want)
	}
	if len(f.built) != 2 || !strings.HasPrefix(f.built[0], "FROM "+opencodeBase+"\nUSER root\nCOPY --from=golang:1.26-alpine ") ||
		!strings.HasPrefix(f.built[1], "FROM "+s.Tools[0]+"\n") || base != s.Tools[1] {
		t.Errorf("built %q, the sandbox's on %s of %q", f.built, base, s.Tools)
	}

	f.built = nil
	if said, again := f.start(first, &s, ""); said != "" || again != base || f.built != nil {
		t.Errorf("the second start: said %q, built %q, on %s", said, f.built, again)
	}

	second := toolsProject(t, map[string]string{"go.mod": "module y\n\ngo 1.26\n"})
	var s2 Saved
	if said, on := f.start(second, &s2, ""); said != "" || on != s.Tools[0] || f.built != nil {
		t.Errorf("the other project: said %q, built %q, on %s", said, f.built, on)
	}

	os.WriteFile(filepath.Join(first.Workspace, "go.mod"), []byte("module x\n\ngo 1.27\n"), 0o600)
	said, _ = f.start(first, &s, "")
	if !strings.HasPrefix(said, "This project needs Go 1.27 and pnpm 8: ") || len(f.built) != 2 {
		t.Errorf("another version: said %q, built %d", said, len(f.built))
	}
	// Of the old ones, Go 1.26 is still the other project's.
	if f.images[s2.Tools[0]] == nil || f.toolImages() != 3 {
		t.Errorf("images: %q", slices.Sorted(maps.Keys(f.images)))
	}

	// What needs nothing more has the base alone.
	os.Remove(filepath.Join(second.Workspace, "go.mod"))
	if said, on := f.start(second, &s2, ""); said != "" || on != opencodeBase || f.toolImages() != 2 || s2.Tools != nil {
		t.Errorf("nothing needed: said %q, on %s, images %q", said, on, slices.Sorted(maps.Keys(f.images)))
	}
}

// A sandbox's old image that a container is made of keeps the tools' image.
func TestToolsInUseStay(t *testing.T) {
	f := newDockerd(t)
	cfg := toolsProject(t, map[string]string{"go.mod": "module x\n\ngo 1.26\n"})
	var s Saved
	f.start(cfg, &s, "")
	old := s.Tools[0]
	f.busy = f.images[sandboxTag(filepath.Base(cfg.Workspace))]
	os.WriteFile(filepath.Join(cfg.Workspace, "go.mod"), []byte("module x\n\ngo 1.27\n"), 0o600)
	f.start(cfg, &s, "")
	if f.images[old] == nil {
		t.Error("removed the image below a container's")
	}
}

const (
	saysNoImage = `#3 [internal] load metadata for docker.io/library/golang:1.99-alpine
#3 ERROR: docker.io/library/golang:1.99-alpine: not found
------
 > [internal] load metadata for docker.io/library/golang:1.99-alpine:
------
ERROR: failed to build: failed to solve: golang:1.99-alpine: failed to resolve source metadata for docker.io/library/golang:1.99-alpine: docker.io/library/golang:1.99-alpine: not found`
	saysNoName = `#3 [internal] load metadata for docker.io/library/golang:1.26-alpine
#3 ERROR: failed to do request: Head "https://registry-1.docker.io/v2/library/golang/manifests/1.26-alpine": dial tcp: lookup registry-1.docker.io on 127.0.0.53:53: no such host`
	saysLimit  = `ERROR: failed to solve: golang:1.26-alpine: failed to resolve source metadata for docker.io/library/golang:1.26-alpine: failed to copy: httpReadSeeker: failed open: unexpected status code https://registry-1.docker.io/v2/library/golang/manifests/sha256:0123: 429 Too Many Requests - Server message: toomanyrequests: You have reached your unauthenticated pull rate limit. https://www.docker.com/increase-rate-limit`
	saysFull   = `#6 41.2 failed to copy files: copy file range failed: no space left on device`
	saysBroken = `#6 0.4 /bin/sh: 1: go: Exec format error
#6 ERROR: process "/bin/sh -c go version" did not complete successfully: exit code: 126`
)

// Nothing that goes wrong with a tool stops a start: it goes on without, says
// in one line what is missing and why, and goes on with the others.
func TestToolsThatDontCome(t *testing.T) {
	const and = "This project needs Go 1.26 and pnpm 8: the sandbox gets them, once, about a minute.\n   1 of 2  Go 1.26: not brought\n   2 of 2  pnpm 8: 0 s\nMissing in the sandbox: "
	files := map[string]string{"go.mod": "module x\n\ngo 1.26\n", "pnpm-lock.yaml": "lockfileVersion: '6.0'\n"}
	for _, c := range []struct {
		name, says, want string
		again            bool // the next start tries it
	}{
		{"no image", saysNoImage, "Go 1.26 (there is no image of it). Dockerfile lines of your own can bring it: -sandbox-dockerfile FILE (docs/opencode.md).", false},
		{"no name", saysNoName, "Go 1.26 (registry-1.docker.io can't be reached: its name isn't found: no internet, or a filter on DNS). The next start tries it again.", true},
		{"Docker Hub's limit", saysLimit, "Go 1.26 (Docker Hub gives no more images for now to someone without an account: wait an hour, or docker login). The next start tries it again.", true},
		{"a full disk", saysFull, "Go 1.26 (the disk is full). The next start tries it again.", true},
		{"broken", saysBroken, "Go 1.26 (its installation failed). Dockerfile lines of your own can bring it: -sandbox-dockerfile FILE (docs/opencode.md).", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newDockerd(t)
			f.fail["golang:"] = c.says
			cfg := toolsProject(t, files)
			var s Saved
			said, on := f.start(cfg, &s, "")
			log := "\n  everything it said: " + filepath.Join(cfg.StateDir, logFile) + "\n"
			if said != and+c.want+log {
				t.Errorf("said:\n%s\nwant:\n%s", said, and+c.want+log)
			}
			if len(s.Tools) != 1 || on != s.Tools[0] {
				t.Errorf("the sandbox stands on %s; %q", on, s.Tools)
			}
			if b, _ := os.ReadFile(filepath.Join(cfg.StateDir, logFile)); !strings.Contains(string(b), c.says) {
				t.Errorf("the log has %q", b)
			}

			f.built = nil
			said, _ = f.start(cfg, &s, "")
			if tried := len(f.built) > 0; tried != c.again {
				t.Errorf("the next start: tried again %v", tried)
			}
			if !c.again && said != "Missing in the sandbox: "+c.want+"\n" {
				t.Errorf("the next start said %q", said)
			}

			// It works later: of its own, or a day later.
			clear(f.fail)
			for tag, l := range s.Lost {
				l.At = l.At.Add(-lostFor)
				s.Lost[tag] = l
			}
			if said, _ := f.start(cfg, &s, ""); len(s.Tools) != 2 || s.Lost != nil && len(s.Lost) > 0 || strings.Contains(said, "Missing") {
				t.Errorf("once it works: said %q, %q, %v", said, s.Tools, s.Lost)
			}
		})
	}
}

// A version that there is no image of yet gives way to the nearest one.
func TestToolsNearestVersion(t *testing.T) {
	f := newDockerd(t)
	f.fail["golang:1.99"] = saysNoImage
	cfg := toolsProject(t, map[string]string{"go.mod": "module x\n\ngo 1.99.1\n"})
	var s Saved
	said, _ := f.start(cfg, &s, "")
	want := `This project needs Go 1.99: the sandbox gets it, once, about a minute.
   1 of 1  Go 1.27: 0 s
The sandbox has Go 1.27 in place of Go 1.99: there is no image of it.
`
	if said != want {
		t.Errorf("said:\n%s\nwant:\n%s", said, want)
	}
	f.built = nil
	if said, _ := f.start(cfg, &s, ""); said != "" || f.built != nil {
		t.Errorf("the next start: said %q, built %q", said, f.built)
	}
}

// What can't be brought at all is named, at every start; -no-tools is quiet.
func TestToolsWithoutAWay(t *testing.T) {
	f := newDockerd(t)
	cfg := toolsProject(t, map[string]string{"Package.swift": ""})
	want := "Missing in the sandbox: Swift (redactproxy knows no way to bring it). Dockerfile lines of your own can bring it: -sandbox-dockerfile FILE (docs/opencode.md).\n"
	var s Saved
	for range 2 {
		if said, on := f.start(cfg, &s, ""); said != want || on != opencodeBase {
			t.Errorf("said %q, on %s", said, on)
		}
	}
	if said, _ := f.start(cfg, &s, "RUN curl -fsSL https://download.swift.org/swift-6.tar.gz | tar xz -C /\n"); said != "" {
		t.Errorf("the user's lines bring it: said %q", said)
	}
	cfg.NoTools = true
	if said, _ := f.start(cfg, &s, ""); said != "" {
		t.Errorf("-no-tools: said %q", said)
	}
}

// The user's lines win: what they bring isn't there twice. A base of theirs
// is left as it is; naming the launcher's own changes nothing.
func TestToolsAndOwnLines(t *testing.T) {
	files := map[string]string{"go.mod": "module x\n\ngo 1.26\n", "pnpm-lock.yaml": "lockfileVersion: '6.0'\n"}
	for _, c := range []struct {
		name, extra, base string
		no                bool
		want              int
	}{
		{name: "none", base: opencodeBase, want: 2},
		{name: "Go", extra: "COPY --from=golang:1.25 /usr/local/go /usr/local/go\n", base: opencodeBase, want: 1},
		{name: "a tool made with Go", extra: "RUN go install golang.org/x/tools/gopls@latest\n", base: opencodeBase, want: 2},
		{name: "Claude Code's base", base: claudeBase, want: 2},
		{name: "a base of the user's", base: "mine:1"},
		{name: "-no-tools", base: opencodeBase, no: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newDockerd(t)
			f.images[c.base] = &fakeImage{id: "sha256:" + c.base}
			cfg := toolsProject(t, files)
			cfg.SandboxBase, cfg.NoTools = c.base, c.no
			var s Saved
			if _, on := f.start(cfg, &s, c.extra); len(s.Tools) != c.want || c.want == 0 && on != c.base {
				t.Errorf("%d images, on %s", len(s.Tools), on)
			}
		})
	}
}

// The images of one that stands on another base are made for that one.
func TestToolsOnARenewedBase(t *testing.T) {
	f := newDockerd(t)
	cfg := toolsProject(t, map[string]string{"go.mod": "module x\n\ngo 1.26\n"})
	var s Saved
	_, before := f.start(cfg, &s, "")
	f.images[opencodeBase] = &fakeImage{id: "sha256:other"}
	if _, after := f.start(cfg, &s, ""); after == before || f.images[before] != nil || len(f.built) != 2 {
		t.Errorf("before %s, after %s", before, after)
	}
}

// A project can't fill the disk, whoever wrote its files.
func TestToolsBounds(t *testing.T) {
	files := map[string]string{"go.mod": "", "pom.xml": "", "a.csproj": "", "Cargo.toml": "", "composer.json": `{"require": {"php": "^8.5"}}`, "Gemfile": "", "mix.exs": "",
		"CMakeLists.txt": "set(CMAKE_CXX_STANDARD 23)", "pubspec.yaml": "", "Project.toml": "", ".python-version": "3.14", ".nvmrc": "16"}
	f := newDockerd(t)
	cfg := toolsProject(t, files)
	var s Saved
	said, _ := f.start(cfg, &s, "")
	_, missing, _ := strings.Cut(said, "Missing in the sandbox: ")
	mb := 0
	for _, n := range find(t, cfg) {
		if !strings.Contains(missing, n.Tries[0].Name+" (") {
			mb += n.MB
		}
	}
	if mb > mostTools || !strings.Contains(said, "a project gets 2 GB of tools at most") || !strings.Contains(said, " GB; -no-tools starts without them.") {
		t.Errorf("%d MB; said:\n%s", mb, said)
	}

	f = newDockerd(t)
	f.free = 2 << 30
	cfg = toolsProject(t, map[string]string{"go.mod": ""})
	if said, _ := f.start(cfg, &s, ""); !strings.HasSuffix(said, "Missing in the sandbox: Go 1.26 (only 2.0 GB are free on the disk). The next start tries it again.\n") || f.built != nil {
		t.Errorf("a full disk: built %q; said:\n%s", f.built, said)
	}
}

func find(t *testing.T, cfg Config) []tools.Need {
	needs, err := tools.Find(cfg.Workspace)
	if err != nil {
		t.Fatal(err)
	}
	return needs
}

// Ctrl-C while a tool is brought stops the launch, and is no failure of the
// tool's.
func TestToolsStopped(t *testing.T) {
	f := newDockerd(t)
	ctx, cancel := context.WithCancel(context.Background())
	var log strings.Builder
	d := f.deps(&log)
	d.Run = func(c context.Context, in io.Reader, env []string, name string, args ...string) ([]byte, error) {
		if args[0] == "build" {
			cancel()
			return nil, errors.New("signal: killed")
		}
		return f.run(c, in, env, name, args...)
	}
	var s Saved
	cfg := toolsProject(t, map[string]string{"go.mod": ""})
	if _, err := cfg.tools(ctx, d, &s, ""); !errors.Is(err, context.Canceled) || s.Lost != nil || strings.Contains(log.String(), "Missing") {
		t.Errorf("%v, %v; said %q", err, s.Lost, log.String())
	}
}

// Every line for every tool is one that a user could give with
// -sandbox-dockerfile: it is taken as it is, and its commands are ones that the
// shell can read.
func TestToolsLinesAreAUsers(t *testing.T) {
	sh, err := exec.LookPath("dash")
	if err != nil {
		sh = "sh"
	}
	lineRE := regexp.MustCompile(`^(?:COPY --from=(?:mcr\.microsoft\.com/)?[a-z/-]+:[\w.-]+ /[\w./-]+ /[\w./-]+|ENV [A-Z_]+=.+|RUN .+)$`)
	n := 0
	for _, files := range everyTool {
		for _, need := range find(t, toolsProject(t, files)) {
			for _, try := range need.Tries {
				if len(try.Lines) == 0 {
					continue
				}
				n++
				text := strings.Join(try.Lines, "\n") + "\n"
				file := filepath.Join(t.TempDir(), "lines")
				if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
				got, err := sandboxExtra(file)
				if err != nil || got != "# From -sandbox-dockerfile.\n"+text {
					t.Errorf("%s: %v\n%s", try.Name, err, got)
				}
				for _, line := range try.Lines {
					if !lineRE.MatchString(line) {
						t.Errorf("%s: %q", try.Name, line)
					}
				}
				for _, line := range strings.Split(strings.ReplaceAll(toolsDockerfile("base", try.Lines), "\\\n", " "), "\n") {
					command, ok := strings.CutPrefix(line, "RUN ")
					if !ok {
						continue
					}
					command = regexp.MustCompile(`^(?:--mount=\S+\s+)+`).ReplaceAllString(command, "")
					if out, err := exec.Command(sh, "-n", "-c", command).CombinedOutput(); err != nil {
						t.Errorf("%s: %s\n%s", try.Name, out, command)
					}
				}
			}
		}
	}
	if n < 40 {
		t.Errorf("only %d ways", n)
	}
}

// everyTool are projects that need, together, all that can be brought.
var everyTool = []map[string]string{
	{"go.mod": "go 1.26.4\n", "pom.xml": "<project/>", "global.json": `{"sdk": {"version": "10.0.107"}}`, "a.csproj": "", "rust-toolchain.toml": "[toolchain]\nchannel = \"nightly-2026-11-20\"\ncomponents = [\"rust-src\", \"llvm-tools-preview\"]\ntargets = [\"wasm32-unknown-unknown\"]\n",
		"Cargo.toml": "", ".ruby-version": "3.3.6\n", "mix.exs": "", "composer.json": `{"require": {"ext-imagick": "*", "ext-soap": "*"}}`, ".python-version": "3.13.1\n", "poetry.lock": "", "pdm.lock": "", "Pipfile": "",
		"CMakeLists.txt": "set(CMAKE_CXX_STANDARD 23)\n", "requirements.txt": "psycopg2\nweasyprint\n", ".nvmrc": "16", "pnpm-lock.yaml": "", "a/yarn.lock": "", "b/bun.lock": ""},
	{"build.gradle": "", "Cargo.toml": "", ".tool-versions": "rust 1.80.1\n", "composer.json": `{"require": {"php": "^8.4", "ext-redis": "*", "ext-soap": "*"}}`, "pyproject.toml": "[tool.uv]\nrequired-version = \">=0.15.3\"\n",
		"pubspec.yaml": "", "Project.toml": "", "rebar.config": "", "deno.json": "", ".nvmrc": "18", "yarn.lock": "\n__metadata:\n"},
}

// A network with its own CA is the way to a tool as well, and nothing of it
// stays in the image.
func TestToolsDockerfile(t *testing.T) {
	got := toolsDockerfile("below:1", []string{"COPY --from=golang:1.26-alpine /usr/local/go /usr/local/go", "RUN go version"})
	want := `FROM below:1
USER root
COPY --from=golang:1.26-alpine /usr/local/go /usr/local/go
RUN --mount=type=bind,source=network-ca.pem,target=/tmp/network-ca.pem --mount=type=tmpfs,target=/run/loads \
    if [ -s /tmp/network-ca.pem ]; then \
      ca=/run/loads/ca.pem && cat /etc/ssl/certs/ca-certificates.crt /tmp/network-ca.pem > $ca \
      && export SSL_CERT_FILE=$ca CURL_CA_BUNDLE=$ca PIP_CERT=$ca HEX_CACERTS_PATH=$ca NODE_EXTRA_CA_CERTS=$ca; \
    fi; \
    go version
`
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

// Going back to the tools after -no-tools, or asking once more, forgets what
// went wrong.
func TestToolsRemembered(t *testing.T) {
	dir := t.TempDir()
	s := Saved{Lost: map[string]Lost{"redactproxy-tools:0123456789ab": {Why: "x", At: time.Now()}}}
	if err := s.save(dir); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		given, no, want bool
		lost            int
	}{
		{lost: 1}, {given: true, no: true, want: true}, {want: true}, {given: true},
	} {
		cfg := Config{StateDir: dir, NoTools: c.no, Given: map[string]bool{"no-tools": c.given}}
		s, err := remember(&cfg)
		if err != nil || cfg.NoTools != c.want || len(s.Lost) != c.lost {
			t.Errorf("%+v: %v, %d lost, %v", c, cfg.NoTools, len(s.Lost), err)
		}
		if err := s.save(dir); err != nil {
			t.Fatal(err)
		}
	}
}

// A whole launch: the sandbox's image stands on the tools'. Where it can't be
// made on them, as with lines of the user's that were written for the base
// alone, it is made without, and says so.
func TestLaunchBringsTools(t *testing.T) {
	ws, state := filepath.Join(t.TempDir(), "proj"), filepath.Join(t.TempDir(), "state")
	write(t, ws+"/go.mod", "module x\n\ngo 1.26\n")
	docker, refuse := &fakeDocker{}, false
	var log strings.Builder
	d := Deps{Log: &log, Getenv: func(string) string { return "" }, Keys: &memKeys{}, Machine: ubuntu,
		Run: func(ctx context.Context, in io.Reader, env []string, name string, args ...string) ([]byte, error) {
			out, err := docker.run(ctx, in, env, name, args...)
			if refuse && slices.Contains(args, "build") && strings.Contains(docker.dockerfile, "\nFROM "+toolsRepo+":") {
				return []byte("ERROR: it doesn't fit"), errors.New("exit status 1")
			}
			return out, err
		}}
	cfg := Config{Workspace: ws, StateDir: state, ProxyImage: "proxy:t", SandboxBase: opencodeBase, Given: map[string]bool{"sandbox-base": true}}
	start := func() string {
		t.Helper()
		log.Reset()
		if _, err := Launch(context.Background(), cfg, d); err != nil {
			t.Fatal(err)
		}
		return log.String()
	}
	said := start()
	s, err := readSaved(state)
	if err != nil || len(s.Tools) != 1 || !strings.HasPrefix(docker.dockerfile, "FROM proxy:t AS proxy\nFROM "+s.Tools[0]+"\n") || !strings.Contains(said, "This project needs Go 1.26: ") {
		t.Fatalf("%v, %q; on:\n%.120s\nsaid:\n%s", err, s.Tools, docker.dockerfile, said)
	}
	refuse = true
	if said := start(); !strings.Contains(said, "The sandbox is without the tools that this project needs: ") || !strings.HasPrefix(docker.dockerfile, "FROM proxy:t AS proxy\nFROM "+opencodeBase+"\n") {
		t.Errorf("a sandbox that doesn't go with them, on:\n%.120s\nsaid:\n%s", docker.dockerfile, said)
	}
	cfg.NoTools, cfg.Given["no-tools"] = true, true
	docker.cmds = nil
	if said := start(); strings.Contains(said, "This project needs") || strings.Contains(strings.Join(docker.cmds, "\n"), " build --progress") {
		t.Errorf("-no-tools: %s\n%q", said, docker.cmds)
	}

	// A reset takes the images along that nothing else uses.
	s.save(state)
	docker.cmds = nil
	if _, err := Reset(context.Background(), ws, state, false, d); err != nil || !strings.Contains(strings.Join(docker.cmds, "\n"), "image ls --filter label="+toolsLabel+strings.TrimPrefix(s.Tools[0], toolsRepo+":")) {
		t.Errorf("reset: %v\n%q", err, docker.cmds)
	}
}

// doctor names what a project gets, and what it doesn't.
func TestToolsCheck(t *testing.T) {
	for _, c := range []struct {
		files map[string]string
		no    bool
		want  string
	}{
		{map[string]string{"go.mod": "go 1.26\n", ".nvmrc": "20"}, false, "this project needs Go 1.26 and Node 20, and the sandbox gets them by itself"},
		{map[string]string{"index.js": ""}, false, "this project needs none that the sandbox doesn't have"},
		{map[string]string{"build.sbt": "", "go.mod": ""}, false, "the sandbox has no sbt"},
		{map[string]string{"go.mod": ""}, true, "only what the sandbox's image has (-no-tools=false brings what the project needs)"},
	} {
		cfg := toolsProject(t, c.files)
		cfg.NoTools = c.no
		if got := cfg.toolsCheck(); got.Note+got.Problem != c.want {
			t.Errorf("%v: %+v", c.files, got)
		}
	}
}

// A login shell keeps the directories of the tools on its PATH, as Debian's
// /etc/profile sets it anew.
func TestLoginShellHasTheTools(t *testing.T) {
	d := SandboxDockerfile("base:1", "proxy:1", 1000, 1000, nil, "ENV PATH=/opt/x/bin:$PATH\n")
	m := regexp.MustCompile(`(?m)^RUN (if \[ -d /etc/profile\.d \].*)$`).FindStringSubmatchIndex(d)
	if m == nil || m[0] < strings.Index(d, "/opt/x/bin") {
		t.Fatalf("not after the user's lines:\n%s", d)
	}
	dir := t.TempDir()
	sh := func(script string) string {
		cmd := exec.Command("sh", "-c", script)
		cmd.Env = []string{"PATH=/usr/local/go/bin:/a b:/usr/bin:/bin"}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Errorf("%v: %s", err, out)
		}
		return string(out)
	}
	sh(strings.ReplaceAll(d[m[2]:m[3]], "/etc/profile.d", dir))
	if got := sh("PATH=/usr/bin:/bin; . " + dir + "/redactproxy-path.sh; printf %s \"$PATH\""); got != "/usr/local/go/bin:/a b:/usr/bin:/bin" {
		t.Errorf("PATH is %q", got)
	}
}
