package launch

import (
	"bufio"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"redactproxy/deploy"
	"redactproxy/internal/linuxbuild"
	"redactproxy/internal/netproxy"
	"redactproxy/internal/netutil"
)

// madeImage is an image the launcher makes itself, from files inside this
// program (package deploy).
type madeImage struct {
	tag, file string
	with      map[string]string // the rest of its context: name there → name in deploy.Files
	program   []byte            // the proxy's: this program's Linux build
	from      *madeImage        // the image it stands on, made here too
	about     string            // what a person is told before
}

const (
	opencodeBase = "redactproxy-opencode-base:2.2.7"
	claudeBase   = "redactproxy-claude-base:0.115.1"
	// CheckoutProxyImage is the proxy's image from "make images": what a
	// launcher runs that doesn't carry its Linux build.
	CheckoutProxyImage = "redactproxy-proxy:latest"
	// filesLabel names, in an image the launcher made, what it was made of.
	filesLabel = "redactproxy.files"
	// packing is how Docker packs an image's layers. With the store that new
	// installations have (containerd's), it packs each at the end of a build
	// and unpacks it again. Its default is gzip, on one core for each layer;
	// zstd takes a fraction of that time, and no more room. Docker's older
	// store packs nothing and doesn't look at this.
	packing = "type=image,oci-mediatypes=true,compression=zstd"
)

var (
	opencodeImage = &madeImage{tag: opencodeBase, file: "opencode.Dockerfile",
		about: "Making the sandbox's image: a small Linux with the tools a project needs. It happens once, takes some minutes and about 2.5 GB."}
	claudeImage = &madeImage{tag: claudeBase, file: "claude.Dockerfile", from: opencodeImage,
		with:  map[string]string{"claude/package.json": "claude/package.json", "claude/package-lock.json": "claude/package-lock.json"},
		about: "Adding Claude Code for editors: once too, about 3 GB more."}
	madeImages = map[string]*madeImage{opencodeBase: opencodeImage, claudeBase: claudeImage}
)

// linuxBuild is this program as the proxy's container runs it.
func (d Deps) linuxBuild() ([]byte, error) {
	if d.LinuxBuild != nil {
		return d.LinuxBuild()
	}
	return linuxbuild.Binary()
}

// proxyImage is the image the proxy runs from: the one the user named, or
// one made of this very program, so that the two always fit. A program that
// can't give its Linux build takes the one of "make images": nil then.
func (d Deps) proxyImage(named string) (string, *madeImage, error) {
	if named != "" {
		return named, nil, nil
	}
	b, err := d.linuxBuild()
	if errors.Is(err, linuxbuild.ErrNone) {
		return CheckoutProxyImage, nil, nil
	} else if err != nil {
		return "", nil, err
	}
	m := &madeImage{file: "proxy.Dockerfile", with: map[string]string{"proxy-entrypoint.sh": "proxy-entrypoint.sh"}, program: b,
		about: "Making the proxy's image, once for each version."}
	_, sum, err := m.context()
	if err != nil {
		return "", nil, err
	}
	m.tag = "redactproxy-proxy:" + sum
	return m.tag, m, nil
}

// context is what the image is built from, and a short name for that.
func (m *madeImage) context() (map[string][]byte, string, error) {
	files := map[string][]byte{}
	with := map[string]string{m.file: m.file, networkCA: networkCA}
	for to, from := range m.with {
		with[to] = from
	}
	for to, from := range with {
		b, err := deploy.Files.ReadFile(from)
		if err != nil {
			return nil, "", err
		}
		files[to] = b
	}
	if m.program != nil {
		files["redactproxy"] = m.program
	}
	h := sha256.New()
	if m.from != nil {
		_, sum, err := m.from.context()
		if err != nil {
			return nil, "", err
		}
		io.WriteString(h, sum)
	}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		sum := sha256.Sum256(files[name])
		fmt.Fprintf(h, "%s %x\n", name, sum)
	}
	return files, hex.EncodeToString(h.Sum(nil))[:12], nil
}

// madeOf reports whether an image is there, and what the launcher made it
// of; "" for one it didn't make.
func (d Deps) madeOf(ctx context.Context, tag string) (sum string, there bool) {
	out, err := d.Run(ctx, nil, nil, "docker", "image", "inspect", "--format", "{{json .Config.Labels}}", tag)
	if err != nil {
		return "", false
	}
	var labels map[string]string
	json.Unmarshal(out, &labels)
	return labels[filesLabel], true
}

// due reports whether the launcher has to make the image: it isn't there,
// or an older version of this program made it of other files. One that
// somebody else made stays as it is.
func (d Deps) due(ctx context.Context, m *madeImage) (due, there bool) {
	sum, there := d.madeOf(ctx, m.tag)
	if !there {
		return true, false
	}
	_, want, err := m.context()
	return err == nil && sum != "" && sum != want, true
}

// images makes the images of a sandbox that are missing, and brings those of
// an older version up to date.
func (cfg *Config) images(ctx context.Context, d Deps, proxy *madeImage) error {
	var todo []*madeImage
	if proxy != nil {
		todo = append(todo, proxy)
	}
	if base := madeImages[cfg.SandboxBase]; base != nil {
		if base.from != nil {
			todo = append(todo, base.from)
		}
		todo = append(todo, base)
	}
	for _, m := range todo {
		due, there := d.due(ctx, m)
		if !due {
			continue
		}
		if err := d.make(ctx, cfg.StateDir, m); err != nil {
			if !there || ctx.Err() != nil {
				return err
			}
			// The one that is there did until now: no connection today is
			// no reason not to work.
			fmt.Fprintf(d.Log, "The sandbox's image is of an older version, and could not be renewed: it is used as it is.\n  %v\n", err)
			continue
		}
		if m == proxy {
			d.dropOlder(ctx, m.tag)
		}
	}
	return nil
}

// dropOlder removes the proxy's images that other versions of this program
// made. One that a sandbox runs from stays: Docker refuses.
func (d Deps) dropOlder(ctx context.Context, tag string) {
	repo, _, _ := strings.Cut(tag, ":")
	out, err := d.Run(ctx, nil, nil, "docker", "image", "ls", "--filter", "label="+filesLabel, "--format", "{{.Repository}}:{{.Tag}}", repo)
	if err != nil {
		return
	}
	for _, old := range strings.Fields(string(out)) {
		if old != tag && ownTagRE.MatchString(old) {
			d.Run(ctx, nil, nil, "docker", "image", "rm", old)
		}
	}
}

var ownTagRE = regexp.MustCompile(`^redactproxy-proxy:[0-9a-f]{12}$`)

// make builds an image from the files inside this program, and says how far
// it is. What Docker has finished of it stays there when it is stopped.
func (d Deps) make(ctx context.Context, stateDir string, m *madeImage) error {
	files, sum, err := m.context()
	if err != nil {
		return err
	}
	fmt.Fprintln(d.Log, m.about+" Ctrl-C stops it; the next start goes on from there.")
	p := newProgress(d.Log, string(files[m.file]), time.Now)
	defer p.ticking()()
	out, err := d.build(ctx, stateDir, files, m.file, m.tag, filesLabel+"="+sum, p)
	if err == nil {
		return nil
	}
	what := cmp.Or(failedPart(out), "a part of the image")
	t := d.machine().explain(out)
	if t == nil && mismatchRE.MatchString(out) {
		t = &Trouble{Cause: what + " came from the network as another file than this version expects, and was thrown away",
			Fix: "try another network, without a login page or a filter in between; if it stays so: redactproxy has a bug, or the file was changed where it comes from"}
	}
	if t == nil {
		if t = notReached(what, out); t != nil && baseRE.MatchString(out) {
			t.Fix = cmp.Or(d.dockersProxy(), t.Fix)
		}
	}
	if t == nil {
		t = &Trouble{Cause: "making the image failed at: " + what, Fix: "start it again: it goes on where it stopped"}
	}
	d.keep(stateDir, "building "+m.tag, err, out, "", t)
	return t
}

// build is one docker build of files, the Dockerfile among them, whose output
// goes to p as it comes. It returns the end of that.
func (d Deps) build(ctx context.Context, stateDir string, files map[string][]byte, dockerfile, tag, label string, p *progress) (string, error) {
	dir, err := os.MkdirTemp("", "redactproxy-image-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	// What the image is made of doesn't tell of the network it is made in.
	if b, err := os.ReadFile(filepath.Join(stateDir, networkCA)); err == nil {
		files[networkCA] = b
	}
	for name, b := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return "", err
		}
		// Docker keeps the modes: the program and the script are run.
		if err := os.WriteFile(p, b, 0o755); err != nil {
			return "", err
		}
	}
	flags, env := d.buildNetwork(ctx)
	args := append([]string{"build", "--progress=plain", "--label", label, "-t", tag, "--output", packing, "-f", filepath.Join(dir, dockerfile)}, flags...)
	var said tail
	err = d.lines(ctx, func(line string) {
		said.add(line)
		p.line(line)
	}, env, "docker", append(args, dir)...)
	return said.String(), err
}

// mismatchRE is what a step says whose download has another checksum.
var mismatchRE = regexp.MustCompile(`integrity mismatch|did NOT match|EINTEGRITY`)

// baseRE is what a build says when Docker can't fetch the image it begins
// with, before the first step.
var baseRE = regexp.MustCompile(`failed to resolve source metadata`)

// tail keeps the end of a long output.
type tail struct {
	lines []string
	size  int
}

func (t *tail) add(line string) {
	t.lines = append(t.lines, line)
	for t.size += len(line) + 1; t.size > 1<<20 && len(t.lines) > 1; t.lines = t.lines[1:] {
		t.size -= len(t.lines[0]) + 1
	}
}

func (t *tail) String() string { return strings.Join(t.lines, "\n") }

// lines runs a command and hands over its output line by line as it comes.
func (d Deps) lines(ctx context.Context, got func(string), env []string, name string, args ...string) error {
	if d.Lines != nil {
		return d.Lines(ctx, got, env, name, args...)
	}
	out, err := d.Run(ctx, nil, env, name, args...)
	for _, line := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
		got(line)
	}
	return err
}

// ExecLines is the real Deps.Lines.
func ExecLines(ctx context.Context, got func(string), env []string, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), env...)
	// Asked to stop first: Docker's own builder ends the build then.
	cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
	cmd.WaitDelay = 5 * time.Second
	r, w := io.Pipe()
	cmd.Stdout, cmd.Stderr = w, w
	done := make(chan struct{})
	go func() {
		defer close(done)
		sc := bufio.NewScanner(r)
		sc.Buffer(nil, 1<<20)
		for sc.Scan() {
			got(sc.Text())
		}
		io.Copy(io.Discard, r) // a line that is too long ends the scan, not the build
	}()
	err := cmd.Run()
	w.Close()
	<-done
	return err
}

// Reach tries to open an encrypted connection to each host:port with
// dialTLS, and returns why one can't be reached; "" when all can. It is what
// doctor runs in a container.
func Reach(ctx context.Context, hosts []string, dialTLS netproxy.Dialer) string {
	for _, h := range hosts {
		c, err := dialTLS(ctx, "tcp", h)
		if err != nil {
			name, _, _ := strings.Cut(h, ":")
			why, _ := netproxy.Why(err)
			return fmt.Sprintf("can't reach %s: %s", clean(name), cmp.Or(why, netutil.Why(err.Error()), clean(err.Error())))
		}
		c.Close()
	}
	return ""
}
