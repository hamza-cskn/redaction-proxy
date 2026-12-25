package launch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"redactproxy/deploy"
	"redactproxy/internal/linuxbuild"
	"redactproxy/internal/netutil"
)

// What BuildKit printed of a build of deploy/opencode.Dockerfile, shortened,
// each line with the seconds before it.
var buildkit = []struct {
	after int
	line  string
}{
	{0, `#0 building with "default" instance using docker driver`},
	{0, `#1 [internal] load build definition from opencode.Dockerfile`},
	{0, `#1 DONE 0.0s`},
	{0, `#4 [fetch  1/10] FROM docker.io/library/debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c`},
	{0, `#4 resolve docker.io/library/debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c 0.0s done`},
	{21, `#4 sha256:0123 12.58MB / 28.23MB 0.9s`},
	{0, "tick"},
	{2, `#4 DONE 23.0s`},
	{0, `#5 [stage-1  2/10] RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl wget git openssh-client ripgrep       build-essential python3`},
	{1, `#5 1.465 Need to get 148 MB of archives.`},
	{0, `#6 [fetch  2/10] RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl openssl xz-utils unzip     && rm -rf /var/lib/apt/lists/*`},
	{0, `#6 CACHED`},
	{0, `#7 [fetch  6/10] RUN set -e;     case "$TARGETARCH" in       amd64|"") arch=x64; sum=4f2b ;;     esac;     curl -fsSL --http1.1 --retry 5 --retry-all-errors -o node.tar.xz "https://nodejs.org/dist/v24.22.3/node-v24.22.3-linux-$arch.tar.xz";     echo "$sum  node.tar.xz" | sha256sum -c -`},
	{10, "tick"},
	{10, "tick"},
	{1, "tick"}, // it spoke a second ago
	{44, `#7 DONE 65.0s`},
	{0, `#5 ...`},
	{0, `#5 [stage-1  2/10] RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl wget git openssh-client ripgrep       build-essential python3`},
	{1, `#5 DONE 67.0s`},
	{0, `#8 [stage-1  3/10] COPY --from=fetch /fetch/node/ /usr/local/`},
	{0, `#8 DONE 0.3s`},
	{30, "tick"},
	{0, `#19 exporting to image`},
	{0, `#19 DONE 1.0s`},
}

// The build is told in plain words: each part once, when it is done, with
// how many there are, and what it is at when nothing was said for a while.
func TestBuildProgress(t *testing.T) {
	now := time.Unix(0, 0)
	var out strings.Builder
	p := newProgress(&out, "FROM debian:bookworm-slim AS fetch\nRUN a\nRUN b\nFROM debian:bookworm-slim\nRUN c \\\n  && d\nCOPY --from=fetch /a /b\nRUN e\n", func() time.Time { return now })
	for _, l := range buildkit {
		now = now.Add(time.Duration(l.after) * time.Second)
		if l.line == "tick" {
			p.tick()
		} else {
			p.line(l.line)
		}
	}
	want := `           still at it: the base system (debian:bookworm-slim), 21 s, 12.58MB of 28.23MB
   1 of 5  the base system (debian:bookworm-slim): 23 s
   2 of 5  what the downloads need: was there already
           still at it: git, Python and the compilers, 21 s, 148 MB; Node.js, 20 s
   3 of 5  Node.js: 1 min 5 s
   4 of 5  git, Python and the compilers: 1 min 7 s
           still at it: putting it together
`
	if out.String() != want {
		t.Errorf("said:\n%s\nwant:\n%s", out.String(), want)
	}
}

// Every step of the Docker files that takes time has a name one understands.
func TestBuildPartsNamed(t *testing.T) {
	for _, file := range []string{"proxy.Dockerfile", "opencode.Dockerfile", "claude.Dockerfile"} {
		b, err := deploy.Files.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		s := strings.ReplaceAll(string(b), "\\\n", " ")
		n := 0
		for _, line := range strings.Split(s, "\n") {
			command, ok := strings.CutPrefix(line, "RUN ")
			if !ok {
				continue
			}
			n++
			if name := partName("RUN", command); name == "some settings" {
				t.Errorf("%s: no name for: %.120s", file, command)
			}
		}
		if n == 0 {
			t.Errorf("%s: no RUN found", file)
		}
	}
	for command, want := range map[string]string{
		`set -e; curl -o uv.tgz "https://example.org/uv/uv-$arch.tar.gz"`: "a tool from example.org",
		"useradd sandbox": "some settings",
	} {
		if got := partName("RUN", command); got != want {
			t.Errorf("%s: %q, want %q", command, got, want)
		}
	}
}

// imageStore is a Docker that has images, each with what it was made of, and
// builds others unless fail says how one goes wrong.
type imageStore struct {
	has   map[string]string
	fail  map[string]string // a tag → what a build of it prints
	built []string
	files map[string][]string // a tag → the files of its context
	gone  []string
}

func (s *imageStore) run(_ context.Context, _ io.Reader, _ []string, _ string, args ...string) ([]byte, error) {
	last := args[len(args)-1]
	switch args[0] + " " + args[1] {
	case "image inspect":
		sum, ok := s.has[last]
		if !ok {
			return []byte("Error response from daemon: No such image: " + last), errors.New("exit status 1")
		}
		if sum == "" {
			return []byte("null\n"), nil
		}
		return fmt.Appendf(nil, `{"%s":"%s"}`+"\n", filesLabel, sum), nil
	case "image ls":
		var all []string
		for tag, sum := range s.has {
			if repo, _, _ := strings.Cut(tag, ":"); repo == last && sum != "" {
				all = append(all, tag)
			}
		}
		return []byte(strings.Join(all, "\n") + "\n"), nil
	case "image rm":
		delete(s.has, last)
		s.gone = append(s.gone, last)
		return nil, nil
	}
	if args[0] != "build" {
		return nil, errors.New("unexpected: " + strings.Join(args, " "))
	}
	tag := args[slices.Index(args, "-t")+1]
	s.built = append(s.built, tag)
	filepath.WalkDir(last, func(p string, e os.DirEntry, _ error) error {
		if rel, _ := filepath.Rel(last, p); !e.IsDir() {
			s.files[tag] = append(s.files[tag], rel)
		}
		return nil
	})
	if said, ok := s.fail[tag]; ok {
		return []byte(said), errors.New("exit status 1")
	}
	_, sum, _ := strings.Cut(args[slices.Index(args, "--label")+1], "=")
	s.has[tag] = sum
	return nil, nil
}

func images(t *testing.T, s *imageStore, base, program string) (string, error) {
	t.Helper()
	var log strings.Builder
	d := Deps{Run: s.run, Log: &log, Machine: ubuntu, Getenv: func(string) string { return "" }, LinuxBuild: func() ([]byte, error) {
		if program == "" {
			return nil, linuxbuild.ErrNone
		}
		return []byte(program), nil
	}}
	_, own, err := d.proxyImage("")
	if err != nil {
		t.Fatal(err)
	}
	return log.String(), (&Config{StateDir: t.TempDir(), SandboxBase: base}).images(context.Background(), d, own)
}

// The launcher makes the images that are missing from the files inside it,
// once; another version of it makes its own proxy's and takes the older one
// away. An image that somebody else made stays as it is.
func TestImagesMade(t *testing.T) {
	d := Deps{LinuxBuild: func() ([]byte, error) { return []byte("v1"), nil }}
	v1, _, _ := d.proxyImage("")
	d.LinuxBuild = func() ([]byte, error) { return []byte("v2"), nil }
	v2, _, _ := d.proxyImage("")
	if v1 == v2 || !ownTagRE.MatchString(v1) {
		t.Fatalf("%s and %s", v1, v2)
	}
	s := &imageStore{has: map[string]string{CheckoutProxyImage: "", "redactproxy-proxy:mine": "x"}, files: map[string][]string{}}
	step := func(what, base, program string, built, gone []string) {
		t.Helper()
		s.built, s.gone = nil, nil
		if _, err := images(t, s, base, program); err != nil || !slices.Equal(s.built, built) || !slices.Equal(s.gone, gone) {
			t.Errorf("%s: %v; built %q, want %q; removed %q, want %q", what, err, s.built, built, s.gone, gone)
		}
	}
	step("the first start", opencodeBase, "v1", []string{v1, opencodeBase}, nil)
	if got := s.files[v1]; !slices.Equal(got, []string{"network-ca.pem", "proxy-entrypoint.sh", "proxy.Dockerfile", "redactproxy"}) {
		t.Errorf("the proxy's image was made of %q", got)
	}
	step("the second", opencodeBase, "v1", nil, nil)
	step("another version", opencodeBase, "v2", []string{v2}, []string{v1})
	step("Claude Code", claudeBase, "v2", []string{claudeBase}, nil)
	if got := s.files[claudeBase]; !slices.Equal(got, []string{"claude/package-lock.json", "claude/package.json", "claude.Dockerfile", "network-ca.pem"}) {
		t.Errorf("Claude Code's image was made of %q", got)
	}
	s.has[opencodeBase] = "0123456789ab"
	step("other files", opencodeBase, "v2", []string{opencodeBase}, nil)
	s.has[opencodeBase] = ""
	step("one from make images", opencodeBase, "v2", nil, nil)
	step("a base of the user's", "mine:1", "v2", nil, nil)
	step("a program without its Linux build", opencodeBase, "", nil, nil)
	if _, ok := s.has["redactproxy-proxy:mine"]; !ok {
		t.Error("an image that isn't ours was removed")
	}

	// Renewing one is no must: without a connection the old one does.
	s.has[opencodeBase] = "0123456789ab"
	s.fail = map[string]string{opencodeBase: "#5 7.4 Could not resolve 'deb.debian.org'"}
	step("no connection", opencodeBase, "v2", []string{opencodeBase}, nil)
	delete(s.has, opencodeBase)
	if _, err := images(t, s, opencodeBase, "v2"); err == nil {
		t.Error("a missing image that couldn't be made was let pass")
	}
}

// Docker's own way to pack an image, gzip, makes the first start much longer.
// The image keeps its name, and goes to Docker's images as without --output.
func TestImagesPacked(t *testing.T) {
	var got []string
	d := Deps{Getenv: func(string) string { return "" }, Run: func(_ context.Context, _ io.Reader, _ []string, _ string, args ...string) ([]byte, error) {
		if args[0] == "build" {
			got = args
		}
		return nil, nil
	}}
	if _, err := d.build(context.Background(), t.TempDir(), map[string][]byte{"Dockerfile": []byte("FROM a\n")}, "Dockerfile", "a:1", "l=1", nil); err != nil {
		t.Fatal(err)
	}
	line := strings.Join(got, " ")
	for _, want := range []string{" -t a:1 ", " --output type=image,", ",compression=zstd "} {
		if !strings.Contains(line, want) {
			t.Errorf("no %q in: docker %s", want, line)
		}
	}
}

// A build that fails names the part, the host and the reason, and one thing
// to do; what Docker printed is in a file.
func TestImageFails(t *testing.T) {
	for name, c := range map[string]struct{ said, want string }{
		"no DNS": {`#5 [stage-1  2/10] RUN apt-get update && apt-get install -y build-essential
#5 7.468 Err:1 http://deb.debian.org/debian bookworm InRelease
#5 7.468   Could not resolve 'deb.debian.org'
#5 7.491 W: Failed to fetch http://deb.debian.org/debian/dists/bookworm/InRelease  Could not resolve 'deb.debian.org'
#5 7.532 E: Unable to locate package git
#5 ERROR: process "/bin/sh -c apt-get update && apt-get install" did not complete successfully: exit code: 100
ERROR: failed to build: failed to solve: process "/bin/sh -c apt-get update" did not complete successfully: exit code: 100`,
			"git, Python and the compilers can't be downloaded from deb.debian.org: its name isn't found: no internet, or a filter on DNS\n  fix: check this computer's connection, then start it again: it goes on where it stopped"},
		"refused": {`#7 [fetch  6/10] RUN curl -fsSL -o node.tar.xz "https://nodejs.org/dist/v24.22.3/node.tar.xz"
#7 0.345 curl: (22) The requested URL returned error: 403
#7 ERROR: process "/bin/sh -c curl" did not complete successfully: exit code: 22`,
			"Node.js can't be downloaded: something on the way refuses it: a company proxy or a firewall\n  fix: "},
		"another file": {`#7 [fetch  6/10] RUN curl -fsSL -o node.tar.xz "https://nodejs.org/dist/v24.22.3/node.tar.xz"
#7 9.1 sha256sum: WARNING: 1 computed checksum did NOT match
#7 ERROR: process "/bin/sh -c curl" did not complete successfully: exit code: 1`,
			"Node.js came from the network as another file than this version expects, and was thrown away\n  fix: try another network"},
		"no space": {`#5 [stage-1  2/10] RUN apt-get update && apt-get install -y build-essential
#5 41.2 dpkg: error processing archive (--unpack): cannot copy extracted data: failed to write (No space left on device)
#5 ERROR: process "/bin/sh -c apt-get" did not complete successfully: exit code: 100`,
			"the disk is full\n  fix: free some space"},
		"Docker Hub": {`#2 [internal] load metadata for docker.io/library/debian:bookworm-slim
#2 ERROR: failed to do request: Head "https://registry-1.docker.io/v2/library/debian/manifests/bookworm-slim": dial tcp: lookup registry-1.docker.io on 127.0.0.53:53: no such host`,
			"a part of the image can't be downloaded from registry-1.docker.io: its name isn't found"},
		"nobody knows": {`#12 [stage-1 10/10] RUN set -e; opencode --version
#12 ERROR: process "/bin/sh -c set -e" did not complete successfully: exit code: 132`,
			"making the image failed at: a first start of each tool\n  fix: start it again"},
	} {
		t.Run(name, func(t *testing.T) {
			state := t.TempDir()
			s := &imageStore{fail: map[string]string{opencodeBase: c.said}, files: map[string][]string{}}
			err := (&Config{StateDir: state, SandboxBase: opencodeBase}).images(context.Background(), Deps{Run: s.run, Log: io.Discard, Machine: ubuntu, Getenv: func(string) string { return "" }}, nil)
			if err == nil || !strings.HasPrefix(err.Error(), c.want) || !strings.HasSuffix(err.Error(), "\n  everything it said: "+filepath.Join(state, logFile)) || strings.Contains(err.Error(), "#") {
				t.Fatalf("said:\n%v\nwant:\n%s", err, c.want)
			}
			if b, _ := os.ReadFile(filepath.Join(state, logFile)); !strings.Contains(string(b), c.said) {
				t.Errorf("the log has:\n%s", b)
			}
		})
	}
}

// ExecLines hands a program's output over while it runs, and ends it when
// the launch is stopped.
func TestExecLines(t *testing.T) {
	var got []string
	err := ExecLines(context.Background(), func(s string) { got = append(got, s) }, []string{"LAST=three"}, "sh", "-c", "echo one; echo two >&2; printf $LAST; exit 3")
	if err == nil || err.Error() != "exit status 3" || !slices.Equal(got, []string{"one", "two", "three"}) {
		t.Errorf("%q, %v", got, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	begun := time.Now()
	err = ExecLines(ctx, func(string) { cancel() }, nil, "sh", "-c", "echo up; exec sleep 60")
	if err == nil || time.Since(begun) > 30*time.Second {
		t.Errorf("after %v: %v", time.Since(begun), err)
	}
}

// What doctor runs in a container says in one line which host it can't
// reach, and why.
func TestReach(t *testing.T) {
	srv := httptest.NewTLSServer(nil)
	defer srv.Close()
	at, dial := srv.Listener.Addr().String(), netutil.DialTLS((&net.Dialer{}).DialContext, nil, 20*time.Second)
	if got := Reach(context.Background(), []string{at}, dial); got != "can't reach 127.0.0.1: its certificate isn't trusted: a company proxy or a virus scanner seems to open the connection" {
		t.Errorf("a certificate of its own: %q", got)
	}
	srv.Close()
	if got := Reach(context.Background(), []string{at}, dial); got != "can't reach 127.0.0.1: the connection is refused" {
		t.Errorf("nobody there: %q", got)
	}
	if got := Reach(context.Background(), nil, dial); got != "" {
		t.Errorf("nothing to reach: %q", got)
	}
}
