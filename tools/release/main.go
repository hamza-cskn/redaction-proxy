// Command release builds a release of redactproxy into dist/: the program
// for macOS and Linux on both architectures, the installers and the Homebrew
// formula with this release's version and checksums written into them, and
// checksums.txt over all of it.
//
//	go run ./tools/release v1.2.3      (or: make dist VERSION=v1.2.3)
//
// The program for macOS carries the one for Linux, which the proxy's image
// is made from (internal/linuxbuild). Nothing is published here: the
// workflow does that when a tag is pushed (docs/releasing.md).
//
// The same commit and the same Go make the same bytes, so anybody can build
// a release again and compare.
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"
)

// The files that name a release: each gets the version and the checksums, so
// what a user runs is of one release and accepts no other's program.
var (
	//go:embed install.sh
	installSh string
	//go:embed install.ps1
	installPs1 string
	//go:embed redactproxy.rb
	formula string
)

// carried is where internal/linuxbuild embeds the Linux build from.
const carried = "internal/linuxbuild/redactproxy-linux"

func main() {
	try := flag.Bool("try", false, "build what is checked out, whatever it is: a trial, not a release")
	flag.Usage = func() { fmt.Fprintln(os.Stderr, "usage: go run ./tools/release [-try] v1.2.3") }
	flag.Parse()
	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}
	if err := release(flag.Arg(0), "dist", *try); err != nil {
		fmt.Fprintln(os.Stderr, "release:", err)
		os.Exit(1)
	}
}

// release builds version into the directory out. The working directory is
// the checkout's root.
func release(version, out string, try bool) error {
	if !regexp.MustCompile(`^v\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$`).MatchString(version) {
		return fmt.Errorf("%q is no version: want v1.2.3", version)
	}
	if _, err := os.Stat("cmd/redactproxy"); err != nil {
		return errors.New("run it in the checkout's root")
	}
	defer os.Remove(carried)
	own, err := os.ReadFile("LICENSE")
	if err != nil {
		return err
	}
	others, err := thirdParty()
	if err != nil {
		return err
	}
	// Each check stops a release, and only warns in a trial.
	var linux []byte
	check := func(err error) error {
		if err != nil && try {
			fmt.Fprintln(os.Stderr, "release:", err)
			return nil
		}
		return err
	}
	return pack(version, out, func(goos, arch string) ([]file, error) {
		bin, err := build(goos, arch)
		if err != nil {
			return nil, err
		}
		if goos == "linux" {
			linux = bin
			err = os.WriteFile(carried, bin, 0o644)
		} else if !bytes.Contains(bin, linux) {
			err = check(errors.New("the program for macOS doesn't hold the one for Linux: does the launcher still take it from linuxbuild.Binary?"))
		}
		if err == nil && goos == runtime.GOOS && arch == runtime.GOARCH {
			err = check(says(bin, version))
		}
		return []file{{"redactproxy", 0o755, bin}, {"LICENSE", 0o644, own}, {"THIRD-PARTY.txt", 0o644, others}}, err
	})
}

// pack makes the files of a release in the directory out, which it empties
// first. contents gives what is in the archive for a system; Linux's is
// asked for first, since the program for macOS carries that one.
func pack(version, out string, contents func(goos, arch string) ([]file, error)) error {
	if err := os.RemoveAll(out); err != nil {
		return err
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	sums := map[string]string{}
	put := func(name string, b []byte, mode os.FileMode) error {
		sums[name] = fmt.Sprintf("%x", sha256.Sum256(b))
		return os.WriteFile(filepath.Join(out, name), b, mode)
	}
	for _, arch := range []string{"amd64", "arm64"} {
		for _, goos := range []string{"linux", "darwin"} {
			files, err := contents(goos, arch)
			if err != nil {
				return err
			}
			b, err := archive(files)
			if err != nil {
				return err
			}
			if err := put("redactproxy-"+goos+"-"+arch+".tar.gz", b, 0o644); err != nil {
				return err
			}
		}
	}
	// install.sh comes before the PowerShell installer, which holds its
	// checksum.
	for _, f := range []struct {
		name, text string
		mode       os.FileMode
	}{{"install.sh", installSh, 0o755}, {"install.ps1", installPs1, 0o644}, {"redactproxy.rb", formula, 0o644}} {
		text, err := fill(f.text, version, sums)
		if err != nil {
			return fmt.Errorf("%s: %w", f.name, err)
		}
		if err := put(f.name, []byte(text), f.mode); err != nil {
			return err
		}
	}
	return os.WriteFile(filepath.Join(out, "checksums.txt"), checksums(sums), 0o644)
}

// build compiles the program as the Dockerfile does, so that the proxy's
// image is the same whether it was made from a release or from the source.
func build(goos, arch string) ([]byte, error) {
	dir, err := os.MkdirTemp("", "redactproxy-release-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	args := []string{"build", "-trimpath", "-buildvcs=true", "-o", filepath.Join(dir, "redactproxy")}
	if goos != "linux" {
		args = append(args, "-tags", "release")
	}
	cmd := exec.Command("go", append(args, "./cmd/redactproxy")...)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+goos, "GOARCH="+arch, "GOFLAGS=")
	if b, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("go build for %s/%s: %v\n%s", goos, arch, err, b)
	}
	return os.ReadFile(filepath.Join(dir, "redactproxy"))
}

// says checks that the program names itself version: Go takes that from the
// tag of a clean checkout, so another answer is a release of something else.
func says(bin []byte, version string) error {
	f, err := os.CreateTemp("", "redactproxy-version-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(bin)
	if err := errors.Join(err, f.Chmod(0o755), f.Close()); err != nil {
		return err
	}
	b, err := exec.Command(f.Name(), "version").Output()
	if err != nil {
		return err
	}
	if got := strings.TrimSpace(string(b)); got != "redactproxy "+version {
		return fmt.Errorf("the program calls itself %q, not %s: the checkout isn't at the tag, or has changes (git status)", got, version)
	}
	return nil
}

type file struct {
	name string
	mode int64
	data []byte
}

// archive packs files as a .tar.gz with nothing in it of the machine or the
// time that made it.
func archive(files []file) ([]byte, error) {
	var b bytes.Buffer
	gz, err := gzip.NewWriterLevel(&b, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	tw := tar.NewWriter(gz)
	for _, f := range files {
		h := &tar.Header{Name: f.name, Mode: f.mode, Size: int64(len(f.data)), Typeflag: tar.TypeReg, ModTime: time.Unix(0, 0), Format: tar.FormatUSTAR}
		if err := tw.WriteHeader(h); err != nil {
			return nil, err
		}
		if _, err := tw.Write(f.data); err != nil {
			return nil, err
		}
	}
	err = errors.Join(tw.Close(), gz.Close())
	return b.Bytes(), err
}

// placeholder is what a template leaves to a release: @VERSION@ (v1.2.3),
// @NUMBER@ (1.2.3), and @SHA256 name@, the checksum of a file of it.
var placeholder = regexp.MustCompile(`@(VERSION|NUMBER|SHA256 [a-z0-9.-]+)@`)

// fill writes a release's version and checksums into a template.
func fill(text, version string, sums map[string]string) (string, error) {
	var missing []string
	text = placeholder.ReplaceAllStringFunc(text, func(p string) string {
		switch p = strings.Trim(p, "@"); p {
		case "VERSION":
			return version
		case "NUMBER":
			return strings.TrimPrefix(version, "v")
		}
		sum := sums[strings.TrimPrefix(p, "SHA256 ")]
		if sum == "" {
			missing = append(missing, p)
		}
		return sum
	})
	if missing != nil {
		return "", fmt.Errorf("no such file in the release: %s", strings.Join(missing, ", "))
	}
	return text, nil
}

// checksums is checksums.txt, as sha256sum -c and shasum -a 256 -c read it.
func checksums(sums map[string]string) []byte {
	var lines []string
	for name, sum := range sums {
		lines = append(lines, sum+"  "+name+"\n")
	}
	slices.SortFunc(lines, func(a, b string) int { return strings.Compare(a[66:], b[66:]) })
	return []byte(strings.Join(lines, ""))
}

// thirdParty is the licences of what others wrote and the program holds: Go
// itself, the modules it links, and the lists it embeds. They all ask that
// their text comes with a binary.
func thirdParty() ([]byte, error) {
	run := func(goos string, args ...string) (string, error) {
		cmd := exec.Command("go", args...)
		cmd.Env = append(os.Environ(), "GOOS="+goos, "CGO_ENABLED=0")
		b, err := cmd.Output()
		if err != nil {
			return "", fmt.Errorf("go %s: %w", strings.Join(args, " "), err)
		}
		return strings.TrimSpace(string(b)), nil
	}
	root, err := run(runtime.GOOS, "env", "GOROOT")
	if err != nil {
		return nil, err
	}
	parts := map[string][]string{"The Go programming language": {filepath.Join(root, "LICENSE")}}
	for _, goos := range []string{"linux", "darwin"} {
		mods, err := run(goos, "list", "-deps", "-f", "{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}}\t{{.Dir}}{{end}}{{end}}", "./cmd/redactproxy")
		if err != nil {
			return nil, err
		}
		for _, l := range strings.Split(mods, "\n") {
			if name, dir, ok := strings.Cut(l, "\t"); ok {
				parts[name] = glob(dir, "LICENSE*", "COPYING*", "NOTICE*")
			}
		}
	}
	for _, dir := range []string{"internal/detect/bip39", "internal/detect/cl100k", "internal/detect/gitleaks"} {
		parts["The data in "+dir] = glob(dir, "LICENSE*", "NOTICE*")
	}
	var names []string
	for name := range parts {
		names = append(names, name)
	}
	slices.Sort(names)
	var b bytes.Buffer
	b.WriteString("redactproxy holds the work of others. Their licences:\n")
	for _, name := range names {
		if len(parts[name]) == 0 {
			return nil, fmt.Errorf("%s: no licence found", name)
		}
		for _, p := range parts[name] {
			text, err := os.ReadFile(p)
			if err != nil {
				return nil, err
			}
			line := strings.Repeat("=", 72)
			fmt.Fprintf(&b, "\n%s\n%s (%s)\n%s\n\n%s\n", line, name, filepath.Base(p), line, bytes.TrimSpace(text))
		}
	}
	return b.Bytes(), nil
}

func glob(dir string, patterns ...string) []string {
	var found []string
	for _, p := range patterns {
		m, _ := filepath.Glob(filepath.Join(dir, p)) // the patterns are ours
		found = append(found, m...)
	}
	return found
}
