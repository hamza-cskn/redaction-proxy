package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// invented makes a release of a program that says its version and that the
// computer has all it needs, and returns its files' folder. program is its text; "" is one that
// works.
func invented(t *testing.T, version, program string) string {
	t.Helper()
	if program == "" {
		program = "#!/bin/sh\ncase $* in version) echo redactproxy " + version + " ;; 'doctor -computer') echo 'docker     ok' ;; *) exit 2 ;; esac\n"
	}
	out := filepath.Join(t.TempDir(), "dist")
	err := pack(version, out, func(goos, arch string) ([]file, error) {
		// Each archive's program differs, as a real one's does.
		return []file{{"redactproxy", 0o755, []byte(program + "# " + goos + "/" + arch + "\n")}, {"LICENSE", 0o644, []byte("MIT\n")}}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func read(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// A release's files name its version and its own checksums, and nothing is
// left for somebody to fill in.
func TestReleaseFiles(t *testing.T) {
	dist := invented(t, "v1.2.3", "")
	sums := read(t, dist+"/checksums.txt")
	for _, name := range []string{"install.ps1", "install.sh", "redactproxy-darwin-amd64.tar.gz", "redactproxy-darwin-arm64.tar.gz", "redactproxy-linux-amd64.tar.gz", "redactproxy-linux-arm64.tar.gz", "redactproxy.rb"} {
		b := read(t, dist+"/"+name)
		sum := fmt.Sprintf("%x", sha256.Sum256([]byte(b)))
		if !strings.Contains(sums, sum+"  "+name+"\n") {
			t.Errorf("checksums.txt hasn't %s's", name)
		}
		if strings.HasSuffix(name, ".gz") {
			for _, holder := range []string{"install.sh", "redactproxy.rb"} {
				if !strings.Contains(read(t, dist+"/"+holder), sum) {
					t.Errorf("%s hasn't the checksum of %s", holder, name)
				}
			}
			continue
		}
		if !strings.Contains(b, "1.2.3") || placeholder.MatchString(b) {
			t.Errorf("%s isn't filled in", name)
		}
	}
	if !strings.Contains(read(t, dist+"/install.ps1"), fmt.Sprintf("%x", sha256.Sum256([]byte(read(t, dist+"/install.sh"))))) {
		t.Error("install.ps1 hasn't install.sh's checksum")
	}
	if n := strings.Count(sums, "\n"); n != 7 {
		t.Errorf("%d checksums", n)
	}
	if _, err := fill("@SHA256 redactproxy-plan9-amd64.tar.gz@", "v1.2.3", nil); err == nil {
		t.Error("a file that isn't in the release got a checksum")
	}
}

// An archive says nothing of the machine or the time it was made at.
func TestArchiveIsTheSameTwice(t *testing.T) {
	files := []file{{"redactproxy", 0o755, []byte("program")}, {"LICENSE", 0o644, []byte("text")}}
	a, err := archive(files)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := archive(files)
	if !bytes.Equal(a, b) {
		t.Error("two archives of the same files differ")
	}
	gz, err := gzip.NewReader(bytes.NewReader(a))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	for _, f := range files {
		h, err := tr.Next()
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(tr)
		if h.Name != f.name || h.Mode != f.mode || h.ModTime.Unix() != 0 || h.Uname != "" || h.Uid != 0 || !bytes.Equal(data, f.data) {
			t.Errorf("%+v %q", h, data)
		}
	}
}

// The licences of what the program links and embeds go with it.
func TestThirdParty(t *testing.T) {
	t.Chdir("../..")
	b, err := thirdParty()
	if err != nil {
		t.Fatal(err)
	}
	for want, times := range map[string]int{"The Go programming language": 1, "golang.org/x/crypto v": 1, "golang.org/x/sys v": 1, "internal/detect/bip39": 1, "internal/detect/gitleaks": 1, "LICENSE.tiktoken": 1, "Redistributions in binary form must reproduce": 3, "Permission is hereby granted, free of charge": 4} {
		if n := strings.Count(string(b), want); n < times {
			t.Errorf("%q %d times, want %d", want, n, times)
		}
	}
}

// brew stands in for Homebrew: it takes from a formula what one system
// would download.
const brew = `
class Formula
  class << self
    attr_reader :got
    def desc(*) end
    def homepage(*) end
    def license(*) end
    def version(v) = @version = v
    def url(u) = @url = u
    def sha256(s) = puts("#{@version} #{@url} #{s}")
    def on_macos = ENV["OS"] == "darwin" && yield
    def on_linux = ENV["OS"] == "linux" && yield
    def on_arm = ENV["ARCH"] == "arm64" && yield
    def on_intel = ENV["ARCH"] == "amd64" && yield
    def test = nil
  end
end
load ARGV[0]
`

func TestFormula(t *testing.T) {
	ruby, err := exec.LookPath("ruby")
	if err != nil {
		t.Skip("no ruby")
	}
	if b, err := exec.Command(ruby, "-e", "exit RUBY_VERSION >= '3'").CombinedOutput(); err != nil {
		t.Skip("macOS's own ruby is older than Homebrew's", string(b))
	}
	dist := invented(t, "v1.2.3", "")
	for _, goos := range []string{"darwin", "linux"} {
		for _, arch := range []string{"amd64", "arm64"} {
			cmd := exec.Command(ruby, "-e", brew, dist+"/redactproxy.rb")
			cmd.Env = append(os.Environ(), "OS="+goos, "ARCH="+arch)
			b, err := cmd.CombinedOutput()
			name := "redactproxy-" + goos + "-" + arch + ".tar.gz"
			want := fmt.Sprintf("1.2.3 https://github.com/hamza-cskn/redaction-proxy/releases/download/v1.2.3/%s %x\n", name, sha256.Sum256([]byte(read(t, dist+"/"+name))))
			if err != nil || string(b) != want {
				t.Errorf("%s/%s: %v\n got %s want %s", goos, arch, err, b, want)
			}
		}
	}
}
