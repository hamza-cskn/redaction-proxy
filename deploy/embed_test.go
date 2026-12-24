package deploy

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// steps are a Dockerfile's instructions, without comments.
func steps(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		if t := strings.TrimSpace(line); t != "" && !strings.HasPrefix(t, "#") {
			out = append(out, t)
		}
	}
	return out
}

// The image of a checkout (make images) and the launcher's own are the same
// but for where the program comes from.
func TestProxyImagesAlike(t *testing.T) {
	checkout, err := os.ReadFile("../Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	own, err := Files.ReadFile("proxy.Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	_, last, ok := strings.Cut(string(checkout), "\nFROM alpine")
	if !ok {
		t.Fatal("no stage from Alpine in ../Dockerfile")
	}
	last = strings.NewReplacer("--from=build /out/redactproxy", "redactproxy", "deploy/proxy-entrypoint.sh", "proxy-entrypoint.sh", "deploy/network-ca.pem", "network-ca.pem").Replace("FROM alpine" + last)
	if got, want := strings.Join(steps(string(own)), "\n"), strings.Join(steps(last), "\n"); got != want {
		t.Errorf("proxy.Dockerfile:\n%s\n\n../Dockerfile's last stage:\n%s", got, want)
	}
}

// A network's CA is for the steps that download; an image that kept it would
// trust that network wherever it is used.
func TestImagesKeepNoCA(t *testing.T) {
	if b, err := Files.ReadFile("network-ca.pem"); err != nil || len(b) > 0 {
		t.Errorf("network-ca.pem holds %d bytes: %v", len(b), err)
	}
	for _, file := range []string{"proxy.Dockerfile", "opencode.Dockerfile", "claude.Dockerfile"} {
		b, err := Files.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		text := strings.ReplaceAll(strings.Join(steps(string(b)), "\n"), "\\\n", "")
		stages := strings.Split("\n"+text, "\nFROM ")[1:]
		used := false
		for i, stage := range stages {
			for _, step := range strings.Split(stage, "\n") {
				if !strings.Contains(step, "network-ca.pem") {
					continue
				}
				used = true
				if !strings.HasPrefix(step, "RUN --mount=type=bind,source=network-ca.pem,") {
					t.Errorf("%s: a layer has the network's CAs: %s", file, step)
				}
				if i == len(stages)-1 && strings.Contains(step, "/etc/ssl/certs/ca-certificates.crt") && !strings.Contains(step, "> /tmp/ca.pem") {
					t.Errorf("%s: the image trusts the network's CAs: %s", file, step)
				}
			}
		}
		if !used {
			t.Errorf("%s: no step knows the network's CAs", file)
		}
		// Trusted before the first download over TLS.
		first := map[string][2]string{"proxy.Dockerfile": {"SSL_CERT_FILE=/tmp/ca.pem apk", "apk add"}, "claude.Dockerfile": {"export NODE_EXTRA_CA_CERTS=/tmp/network-ca.pem", "npm ci"},
			"opencode.Dockerfile": {"cat /tmp/network-ca.pem >> /etc/ssl/certs/ca-certificates.crt", "https://"}}[file]
		if trust, load := strings.Index(text, first[0]), strings.Index(text, first[1]); trust < 0 || load < trust {
			t.Errorf("%s: %q isn't there before %q", file, first[0], first[1])
		}
	}
}

// Docker keeps a file whole in each layer that changes it, if only its mode:
// chmod on OpenCode and Claude Code made the image 620 MB larger. So the last
// stage takes the files as the first one made them ready.
func TestNoFileTwice(t *testing.T) {
	b, err := Files.ReadFile("opencode.Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(strings.Join(steps(string(b)), "\n"), "\\\n", "")
	last := text[strings.LastIndex(text, "\nFROM ")+1:]
	_, after, ok := strings.Cut(last, "\nCOPY --from=fetch ")
	if !ok {
		t.Fatal("the last stage copies nothing from the first")
	}
	changes := regexp.MustCompile(`\b(chmod|chown|chgrp|cp|mv|install|touch|strip|sed)\s`)
	for _, step := range strings.Split(after, "\n") {
		if m := changes.FindString(step); strings.HasPrefix(step, "RUN ") && m != "" {
			t.Errorf("%schanges a file that is in the image already: %s", m, step)
		}
	}
}
