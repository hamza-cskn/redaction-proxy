package deploy

import (
	"os"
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
	last = strings.NewReplacer("--from=build /out/redactproxy", "redactproxy", "deploy/proxy-entrypoint.sh", "proxy-entrypoint.sh").Replace("FROM alpine" + last)
	if got, want := strings.Join(steps(string(own)), "\n"), strings.Join(steps(last), "\n"); got != want {
		t.Errorf("proxy.Dockerfile:\n%s\n\n../Dockerfile's last stage:\n%s", got, want)
	}
}
