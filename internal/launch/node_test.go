package launch

import (
	"encoding/pem"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

// nodeOptions returns NODE_OPTIONS as the image has them when the user's
// lines set them to before. A shell expands the line as Docker does.
func nodeOptions(t *testing.T, before string) string {
	t.Helper()
	extra := ""
	if before != "" {
		extra = "ENV NODE_OPTIONS=\"" + before + "\"\n"
	}
	d := SandboxDockerfile("base:1", "proxy:1", 1000, 1000, nil, extra)
	if strings.LastIndex(d, "ENV NODE_OPTIONS=") < strings.Index(d, extra) {
		t.Fatalf("NODE_OPTIONS are set before the user's lines:\n%s", d)
	}
	var script string
	for _, l := range strings.Split(d, "\n") {
		if strings.HasPrefix(l, "ENV NODE_OPTIONS=") {
			script += strings.TrimPrefix(l, "ENV ") + "\n"
		}
	}
	out, err := exec.Command("/bin/sh", "-c", "unset NODE_OPTIONS\n"+script+`printf %s "$NODE_OPTIONS"`).Output()
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// Node reads the system's certificate store by NODE_OPTIONS alone, which
// Turborepo hands its tasks (nodejs/nodejs.org: "turbo start"), and the
// user's own options stay.
func TestNodeReadsTheSystemStore(t *testing.T) {
	if got := nodeOptions(t, ""); got != "--use-openssl-ca" {
		t.Errorf("NODE_OPTIONS=%q", got)
	}
	if got := nodeOptions(t, "--max-old-space-size=4096 --conditions=x"); got != "--max-old-space-size=4096 --conditions=x --use-openssl-ca" {
		t.Errorf("NODE_OPTIONS=%q next to the user's", got)
	}
	bin, err := exec.LookPath("node")
	if err != nil {
		t.Skip("no node here")
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0) // the handshakes that fail
	srv.StartTLS()
	defer srv.Close()
	store := filepath.Join(t.TempDir(), "store.pem")
	if err := os.WriteFile(store, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o644); err != nil {
		t.Fatal(err)
	}
	node := func(options string) string {
		cmd := exec.Command(bin, "-e", `require("https").get(process.argv[1], r => { console.log(r.statusCode); r.resume() }).on("error", e => console.log(e.code))`, srv.URL)
		cmd.Env = slices.DeleteFunc(os.Environ(), func(kv string) bool { return strings.HasPrefix(kv, "NODE_") || strings.HasPrefix(kv, "SSL_") })
		// The system's store of this test, where OpenSSL looks for it.
		cmd.Env = append(cmd.Env, "SSL_CERT_FILE="+store, "NODE_OPTIONS="+options)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Errorf("node: %v: %s", err, out)
		}
		return strings.TrimSpace(string(out))
	}
	// The image has nodejs.org's node. Homebrew's reads the system's store unasked.
	unasked := testkit.Wrong
	if node("") == "200" {
		unasked = testkit.Works
	}
	for _, c := range []struct {
		name, options string
		want          string
		gap           testkit.Gap
	}{
		{"the image's options", nodeOptions(t, ""), "200", testkit.Works},
		{"next to the user's", nodeOptions(t, "--max-old-space-size=4096"), "200", testkit.Works},
		// A script that sets its own (vite build with a larger heap) in a
		// task of Turborepo has neither the option nor the variables.
		{"a task's own options", "--max-old-space-size=4096", "200", unasked},
	} {
		got := node(c.options)
		testkit.Check(t, c.gap, got == c.want, "%s: node says %q, want %s", c.name, got, c.want)
	}
}

// NODE_OPTIONS of the user's (-env, a heap size as a rule) take the place of
// the image's, so the launcher adds the option for the proxy's CA to them.
func TestNodeOptionsKeepTheCA(t *testing.T) {
	for given, want := range map[string]string{"--max-old-space-size=8192": "--max-old-space-size=8192 " + nodeCA, "": nodeCA} {
		p := project()
		p.SandboxEnv = []string{"NODE_OPTIONS=" + given}
		if env := svc(composeOf(t, p), "sandbox")["environment"].(map[string]any); env["NODE_OPTIONS"] != want {
			t.Errorf("NODE_OPTIONS=%s: the sandbox gets %q, want %q", given, env["NODE_OPTIONS"], want)
		}
	}
	if env := svc(composeOf(t, project()), "sandbox")["environment"].(map[string]any); env["NODE_OPTIONS"] != nil {
		t.Errorf("NODE_OPTIONS set over the image's: %q", env["NODE_OPTIONS"])
	}
}
