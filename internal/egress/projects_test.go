package egress

import (
	"net/http"
	"strings"
	"testing"

	"redactproxy/internal/detect"
	"redactproxy/internal/gateway"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// What real projects fetch and send when they are installed and run. The
// projects are 226 public repositories; what their files show is in
// internal/launch/projects_test.go, and a known value in a package they
// download in TestPublishedFiles.

// A provider's key goes to the provider unasked when the detector finds it by
// its form. From a .env it is declared at start, whatever its form, and the
// first request waits for the user.
func TestProviderKeyOfProjects(t *testing.T) {
	for _, c := range []struct{ name, key, host string }{
		{"GITHUB_TOKEN", testkit.GitHub(741), "api.github.com"},
		{"STRIPE_SECRET_KEY", "sk_test_" + testkit.Entropy(32, 742), "api.stripe.com"},
		{"OPENAI_API_KEY", "sk-proj-" + testkit.Entropy(40, 743), "api.openai.com"},
	} {
		for _, from := range []struct {
			file, text string
			gap        testkit.Gap
		}{
			{"config.js", "const key = '" + c.key + "'\n", testkit.Works},
			{".env", c.name + "=" + c.key + "\n", testkit.Wrong},
		} {
			t.Run(c.name+" in "+from.file, func(t *testing.T) {
				w, _ := strictWorld(t, gateway.PolicyConfig{Allow: []string{c.host + ":*", "*.test:*"}})
				origin := store.Origin{Source: store.SourceFile, Ref: from.file, InSandbox: true}
				if from.file == ".env" { // as the launch does it with discover's findings
					if _, err := w.store.Register(c.key, marker.Declared, store.Origin{Source: store.SourceFile, Ref: ".env", Rule: "discover"}); err != nil {
						t.Fatal(err)
					}
				}
				seen, err := w.engine.Redact(from.text, detect.ProfileDefault, origin)
				if err != nil {
					t.Fatal(err)
				}
				testkit.AssertNoLeak(t, seen.Text, from.file, c.key)
				ms := marker.FindAll(seen.Text)
				if len(ms) != 1 {
					t.Fatalf("%s: %q", from.file, seen.Text)
				}
				hdr := map[string]string{"Authorization": "Bearer " + seen.Text[ms[0].Start:ms[0].End]}
				up := w.serve(true, echoHandler)
				// To anybody else it waits, whichever file it is from.
				if resp, _, err := w.get(endpoint("https", "other.test", up, "/v1/x"), hdr); err != nil || resp.StatusCode != http.StatusForbidden {
					t.Errorf("to another host: %v %v", resp, err)
				}
				resp, _, err := w.get(endpoint("https", c.host, up, "/v1/x"), hdr)
				if err != nil {
					t.Fatal(err)
				}
				req, _ := up.last(t)
				testkit.Check(t, from.gap, resp.StatusCode == http.StatusOK && req != nil && req.Header.Get("Authorization") == "Bearer "+c.key,
					"to its own host: %d, %d waiting", resp.StatusCode, len(w.store.Pending()))
			})
		}
	}
}

// plaid/quickstart sends its secret in a header that only Plaid has. It waits
// once, and then goes there and nowhere else.
func TestSecretInAHeaderOfProjects(t *testing.T) {
	const host = "sandbox.plaid.com"
	w, _ := strictWorld(t, gateway.PolicyConfig{Allow: []string{host + ":*", "*.test:*"}})
	secret := testkit.Entropy(30, 744)
	mk, err := w.store.Register(secret, marker.Declared, store.Origin{Source: store.SourceFile, Ref: ".env", Rule: "discover"})
	if err != nil {
		t.Fatal(err)
	}
	up := w.serve(true, echoHandler)
	to := func(host string) int {
		t.Helper()
		resp, _, err := w.do(http.MethodPost, endpoint("https", host, up, "/link/token/create"), map[string]string{"PLAID-SECRET": mk, "Content-Type": "application/json"}, "{}")
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode
	}
	if code := to(host); code != http.StatusForbidden {
		t.Fatalf("before the user's yes: %d", code)
	}
	if err := w.store.Decide(0, true); err != nil {
		t.Fatal(err)
	}
	if code := to(host); code != http.StatusOK {
		t.Fatalf("after it: %d", code)
	}
	if req, _ := up.last(t); req.Header.Get("PLAID-SECRET") != secret {
		t.Error("the header doesn't have the real value")
	}
	if code := to("other.test"); code != http.StatusForbidden {
		t.Errorf("to another host: %d", code)
	}
}

// Files that are no text, from a host the policy only allows: a font of
// Google's (vercel/ai-chatbot, shadcn-ui/taxonomy and more), Node's headers
// (WiseLibs/better-sqlite3, brianc/node-postgres), a program from GitHub's
// releases (n8n-io/n8n). The proxy can't look into them, so it refuses them
// unless the host is in "registries" or "uninspected". Whoever reads the
// console has to find that there.
func TestBinaryFromAnAllowedHost(t *testing.T) {
	const host = "fonts.gstatic.com"
	for _, c := range []struct {
		name string
		pol  gateway.PolicyConfig
		gap  testkit.Gap
	}{
		{"allowed", gateway.PolicyConfig{Allow: []string{host + ":*"}}, testkit.Wrong},
		{"a registry", gateway.PolicyConfig{Allow: []string{host + ":*"}, Registries: []string{host}}, testkit.Works},
	} {
		t.Run(c.name, func(t *testing.T) {
			w, bus := strictWorld(t, c.pol)
			up := w.serve(true, func(rw http.ResponseWriter, _ *http.Request) {
				rw.Header().Set("Content-Type", "font/woff2")
				rw.Write([]byte("wOF2\x00\x01\x00\x00\xff"))
			})
			resp, _, err := w.get(endpoint("https", host, up, "/s/inter/v20/x.woff2"), nil)
			if err != nil {
				t.Fatal(err)
			}
			told := false
			for _, e := range bus.Recent(0) {
				told = told || strings.Contains(e.Dest+e.Detail, host)
			}
			testkit.Check(t, c.gap, resp.StatusCode == http.StatusOK || told, "%d, and nothing on the console", resp.StatusCode)
		})
	}
}

// A version that is a known address, as the lock file in the sandbox shows
// it and as the registry's answer does: one is a stand-in, the other a
// marker, and pip and Gradle find no such version
// (fastapi-practices/fastapi_best_architecture, gotson/komga).
func TestRegistryAnswerMatchesTheFile(t *testing.T) {
	const version = "1.1.1.2"
	w, _ := strictWorld(t, gateway.PolicyConfig{Allow: []string{"pypi.org:*"}})
	if _, err := w.store.Register(version, marker.IP, store.Origin{Source: store.SourceFile, Ref: "backend/a.conf"}); err != nil {
		t.Fatal(err)
	}
	file, err := w.engine.Redact("click-plugins=="+version+"\n", detect.ProfileDefault, store.Origin{Source: store.SourceFile, Ref: "requirements.txt", InSandbox: true})
	if err != nil {
		t.Fatal(err)
	}
	shown := strings.TrimSpace(strings.TrimPrefix(file.Text, "click-plugins=="))
	up := w.serve(true, func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "application/vnd.pypi.simple.v1+json")
		rw.Write([]byte(`{"files":[{"filename":"click_plugins-` + version + `.tar.gz"}]}`))
	})
	_, body, err := w.get(endpoint("https", "pypi.org", up, "/simple/click-plugins/"), nil)
	if err != nil {
		t.Fatal(err)
	}
	testkit.Check(t, testkit.Wrong, strings.Contains(body, "click_plugins-"+shown+".tar.gz"), "the file has %s, the answer %s", shown, body)
}

// The default policy has proxy.golang.org, which sends on to a bucket of
// Google's for a large module: "go mod download" stops in
// charmbracelet/crush, getsops/sops, go-task/task and a dozen more.
func TestLargeModuleFromTheGoProxy(t *testing.T) {
	const bucket = "storage.googleapis.com"
	w, _ := strictWorld(t, gateway.PolicyConfig{Allow: []string{"proxy.golang.org:*"}})
	var up *upstream
	up = w.serve(true, func(rw http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/v1.40.0.zip") {
			http.Redirect(rw, r, endpoint("https", bucket, up, "/proxy-golang-org-prod/1a2b3c"), http.StatusFound)
			return
		}
		rw.Header().Set("Content-Type", "application/zip")
		rw.Write(zipOf(map[string]string{"go.mod": "module modernc.org/sqlite\n"}))
	})
	resp, _, err := w.get(endpoint("https", "proxy.golang.org", up, "/modernc.org/sqlite/@v/v1.40.0.zip"), nil)
	if err != nil {
		t.Fatal(err)
	}
	testkit.Check(t, testkit.Wrong, resp.StatusCode == http.StatusOK, "the module's file: %s", resp.Status)
	// Everybody can have a bucket there, so the host as a whole stays closed.
	if resp, _, err := w.get(endpoint("https", bucket, up, "/somebody/x"), nil); err == nil && resp.StatusCode == http.StatusOK {
		t.Error("another bucket is open")
	}
}
