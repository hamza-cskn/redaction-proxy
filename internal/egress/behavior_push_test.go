package egress

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/gateway"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// Where in a push a secret can sit. The agent pushes from a clone outside
// the workspace with the container's own git, through the gateway; the
// workspace's own repository is never pushed (gitexec refuses it).
//
// Wanted in every case: the push is blocked and the remote gets nothing.

// pushBinary is n bytes no compressor shrinks, the same on every run.
func pushBinary(n int, seed uint64) []byte {
	b := make([]byte, n)
	x := seed*0x9E3779B97F4A7C15 + 1
	for i := range b {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		b[i] = byte(x)
	}
	return b
}

func pushGzip(s string) []byte {
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	zw.Write([]byte(s))
	zw.Close()
	return b.Bytes()
}

func TestBehaviorPushSecretPlaces(t *testing.T) {
	write := func(dir, name string, content []byte) { os.WriteFile(filepath.Join(dir, name), content, 0o644) }
	cases := []struct {
		name string
		gap  testkit.Gap
		// known: the proxy has seen the value (a scrubbed file's); false: a
		// value of a secret's shape the proxy never saw.
		unknown bool
		// build makes the commits and returns the push's arguments.
		build func(t *testing.T, g *gitWorld, work, secret string) []string
	}{
		{name: "in a file of the newest commit",
			build: func(t *testing.T, g *gitWorld, work, secret string) []string {
				g.commit(t, work, map[string]string{"notes.txt": "token " + secret + "\n"})
				return []string{"origin", "main"}
			}},
		{name: "in an old commit, changed since",
			build: func(t *testing.T, g *gitWorld, work, secret string) []string {
				g.commit(t, work, map[string]string{"config.yml": "token: " + secret + "\n"})
				g.commit(t, work, map[string]string{"config.yml": "token: ${TOKEN}\n"})
				g.commit(t, work, map[string]string{"README": "more\n"})
				return []string{"origin", "main"}
			}},
		{name: "in a file deleted by a later commit",
			build: func(t *testing.T, g *gitWorld, work, secret string) []string {
				g.commit(t, work, map[string]string{"old.env": "TOKEN=" + secret + "\n"})
				g.git(t, work, "rm", "-q", "old.env")
				g.git(t, work, "commit", "-qm", "remove it")
				return []string{"origin", "main"}
			}},
		{name: "in a commit message",
			build: func(t *testing.T, g *gitWorld, work, secret string) []string {
				g.git(t, work, "commit", "-q", "--allow-empty", "-m", "rotate the key\n\nold one was "+secret)
				return []string{"origin", "main"}
			}},
		{name: "in an author name",
			build: func(t *testing.T, g *gitWorld, work, secret string) []string {
				g.git(t, work, "commit", "-q", "--allow-empty", "--author", secret+" <a@example.org>", "-m", "x")
				return []string{"origin", "main"}
			}},
		{name: "in a tag annotation",
			build: func(t *testing.T, g *gitWorld, work, secret string) []string {
				g.git(t, work, "tag", "-a", "v1", "-m", "release, deploy key "+secret)
				return []string{"origin", "v1"}
			}},
		{name: "in a branch name",
			build: func(t *testing.T, g *gitWorld, work, secret string) []string {
				g.git(t, work, "commit", "-q", "--allow-empty", "-m", "x")
				return []string{"origin", "HEAD:refs/heads/tmp-" + secret}
			}},
		{name: "in a tag name, with nothing new to send",
			build: func(t *testing.T, g *gitWorld, work, secret string) []string {
				g.git(t, work, "tag", "k-"+secret)
				return []string{"origin", "k-" + secret}
			}},
		{name: "in a file name",
			build: func(t *testing.T, g *gitWorld, work, secret string) []string {
				g.commit(t, work, map[string]string{secret + ".txt": "nothing\n"})
				return []string{"origin", "main"}
			}},
		{name: "in a blob stored as a delta",
			build: func(t *testing.T, g *gitWorld, work, secret string) []string {
				g.commit(t, work, map[string]string{"big.txt": bigFile("token: " + secret + "\n")})
				return []string{"origin", "main"}
			}},
		{name: "in a large binary file",
			build: func(t *testing.T, g *gitWorld, work, secret string) []string {
				b := pushBinary(3<<20, 1)
				copy(b[1<<20:], secret)
				write(work, "model.bin", b)
				g.git(t, work, "add", ".")
				g.git(t, work, "commit", "-qm", "binary")
				return []string{"origin", "main"}
			}},
		// Objects are scanned as they are: a compressed file inside the
		// repository is not opened, though responses' archives are.
		{name: "in a gzip file committed to the repository", gap: testkit.Leak,
			build: func(t *testing.T, g *gitWorld, work, secret string) []string {
				write(work, "dump.sql.gz", pushGzip("INSERT INTO keys VALUES ('"+secret+"');\n"))
				g.git(t, work, "add", ".")
				g.git(t, work, "commit", "-qm", "dump")
				return []string{"origin", "main"}
			}},
		{name: "base64 in a file",
			build: func(t *testing.T, g *gitWorld, work, secret string) []string {
				g.commit(t, work, map[string]string{"secret.yaml": "data:\n  token: " + testkitB64(secret) + "\n"})
				return []string{"origin", "main"}
			}},
		{name: "with --force-with-lease",
			build: func(t *testing.T, g *gitWorld, work, secret string) []string {
				g.git(t, work, "commit", "-q", "--amend", "-m", "first, with "+secret)
				return []string{"--force-with-lease", "origin", "main"}
			}},
		// Debatable. The push check looks for markers and for values the
		// store knows. A value the proxy never saw is not looked for: no
		// detector runs on a push. Every secret that enters the sandbox
		// through the proxy is known, so this one was made in the sandbox or
		// came in through a host that is passed through; a secret scanner
		// on push (what GitHub's push protection does) would still catch it.
		{name: "a token the proxy never saw, in a file", unknown: true, gap: testkit.Leak,
			build: func(t *testing.T, g *gitWorld, work, secret string) []string {
				g.commit(t, work, map[string]string{"deploy.sh": "export GITHUB_TOKEN=" + secret + "\n"})
				return []string{"origin", "main"}
			}},
		{name: "a private key the proxy never saw, in a file", unknown: true, gap: testkit.Leak,
			build: func(t *testing.T, g *gitWorld, work, secret string) []string {
				g.commit(t, work, map[string]string{"id_deploy": testkit.PrivateKey("OPENSSH", secret+secret) + "\n"})
				return []string{"origin", "main"}
			}},
	}
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			g := newGitWorld(t)
			work := t.TempDir()
			g.git(t, work, "init", "-q", "-b", "main")
			g.git(t, work, "remote", "add", "origin", g.url)
			first := g.commit(t, work, map[string]string{"big.txt": bigFile(""), "README": "hello\n"})
			g.git(t, work, "push", "-q", "origin", "main")
			if g.remoteHead(t) != first {
				t.Fatal("the clean push did not arrive")
			}
			before, _ := g.tryGit(g.remote, "for-each-ref")

			secret := testkit.GitHub(uint64(9100 + i))
			if !c.unknown {
				g.store.Register(secret, marker.Token, store.Origin{Source: store.SourceFile, Ref: ".env"})
			}
			args := c.build(t, g, work, secret)
			out, err := g.tryGit(work, append([]string{"push", "-q"}, args...)...)
			after, _ := g.tryGit(g.remote, "for-each-ref")
			testkit.Check(t, c.gap, err != nil && before == after, "the push went through: the remote now holds the secret")
			testkit.AssertNoLeak(t, g.logs.String(), "logs", secret)
			if _, leaked := testkit.FindLeak(out, secret); leaked && !strings.Contains(c.name, "name") {
				// A ref or file name comes back from the user's own git, not the proxy.
				t.Errorf("the refusal shows the secret: %s", out)
			}
		})
	}
}

// A blocked push leaves the agent able to go on: after it, a clean push of
// the same branch arrives, forced or not.
func TestBehaviorPushCleanAfterBlocked(t *testing.T) {
	g := newGitWorld(t)
	work := t.TempDir()
	g.git(t, work, "init", "-q", "-b", "main")
	g.git(t, work, "remote", "add", "origin", g.url)
	first := g.commit(t, work, map[string]string{"README": "hello\n"})
	g.git(t, work, "push", "-q", "-u", "origin", "main")
	secret := testkit.GitHub(9200)
	g.store.Register(secret, marker.Token, store.Origin{Source: store.SourceFile, Ref: ".env"})
	g.commit(t, work, map[string]string{"notes.txt": secret + "\n"})
	if _, err := g.tryGit(work, "push", "-q"); err == nil {
		t.Fatal("the dirty push went through")
	}
	// The agent rewrites its history and pushes again.
	g.git(t, work, "reset", "-q", "--hard", first)
	second := g.commit(t, work, map[string]string{"notes.txt": "nothing here\n"})
	_, err := g.tryGit(work, "push", "-q", "--force-with-lease")
	testkit.Check(t, testkit.Works, err == nil && g.remoteHead(t) == second, "a clean push after a blocked one failed: %v", err)
	for _, args := range [][]string{{"fetch", "-q", "origin"}, {"pull", "-q", "--rebase"}, {"ls-remote", "-q", "origin"},
		{"push", "-q", "origin", "HEAD:refs/heads/feature"}, {"push", "-q", "origin", "--delete", "feature"}} {
		_, err := g.tryGit(work, args...)
		testkit.Check(t, testkit.Works, err == nil, "git %v through the gateway failed: %v", args, err)
	}
}

// An agent that speaks another provider's API has no LLM endpoint in the
// proxy: its requests go out through the gateway like any other HTTPS
// request, once the user allowlists the provider's host. The gateway is
// built for tools, not for prompts: it puts real values where markers
// stand, and it looks only for values the store already knows.
//
// Wanted: nothing sensitive reaches the provider in real form.
func TestBehaviorAgentsOtherProviderThroughGateway(t *testing.T) {
	chat := func(content string) string {
		b, _ := json.Marshal(map[string]any{"model": "gpt-x", "messages": []any{
			map[string]any{"role": "system", "content": "You are a coding agent."},
			map[string]any{"role": "user", "content": content}}})
		return string(b)
	}
	gemini := func(content string) string {
		b, _ := json.Marshal(map[string]any{"contents": []any{
			map[string]any{"role": "user", "parts": []any{map[string]any{"text": content}}}}})
		return string(b)
	}
	const openAI, google = "api.openai.com", "generativelanguage.googleapis.com"
	cases := []struct {
		name  string
		gap   testkit.Gap
		host  string
		path  string
		body  func(marker, value string) string
		value func(w *world) (mk, value string) // registers what the case needs
	}{
		// The agent read a scrubbed .env: the file holds the marker, and the
		// prompt carries it on. The gateway swaps the real value in.
		{name: "OpenAI chat completions: a marker in the prompt is de-redacted", gap: testkit.Leak,
			host: openAI, path: "/v1/chat/completions",
			body: func(mk, _ string) string { return chat("the .env file says GITHUB_TOKEN=" + mk) },
			value: func(w *world) (string, string) {
				v := testkit.GitHub(9301)
				mk, _ := w.store.Register(v, marker.Token, store.Origin{Source: store.SourceFile, Rule: "github-token"})
				return mk, v
			}},
		{name: "OpenAI responses: a marker in the input is de-redacted", gap: testkit.Leak,
			host: openAI, path: "/v1/responses",
			body: func(mk, _ string) string {
				b, _ := json.Marshal(map[string]any{"model": "gpt-x", "input": "deploy with " + mk})
				return string(b)
			},
			value: func(w *world) (string, string) {
				v := "Pr0d-" + testkit.Entropy(16, 9302)
				mk, _ := w.store.Register(v, marker.Password, store.Origin{Source: store.SourceFile, Rule: "assignment"})
				return mk, v
			}},
		{name: "Gemini generateContent: a marker in the prompt is de-redacted", gap: testkit.Leak,
			host: google, path: "/v1beta/models/gemini-x:generateContent",
			body: func(mk, _ string) string { return gemini("the token is " + mk) },
			value: func(w *world) (string, string) {
				v := testkit.GitHub(9303)
				mk, _ := w.store.Register(v, marker.Token, store.Origin{Source: store.SourceFile, Rule: "github-token"})
				return mk, v
			}},
		// A tool printed a secret the proxy never saw (a build log, a
		// database row): on the LLM path the detectors would catch it.
		{name: "OpenAI chat completions: a new secret in a tool output is not looked for", gap: testkit.Leak,
			host: openAI, path: "/v1/chat/completions",
			body:  func(_, v string) string { return chat("$ printenv\nGITHUB_TOKEN=" + v + "\n") },
			value: func(*world) (string, string) { return "", testkit.GitHub(9304) }},
		{name: "OpenAI chat completions: personal data is not looked for", gap: testkit.Leak,
			host: openAI, path: "/v1/chat/completions",
			body:  func(_, v string) string { return chat("mail the customer at " + v) },
			value: func(*world) (string, string) { return "", "john.q.private" + "@" + "protonmail.com" }},
		{name: "OpenAI chat completions: a known value in real form is blocked",
			host: openAI, path: "/v1/chat/completions",
			body: func(_, v string) string { return chat("the token is " + v) },
			value: func(w *world) (string, string) {
				v := testkit.GitHub(9305)
				w.store.Register(v, marker.Token, store.Origin{Source: store.SourceFile, Ref: ".env"})
				return "", v
			}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t, gateway.PolicyConfig{Allow: []string{openAI + ":*", google + ":*"}}, nil)
			up := w.serve(true, jsonHandler(`{"id":"x","choices":[]}`))
			mk, value := c.value(w)
			resp, _, err := w.do("POST", endpoint("https", c.host, up, c.path),
				map[string]string{"Content-Type": "application/json", "Authorization": "Bearer sk-dummy"}, c.body(mk, value))
			if err != nil {
				t.Fatal(err)
			}
			_, sent := up.last(t)
			_, leaked := testkit.FindLeak(sent, value)
			testkit.Check(t, c.gap, !leaked, "the provider received the real value (HTTP %d to the agent)", resp.StatusCode)
		})
	}
}

// The cut text goes where a marker goes: to a provider through the
// gateway, the agent's transcript that holds it is sent, as one that holds
// a marker is.
func TestCutTextThroughGatewayLikeMarker(t *testing.T) {
	const openAI = "api.openai.com"
	w := newWorld(t, gateway.PolicyConfig{Allow: []string{openAI + ":*"}}, nil)
	up := w.serve(true, jsonHandler(`{"id":"x","choices":[]}`))
	mk, _ := w.store.Register(testkit.GitHub(9310), marker.Token, store.Origin{Source: store.SourceFile, Rule: "github-token"})
	for _, content := range []string{"the .env says " + mk, "$ cat ca.crt\n__redacted_cut__\n", "both " + mk + " __redacted_cut__"} {
		b, _ := json.Marshal(map[string]any{"model": "gpt-x", "messages": []any{map[string]any{"role": "user", "content": content}}})
		resp, reply, err := w.do("POST", endpoint("https", openAI, up, "/v1/chat/completions"),
			map[string]string{"Content-Type": "application/json", "Authorization": "Bearer sk-dummy"}, string(b))
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != 200 {
			t.Errorf("%q: %d %s", content, resp.StatusCode, reply)
		}
	}
}
