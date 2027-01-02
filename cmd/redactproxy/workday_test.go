package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"io/fs"
	"maps"
	"mime/multipart"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"redactproxy/internal/launch"
	"redactproxy/internal/testkit"
)

// A user works two days on a small project with an agent in the sandbox. Beside it goes
// a twin, a copy of the project in which the same is done without the proxy. A secret
// never shows, and all else is the same, byte for byte.
func TestBehaviorWorkday(t *testing.T) {
	for _, mode := range []string{"default", "paranoid"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			workday(t, mode == "paranoid")
		})
	}
}

func workday(t *testing.T, paranoid bool) {
	out, _ := exec.Command("git", "--exec-path").Output()
	backend := filepath.Join(strings.TrimSpace(string(out)), "git-http-backend")
	if _, err := os.Stat(backend); err != nil {
		t.Skip("git http-backend not installed")
	}
	var (
		token, password = testkit.Entropy(32, 4101), testkit.Entropy(20, 4102)
		old             = testkit.Entropy(24, 4103) // in the history alone
		gitToken        = testkit.GitHub(4105)
		key             = "sk-ant-" + "api03-" + testkit.Entropy(80, 4104)
		later           = testkit.Entropy(28, 4106) // the user sets it at night
	)
	p := newPlayed(t, shop(t, token, password), token, password, old, gitToken, key, later)

	// The history has a token that was taken out again. The team's repository is on a host
	// of their own, and the twin has one like it.
	users(t, p.ws, "init", "-q", "-b", "main")
	users(t, p.ws, "config", "user.name", "Ada")
	users(t, p.ws, "config", "user.email", "ada@example.com")
	change(t, p.ws, "src/orders.js", "process.env.PARTNER_API_TOKEN", "'"+old+"'")
	users(t, p.ws, "add", "-A")
	users(t, p.ws, "commit", "-q", "-m", "the shop")
	change(t, p.ws, "src/orders.js", "'"+old+"'", "process.env.PARTNER_API_TOKEN")
	users(t, p.ws, "commit", "-qam", "read the token from the environment")
	twin, srv := p.twin(), t.TempDir()
	bare := map[string]string{p.ws: filepath.Join(srv, "shop.git"), twin: filepath.Join(srv, "twin.git")}
	for dir, b := range bare {
		users(t, dir, "clone", "-q", "--bare", ".", b)
		users(t, b, "config", "http.receivepack", "true")
		users(t, dir, "remote", "add", "origin", b)
		users(t, dir, "update-ref", "refs/remotes/origin/main", "HEAD") // it is a clone
	}
	users(t, p.ws, "remote", "set-url", "origin", "https://git.partner.example/shop.git")

	// The world outside: a model, the team's git host, a partner's service.
	var mu sync.Mutex
	var prompts, calls []string
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		prompts = append(prompts, r.URL.Path+" "+r.Header.Get("X-Api-Key")+" "+string(b))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"id":"m1","type":"message","role":"assistant","content":[{"type":"text","text":"It is 20."}]}`)
	}))
	t.Cleanup(model.Close)
	host := &cgi.Handler{Path: backend, Env: []string{"GIT_PROJECT_ROOT=" + srv, "GIT_HTTP_EXPORT_ALL=1", "PATH=" + os.Getenv("PATH")}}
	p.serve("git.partner.example", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, pass, _ := r.BasicAuth(); pass != gitToken {
			w.Header().Set("WWW-Authenticate", `Basic realm="git"`)
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		host.ServeHTTP(w, r)
	}))
	const orders = `{"orders": [{"id": 17, "price": 10.50, "count": 2}],  "next": null}`
	p.serve("api.partner.example", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		calls = append(calls, strings.Join([]string{r.Method, r.URL.String(), r.Header.Get("Authorization"), r.Header.Get("Content-Type"), string(b)}, " "))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, orders)
	}))
	p.env["ANTHROPIC_API_KEY"] = key
	putFiles(t, p.home, map[string]string{".git-credentials": "https://ada:" + gitToken + "@git.partner.example\n"})
	p.change = func(cfg *launch.Config) {
		cfg.VendorUpstreams = map[string]string{"anthropic": model.URL}
		cfg.Paranoid, cfg.HomeCredentials = paranoid, true
	}
	home := entries(t, p.home)

	// The morning. The start touches nothing of the user's.
	p.launch()
	known := map[string]gap{
		"fixtures":            {testkit.Wrong, "it holds the archive alone"},
		"fixtures/orders.zip": {testkit.Wrong, "an archive is withheld"},
		"uploads":             {testkit.Wrong, "an empty folder isn't projected"},
		".env.example":        {testkit.FalsePositive, "change-me is taken for a password"},
	}
	p.sees("after the start", known)
	mine := func(when string) {
		t.Helper()
		if !maps.Equal(entries(t, p.ws), entries(t, twin)) || !maps.Equal(entries(t, p.home), home) {
			t.Errorf("%s changed the user's files", when)
		}
	}
	mine("the start")
	example, _ := os.ReadFile(filepath.Join(p.view, ".env.example"))
	p.run.Command("fp " + stands.FindString(setting(string(example), "DB_PASSWORD")))
	delete(known, ".env.example")
	p.eventually("the example reads as the user's", func() bool {
		b, _ := os.ReadFile(filepath.Join(p.view, ".env.example"))
		return strings.Contains(string(b), "change-me")
	})
	for _, line := range []string{"status", "status --short", "log --oneline", "log -p", "show HEAD", "blame src/orders.js", "ls-files",
		"branch", "rev-parse HEAD", "diff HEAD~1", "show HEAD~1:package.json", "describe --always", "stash list", "remote"} {
		p.both(twin, strings.Fields(line)...)
	}

	// The user goes on in their editor while the agent works, in another file and in one of
	// the agent's. What the agent does in the sandbox is done by hand in the twin.
	for _, dir := range []string{p.ws, twin} {
		change(t, dir, "README.md", "It listens on", "The shop listens on")
		change(t, dir, "src/orders.js", "export function total", "// The sum of all orders, in EUR.\nexport function total")
	}
	p.eventually("the sandbox has what the user wrote", func() bool {
		b, _ := os.ReadFile(filepath.Join(p.view, "src/orders.js"))
		return strings.Contains(string(b), "The sum of all orders")
	})
	for _, dir := range []string{p.view, twin} {
		change(t, dir, "src/orders.js", "sum + o.price * o.count", "sum + o.price * o.count * (1 - (o.discount ?? 0))")
		change(t, dir, "config/shop.yml", "timeout: 30s", "timeout: 45s") // beside the password
		change(t, dir, ".env", "PORT=3000", "PORT=3001")
		putFiles(t, dir, map[string]string{"src/discount.js": "export const discount = 0.1\n", "assets/icon.png": "\x89PNG\r\n\x1a\n\x00" + testkit.Entropy(900, 8), "bin/seed.sh": "#!/bin/sh\necho seeding\n"})
		os.Rename(filepath.Join(dir, "test/orders.test.js"), filepath.Join(dir, "test/total.test.js"))
		os.Remove(filepath.Join(dir, "src/password.js"))
	}
	p.eventually("the agent's work is on the user's disk", func() bool { return maps.Equal(entries(t, p.ws), entries(t, twin)) })
	p.sees("after the agent's work", known)
	if kept, _ := filepath.Glob(filepath.Join(p.state, "trash", "*", "src", "password.js")); len(kept) != 1 {
		t.Errorf("the file that the agent deleted is %d times in the trash", len(kept))
	}

	// It commits, and the commit is the one that the user's own git makes, to its hash: it has
	// the same files, parent, author and words. Only the clock is given to the twin's.
	p.both(twin, "checkout", "-q", "-b", "discount")
	p.both(twin, "add", "-A")
	p.both(twin, "status", "--short")
	p.both(twin, "diff", "--cached")
	if out, code := p.git("commit", "-q", "-m", "a discount"); out != "" || code != 0 {
		t.Errorf("git commit: %d %s", code, out)
	}
	at, _ := users(t, p.ws, "log", "-1", "--format=%cI")
	commit := userGit(twin, "commit", "-q", "-m", "a discount")
	commit.Env = append(commit.Env, "GIT_AUTHOR_DATE="+strings.TrimSpace(at), "GIT_COMMITTER_DATE="+strings.TrimSpace(at))
	output(t, commit)
	p.both(twin, "rev-parse", "HEAD")
	p.both(twin, "checkout", "-q", "main")
	p.both(twin, "merge", "discount")
	p.both(twin, "log", "--format=%an <%ae> %s")
	if out, code := p.git("push", "origin", "main"); code != 0 {
		t.Errorf("git push: %s", out)
	}
	users(t, twin, "push", "-q", "origin", "main")
	want, _ := users(t, bare[twin], "rev-parse", "main")
	if got, _ := users(t, bare[p.ws], "rev-parse", "main"); got != want {
		t.Errorf("the team's repository has the commit %s, not %s", got, want)
	}

	// The app calls the partner with what it reads in .env. The host isn't open, then the
	// user is asked, then it goes, and so does a picture.
	call := func(path, kind, body string) (int, string, error) {
		env, _ := os.ReadFile(filepath.Join(p.view, ".env"))
		req, _ := http.NewRequest("POST", "https://api.partner.example"+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+setting(string(env), "PARTNER_API_TOKEN"))
		req.Header.Set("Content-Type", kind)
		resp, err := p.client().Do(req)
		if err != nil {
			return 0, "", err
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b), err
	}
	const page, kind, since = "/v1/orders?page=2", "application/json", `{"since":"2026-12-01"}`
	if code, body, err := call(page, kind, since); err == nil {
		t.Errorf("a host that isn't open answered %d %s", code, body)
	}
	p.run.Command("allow api.partner.example")
	if code, body, _ := call(page, kind, since); code != http.StatusForbidden || !strings.Contains(body, "try again once they have allowed it") {
		t.Errorf("before the yes: %d %s", code, body)
	}
	asked := regexp.MustCompile(`QUESTION (\d+): may the agent send your secret PARTNER_API_TOKEN \(in \.env\) to api\.partner\.example\?`)
	p.eventually("the question", func() bool { return asked.MatchString(p.screen.String()) })
	p.run.Command("approve " + asked.FindStringSubmatch(p.screen.String())[1])
	var form bytes.Buffer
	w := multipart.NewWriter(&form)
	part, _ := w.CreateFormFile("picture", "logo.png")
	logo, _ := os.ReadFile(filepath.Join(p.view, "assets/logo.png"))
	part.Write(logo)
	w.Close()
	sent := [][3]string{{page, kind, since}, {"/v1/pictures", w.FormDataContentType(), form.String()}}
	for i, c := range sent {
		if code, body, err := call(c[0], c[1], c[2]); err != nil || code != 200 || body != orders {
			t.Errorf("after the yes: %d %s %v", code, body, err)
		}
		if got, want := strings.Join(calls[i:], ""), strings.Join([]string{"POST", c[0], "Bearer " + token, c[1], c[2]}, " "); got != want {
			t.Errorf("the partner got %.300q, and the app sent %.300q", got, want)
		}
	}

	// It asks the model about the files that it read.
	var agent struct {
		Providers map[string]struct {
			Settings struct{ BaseURL, APIKey string }
		}
	}
	if err := json.Unmarshal([]byte(p.inside["OPENCODE_CONFIG_CONTENT"]), &agent); err != nil {
		t.Fatal(err)
	}
	to := agent.Providers["anthropic"].Settings
	for i, name := range []string{"src/orders.js", "config/shop.yml", ".env", "package-lock.json"} {
		text, _ := os.ReadFile(filepath.Join(p.view, name))
		sent, _ := json.Marshal(map[string]any{"model": "m", "max_tokens": 10, "messages": []any{map[string]any{"role": "user", "content": "What is this?\n" + string(text)}}})
		req, _ := http.NewRequest("POST", to.BaseURL+"/messages", bytes.NewReader(sent))
		req.Header.Set("X-Api-Key", to.APIKey)
		req.Header.Set("Content-Type", "application/json")
		resp, err := p.client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || !strings.Contains(string(b), "It is 20.") {
			t.Errorf("the model's answer: %d %s", resp.StatusCode, b)
		}
		if got := strings.Join(prompts[i:], ""); got != "/v1/messages "+key+" "+string(sent) {
			t.Errorf("%s: the model got %.300q, the agent sent %.300q", name, got, sent)
		}
	}

	// The evening. At night the user goes on by themselves.
	p.end()
	mine("the stop")
	spoke := p.screen.String()
	forms := maps.Clone(p.forms)
	for _, dir := range []string{p.ws, twin} {
		change(t, dir, "README.md", "# Shop\n", "# The shop\n")
		change(t, dir, ".env", "LOG_LEVEL=debug\n", "LOG_LEVEL=info\nMAIL_PASSWORD="+later+"\n")
	}

	// The next day all is as it was left, and nobody asks again.
	p.launch()
	p.sees("the next day", known)
	for s, form := range forms {
		if p.forms[s] != form {
			t.Errorf("another marker stands for a secret today: %s, and yesterday %s", p.forms[s], form)
		}
	}
	p.both(twin, "status", "--short")
	p.both(twin, "diff")
	if code, body, err := call(page, kind, since); code != 200 {
		t.Errorf("the next day the partner is asked about again: %d %s %v", code, body, err)
	}
	p.end()
	mine("the second day")
	if len(p.asked) > 0 {
		t.Errorf("the starts asked: %q", p.asked)
	}
	// The one thing that the console says at each start: that the tests are read as they are.
	shown, today := regexp.MustCompile(`(?m)^[\d:]+ NOTICE \[files\] values in test files are shown to the agent as they are;.*\n?`), strings.TrimPrefix(p.screen.String(), spoke)
	if n := len(shown.FindAllString(today, -1)); shown.ReplaceAllString(today, "") != "" || paranoid && n != 0 || !paranoid && n != 1 {
		t.Errorf("the next day the console says:\n%s", today)
	}
	if n := strings.Count(p.screen.String(), "QUESTION "); n != 1 {
		t.Errorf("%d questions in two days, not the one about the partner:\n%s", n, &p.screen)
	}
	if strings.Contains(p.screen.String(), "ALARM") {
		t.Errorf("an alarm on ordinary days:\n%s", &p.screen)
	}

	// What was kept, and what was said, has no secret in clear. The audit trail says which
	// secret went where.
	filepath.WalkDir(p.state, func(at string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			b, _ := os.ReadFile(at)
			testkit.AssertNoLeak(t, string(b), at, p.secrets...)
		}
		return err
	})
	testkit.AssertNoLeak(t, p.screen.String()+p.said.String()+p.log.String(), "the launcher's and the proxy's words", p.secrets...)
	var trail strings.Builder
	if err := auditCmd([]string{"-state-dir", p.state, "-n", "0"}, &trail); err != nil {
		t.Error(err)
	}
	for what, line := range map[string]string{
		"the question":        `approval_asked .*host=api\.partner\.example`,
		"the yes":             `approval_granted .*host=api\.partner\.example.* by=user`,
		"the token's way out": `secret_swapped .*host=api\.partner\.example:443 .*position=auth`,
	} {
		if !regexp.MustCompile(line).MatchString(trail.String()) {
			t.Errorf("the audit trail doesn't have %s:\n%s", what, &trail)
		}
	}

	// Starting over takes nothing of the user's.
	if _, err := launch.Reset(t.Context(), p.ws, p.state, false, p.deps()); err != nil {
		t.Fatal(err)
	}
	mine("the reset")
	if left := entries(t, p.view); len(left) > 0 {
		t.Errorf("after the reset the sandbox still has %d files", len(left))
	}
}

// shop is a small, complete project.
func shop(t *testing.T, token, password string) map[string]string {
	t.Helper()
	var packed bytes.Buffer
	z := zip.NewWriter(&packed)
	w, _ := z.Create("orders.csv")
	io.WriteString(w, "id,total\n1,20\n")
	z.Close()
	return map[string]string{
		".env":                "APP_ENV=local\nPORT=3000\nPARTNER_API_TOKEN=" + token + "\nDB_PASSWORD=" + password + "\nLOG_LEVEL=debug\n",
		".env.example":        "APP_ENV=local\nPORT=3000\nPARTNER_API_TOKEN=\nDB_PASSWORD=change-me\nLOG_LEVEL=debug\n",
		".gitignore":          "node_modules/\n.env\nuploads/\n",
		"README.md":           "# Shop\n\nCopy `.env.example` to `.env`, set a password and start with `npm start`.\nIt listens on http://localhost:3000.\n",
		"config/shop.yml":     "shop:\n  currency: EUR\n  password_min_length: 12\n  timeout: 30s\ndatabase:\n  host: localhost\n  password: " + password + "\n",
		"src/orders.js":       "import { hash } from './password.js'\n\nexport const token = process.env.PARTNER_API_TOKEN\n\nexport function total(orders) {\n  return orders.reduce((sum, o) => sum + o.price * o.count, 0)\n}\n",
		"src/password.js":     "import crypto from 'node:crypto'\nexport const hash = (password) => crypto.scryptSync(password, 'salt', 64).toString('hex')\n",
		"test/orders.test.js": "import test from 'node:test'\nimport assert from 'node:assert'\nimport { total } from '../src/orders.js'\n\ntest('the total', () => {\n  assert.equal(total([{ price: 10, count: 2 }]), 20)\n})\n",
		"package.json":        "{\n  \"name\": \"shop\",\n  \"version\": \"1.4.0\",\n  \"type\": \"module\",\n  \"scripts\": { \"start\": \"node src/orders.js\", \"test\": \"node --test\" },\n  \"dependencies\": { \"left-pad\": \"1.3.0\" }\n}\n",
		"package-lock.json":   "{\n  \"name\": \"shop\",\n  \"version\": \"1.4.0\",\n  \"lockfileVersion\": 3,\n  \"packages\": {\n    \"node_modules/left-pad\": {\n      \"version\": \"1.3.0\",\n      \"resolved\": \"https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz\",\n      \"integrity\": \"sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==\"\n    }\n  }\n}\n",
		"assets/logo.png":     "\x89PNG\r\n\x1a\n" + testkit.Entropy(4000, 7) + "\x00\x01\xff",
		"fixtures/orders.zip": packed.String(),
		"bin/deploy.sh":       "#!/bin/sh\nset -eu\necho deploying\n",
		"docs/latest.md":      "-> ../README.md",
		"uploads/":            "",
	}
}

// change puts to in the place of from, once, in a file that has it.
func change(t *testing.T, dir, name, from, to string) {
	t.Helper()
	at := filepath.Join(dir, name)
	b, err := os.ReadFile(at)
	if err != nil || !strings.Contains(string(b), from) {
		t.Fatalf("%s: no %q: %v", name, from, err)
	}
	if err := os.WriteFile(at, []byte(strings.Replace(string(b), from, to, 1)), 0o644); err != nil {
		t.Fatal(err)
	}
}

// setting is the value of name in the lines of an .env file.
func setting(env, name string) string {
	_, v, _ := strings.Cut("\n"+env, "\n"+name+"=")
	v, _, _ = strings.Cut(v, "\n")
	return v
}
