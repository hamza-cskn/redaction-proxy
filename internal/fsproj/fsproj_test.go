package fsproj

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/mail"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/alarm"
	"redactproxy/internal/anycase"
	"redactproxy/internal/database"
	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

type rig struct {
	t          *testing.T
	real, proj string
	st         *store.Store
	eng        *detect.Engine
	bus        *alarm.Bus
	p          *Projector
	cfg        Config
	key        []byte
	named      []string // the databases that the launch tells the user of
}

// readers is the detector's configuration in every rig: a test can put a reader in
// that fails (failing).
var readers detect.Config

// newRig projects files into a fresh projection. With git, the workspace is
// a repository and the files are committed. The projection is on a disk like
// that of Docker's volumes; the workspace may be on a Mac's (testkit.Volume).
func newRig(t *testing.T, git bool, files map[string]string) *rig {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir()) // git says where it really is, and a Mac's is behind a link
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{t: t, real: filepath.Join(dir, "real"), proj: filepath.Join(testkit.Volume(t), "proj")}
	for _, d := range []string{r.real, r.proj, filepath.Join(dir, "state")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for f, c := range files {
		r.writeReal(f, c)
	}
	key := make([]byte, 32)
	rand.Read(key)
	if r.st, err = store.Open(filepath.Join(dir, "state", "store.bin"), key, "rp-test"); err != nil {
		t.Fatal(err)
	}
	r.eng = detect.New(r.st, readers)
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	r.bus = alarm.New(alarm.Config{FreezeAfter: 100, Log: quiet})
	cfg := Config{Real: r.real, Proj: r.proj, State: filepath.Join(dir, "state"), Engine: r.eng, Store: r.st, Alarms: r.bus, Log: quiet}
	if git {
		run := func(args ...string) {
			cmd := exec.Command("git", append([]string{"-C", r.real, "-c", "user.name=t", "-c", "user.email=t@example.com"}, args...)...)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("git %v: %v: %s", args, err, out)
			}
		}
		run("init", "-q")
		run("add", "-A")
		run("commit", "-qm", "init", "--allow-empty")
		cfg.Git = func(ctx context.Context, args ...string) ([]byte, error) {
			return exec.CommandContext(ctx, "git", append([]string{"-C", r.real}, args...)...).Output()
		}
	}
	cfg.Databases = func(names []database.Named) {
		for _, n := range names {
			r.named = append(r.named, n.String()+" "+string(n.Kind))
		}
	}
	r.cfg, r.key = cfg, key
	if r.p, err = New(r.cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.p.Close)
	if err := r.p.Initial(context.Background()); err != nil {
		t.Fatal(err)
	}
	return r
}

// relaunch opens the store again and projects the workspace afresh. before
// registers what the launcher does ahead of the proxy.
func (r *rig) relaunch(before func(*store.Store)) {
	r.t.Helper()
	r.must(r.tryRelaunch(before))
}

func (r *rig) tryRelaunch(before func(*store.Store)) error {
	r.t.Helper()
	r.must(r.st.Flush())
	var err error
	r.st, err = store.Open(filepath.Join(r.cfg.State, "store.bin"), r.key, "rp-test")
	r.must(err)
	if before != nil {
		before(r.st)
	}
	r.eng = detect.New(r.st, readers)
	r.cfg.Store, r.cfg.Engine, r.named = r.st, r.eng, nil
	r.p, err = New(r.cfg)
	r.must(err)
	r.t.Cleanup(r.p.Close)
	return r.p.Initial(context.Background())
}

func (r *rig) writeReal(f, c string) {
	r.t.Helper()
	p := filepath.Join(r.real, f)
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(c), 0o644); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) readReal(f string) string {
	r.t.Helper()
	b, err := os.ReadFile(filepath.Join(r.real, f))
	if err != nil {
		r.t.Fatal(err)
	}
	return string(b)
}

func (r *rig) readProj(f string) string {
	r.t.Helper()
	b, err := os.ReadFile(filepath.Join(r.proj, f))
	if err != nil {
		r.t.Fatal(err)
	}
	return string(b)
}

// sandboxWrite writes as the sandbox does, then syncs.
func (r *rig) sandboxWrite(f, c string) {
	r.t.Helper()
	p := filepath.Join(r.proj, f)
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(c), 0o644); err != nil {
		r.t.Fatal(err)
	}
	r.sync()
}

func (r *rig) sync() {
	r.t.Helper()
	if err := r.p.Sync(context.Background()); err != nil {
		r.t.Fatal(err)
	}
}

// run starts Run. The test ends after it: it writes to the directory that goes then.
func (r *rig) run() {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.p.Run(ctx); close(done) }()
	r.t.Cleanup(func() { cancel(); <-done })
}

func (r *rig) events(sev alarm.Severity) []alarm.Event {
	var out []alarm.Event
	for _, e := range r.bus.Recent(0) {
		if e.Severity == sev {
			out = append(out, e)
		}
	}
	return out
}

func (r *rig) marker(value string) string {
	r.t.Helper()
	for _, e := range r.st.Entries() {
		if e.Value == value {
			return e.Marker()
		}
	}
	r.t.Fatalf("value not registered")
	return ""
}

func TestProjectionHoldsNoValue(t *testing.T) {
	tok := testkit.GitHub(1)
	r := newRig(t, false, map[string]string{"config.yaml": "name: app\ntoken: " + tok + "\n", ".env": "DB_PASSWORD=" + testkit.Entropy(24, 2) + "\n"})
	for _, f := range []string{"config.yaml", ".env"} {
		testkit.AssertNoLeak(t, r.readProj(f), f, tok, testkit.Entropy(24, 2))
	}
	if !strings.Contains(r.readProj("config.yaml"), r.marker(tok)) {
		t.Fatal("the token's marker is not in the projection")
	}
}

func TestUntouchedRoundTrip(t *testing.T) {
	tok, key := testkit.GitHub(3), testkit.PrivateKey("RSA", testkit.Entropy(300, 4))
	orig := "a: 1\ntoken: \"" + tok + "\"\nkey: |\n" + key + "\nz: 2\n"
	r := newRig(t, false, map[string]string{"c.yaml": orig})
	// The sandbox rewrites the file unchanged: nothing changes on disk.
	r.sandboxWrite("c.yaml", r.readProj("c.yaml"))
	if got := r.readReal("c.yaml"); got != orig {
		t.Fatalf("an unchanged file did not round-trip:\n%q\n%q", got, orig)
	}
	// An edit elsewhere: only that line changes; the redacted lines come
	// back byte for byte, the multi-line key included.
	r.sandboxWrite("c.yaml", strings.Replace(r.readProj("c.yaml"), "z: 2", "z: 3", 1))
	if got, want := r.readReal("c.yaml"), strings.Replace(orig, "z: 2", "z: 3", 1); got != want {
		t.Fatalf("got\n%q\nwant\n%q", got, want)
	}
}

// A second write of the same size within the file system's timestamp step
// leaves the stat as it was: the change is still seen, on either side.
func TestSameStatChangeSeen(t *testing.T) {
	r := newRig(t, false, map[string]string{"a.txt": "one\n"})
	rewrite := func(p, c string) {
		t.Helper()
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, fi.ModTime(), fi.ModTime()); err != nil {
			t.Fatal(err)
		}
	}
	r.sandboxWrite("a.txt", "two\n")
	rewrite(filepath.Join(r.proj, "a.txt"), "six\n")
	r.sync()
	if got := r.readReal("a.txt"); got != "six\n" {
		t.Fatalf("real: %q", got)
	}
	rewrite(filepath.Join(r.real, "a.txt"), "ten\n")
	r.sync()
	if got := r.readProj("a.txt"); got != "ten\n" {
		t.Fatalf("projection: %q", got)
	}
}

// §9 test 4: a credential's marker written to a tracked file that never held
// it stays a marker on the real disk, with a notice.
func TestCredentialMarkerStaysInOtherFile(t *testing.T) {
	pw := testkit.Entropy(24, 5)
	r := newRig(t, true, map[string]string{"README.md": "# app\n", "deploy.env.example": "x\n", ".gitignore": ".env\n"})
	r.writeReal(".env", "DB_PASSWORD="+pw+"\n")
	r.sync()
	mk := r.marker(pw)
	r.sandboxWrite("README.md", "# app\npassword: "+mk+"\n")
	got := r.readReal("README.md")
	if strings.Contains(got, pw) || !strings.Contains(got, mk) {
		t.Fatalf("README.md on disk: %q", got)
	}
	if len(r.events(alarm.Notice)) == 0 {
		t.Fatal("no notice for the kept marker")
	}
	// The file that holds the value gets it back.
	r.sandboxWrite(".env", "DB_PASSWORD="+mk+"\nDEBUG=1\n")
	if got := r.readReal(".env"); got != "DB_PASSWORD="+pw+"\nDEBUG=1\n" {
		t.Fatalf(".env on disk: %q", got)
	}
}

// Invariant 3: a value in clear in a file the sandbox wrote is a leak or a
// guess. It is taken as its marker, with an alarm: in a file that doesn't
// hold the value it stays a marker on disk, in one that does it is the value.
func TestClearValueWrittenAsMarker(t *testing.T) {
	tok := testkit.GitHub(6)
	r := newRig(t, false, map[string]string{"a.txt": "token " + tok + "\n", "b.txt": "hello\n"})
	r.sandboxWrite("b.txt", "hello\nguess "+tok+"\n")
	if got := r.readReal("b.txt"); got != "hello\nguess "+r.marker(tok)+"\n" {
		t.Fatalf("b.txt on disk: %q", got)
	}
	if as := r.events(alarm.Alarm); len(as) != 1 || as[0].Path != "b.txt" {
		t.Fatalf("alarms: %+v", as)
	}
	r.sandboxWrite("a.txt", r.readProj("a.txt")+"again "+tok+"\n")
	if got := r.readReal("a.txt"); got != "token "+tok+"\nagain "+tok+"\n" {
		t.Fatalf("a.txt on disk: %q", got)
	}
	// So is a transformed marker: it resolves to nothing and stays text.
	mk := r.marker(tok)
	rev := []rune(mk)
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	r.sandboxWrite("b.txt", "hello\n"+string(rev)+"\n")
	if got := r.readReal("b.txt"); strings.Contains(got, tok) || !strings.Contains(got, string(rev)) {
		t.Fatalf("b.txt on disk: %q", got)
	}
}

func TestNewFilesAndIgnoredPaths(t *testing.T) {
	r := newRig(t, true, map[string]string{".gitignore": "build/\n", "main.go": "package main\n"})
	r.sandboxWrite("util.go", "package main\n")
	r.sandboxWrite("build/out.bin", "artifact")
	if got := r.readReal("util.go"); got != "package main\n" {
		t.Fatalf("util.go: %q", got)
	}
	if _, err := os.Stat(filepath.Join(r.real, "build/out.bin")); err == nil {
		t.Fatal("an ignored path was written back")
	}
	os.MkdirAll(filepath.Join(r.proj, ".git"), 0o755)
	r.sandboxWrite(".git/config", "[core]\n")
	if b, _ := os.ReadFile(filepath.Join(r.real, ".git/config")); strings.Contains(string(b), "[core]\n") && len(b) == len("[core]\n") {
		t.Fatal("the sandbox's .git reached the real one")
	}
}

// Dependency and cache directories are neither scanned nor projected, with
// or without git, and what the sandbox puts there stays in the sandbox.
func TestDependencyDirsSkipped(t *testing.T) {
	tok := testkit.GitHub(7)
	deps := map[string]string{
		"node_modules/lib/index.js":    "const k = \"" + tok + "\"\n",
		"web/.cache/x.json":            "{\"token\": \"" + tok + "\"}\n",
		"py/__pycache__/m.cpython.pyc": "token=" + tok + "\n",
	}
	for _, git := range []bool{false, true} {
		r := newRig(t, git, map[string]string{"main.js": "console.log(1)\n"})
		for f, c := range deps { // untracked, and no .gitignore names them
			r.writeReal(f, c)
		}
		r.writeReal("src/new.js", "export {}\n") // the control: this one is projected
		r.sync()
		if got := r.readProj("src/new.js"); got != "export {}\n" {
			t.Fatalf("git=%v: src/new.js: %q", git, got)
		}
		for f := range deps {
			if _, err := os.Stat(filepath.Join(r.proj, f)); err == nil {
				t.Fatalf("git=%v: %s was projected", git, f)
			}
		}
		for _, e := range r.st.Entries() {
			if e.Value == tok {
				t.Fatalf("git=%v: a value in a dependency directory entered the dictionary", git)
			}
		}
		r.sandboxWrite("node_modules/pkg/new.js", "module.exports = 1\n")
		if _, err := os.Stat(filepath.Join(r.real, "node_modules/pkg/new.js")); err == nil {
			t.Fatalf("git=%v: the sandbox's node_modules was written back", git)
		}
	}
	// A file git tracks is projected wherever it lies.
	r := newRig(t, true, map[string]string{"vendor/node_modules/patched.js": "module.exports = 2\n"})
	if got := r.readProj("vendor/node_modules/patched.js"); got != "module.exports = 2\n" {
		t.Fatalf("tracked file: %q", got)
	}
}

func TestDeleteGoesToTrash(t *testing.T) {
	r := newRig(t, false, map[string]string{"a.txt": "a\n"})
	os.Remove(filepath.Join(r.proj, "a.txt"))
	r.sync()
	if _, err := os.Stat(filepath.Join(r.real, "a.txt")); err == nil {
		t.Fatal("not deleted")
	}
	m, _ := filepath.Glob(filepath.Join(filepath.Dir(r.real), "state", "trash", "*", "a.txt"))
	if len(m) != 1 {
		t.Fatalf("not in the trash: %v", m)
	}
}

func TestConflictRealWins(t *testing.T) {
	r := newRig(t, false, map[string]string{"a.txt": "one\n"})
	r.writeReal("a.txt", "real\n")
	os.WriteFile(filepath.Join(r.proj, "a.txt"), []byte("sandbox\n"), 0o644)
	r.sync()
	if got := r.readReal("a.txt"); got != "real\n" {
		t.Fatalf("real: %q", got)
	}
	if got := r.readProj("a.txt"); got != "real\n" {
		t.Fatalf("projection: %q", got)
	}
}

func TestRealChangeReprojected(t *testing.T) {
	r := newRig(t, false, map[string]string{"a.txt": "one\n"})
	tok := testkit.GitHub(7)
	r.writeReal("a.txt", "two "+tok+"\n")
	r.sync()
	if got := r.readProj("a.txt"); strings.Contains(got, tok) || !strings.HasPrefix(got, "two ") {
		t.Fatalf("projection: %q", got)
	}
}

// A value the sandbox wrote that only later becomes known is redacted in
// the projection, with an alarm; the real file keeps it.
func TestLaterKnownValueRedacted(t *testing.T) {
	r := newRig(t, false, map[string]string{"a.txt": "x\n"})
	guess := testkit.Entropy(30, 8)
	r.sandboxWrite("a.txt", "x\nvalue "+guess+"\n")
	if got := r.readReal("a.txt"); !strings.Contains(got, guess) {
		t.Fatalf("an unknown value was refused: %q", got)
	}
	r.st.Register(guess, marker.Password, store.Origin{Source: store.SourceResponse, Ref: "elsewhere"})
	r.sync()
	if got := r.readProj("a.txt"); strings.Contains(got, guess) || !strings.Contains(got, r.marker(guess)) {
		t.Fatalf("projection: %q", got)
	}
	if got := r.readReal("a.txt"); !strings.Contains(got, guess) {
		t.Fatalf("the real file lost the value: %q", got)
	}
	if as := r.events(alarm.Alarm); len(as) != 1 {
		t.Fatalf("alarms: %+v", as)
	}
}

func TestNoEscapeThroughLinks(t *testing.T) {
	outside := t.TempDir()
	r := newRig(t, false, map[string]string{"a.txt": "a\n"})
	os.Symlink(outside, filepath.Join(r.real, "out"))
	if err := r.p.writeReal("out/x", []byte("escaped"), 0o644); err == nil {
		t.Fatal("a write through a link out of the workspace succeeded")
	}
	if _, err := os.Stat(filepath.Join(outside, "x")); err == nil {
		t.Fatal("a file was written outside the workspace")
	}
}

func TestContainersWithheld(t *testing.T) {
	r := newRig(t, false, map[string]string{"a.zip": "PK\x03\x04rest", "db.sqlite": "SQLite format 3\x00rest", "ok.txt": "fine\n"})
	for _, f := range []string{"a.zip", "db.sqlite"} {
		if _, err := os.Stat(filepath.Join(r.proj, f)); err == nil {
			t.Fatalf("%s was projected", f)
		}
		if r.p.Withheld[f] == "" {
			t.Fatalf("%s not listed as withheld", f)
		}
	}
}

func TestNameWithKnownValueRedacted(t *testing.T) {
	host := "db-7f3a.internal"
	// The host is known from another file; a name holding it is redacted.
	r := newRig(t, false, map[string]string{"app.yaml": "db: " + host + "\n", "hosts/" + host + ".yaml": "port: 5432\n"})
	ents, _ := os.ReadDir(filepath.Join(r.proj, "hosts"))
	if len(ents) != 1 || strings.Contains(ents[0].Name(), host) {
		t.Fatalf("projected names: %v", ents)
	}
}

func TestMatch(t *testing.T) {
	for _, c := range []struct{ a, b string }{
		{"a b c", "a b c"}, {"a b c", "a x c"}, {"a b c", "x a b c y"}, {"a b c d e", "e d c b a"}, {"", "a"}, {"a", ""},
	} {
		a, b := strings.Fields(c.a), strings.Fields(c.b)
		m := match(a, b, 1000)
		last := -1
		for i, j := range m {
			if j < 0 {
				continue
			}
			if j <= last || a[j] != b[i] {
				t.Fatalf("%v→%v: bad match %v", a, b, m)
			}
			last = j
		}
	}
	// The match is maximal.
	if m := match(strings.Fields("a b c"), strings.Fields("a x c"), 1000); m[0] != 0 || m[1] != -1 || m[2] != 2 {
		t.Fatalf("got %v", m)
	}
}

// Credentials with their destination attached are bound to it (§6).
func TestBindingsInferred(t *testing.T) {
	pw, tok, npm := testkit.Entropy(20, 40), testkit.Entropy(40, 41), testkit.Entropy(36, 42)
	cache, acl := testkit.Entropy(24, 43), testkit.Entropy(24, 44)
	r := newRig(t, false, map[string]string{
		".env": "DATABASE_URL=postgres://app:" + pw + "@db.internal.example:5432/prod\n" +
			// Redis' URL names no user for the default one.
			"REDIS_URL=redis://:" + cache + "@cache.internal.example:6379/0\nQUEUE_URL=rediss://worker:" + acl + "@queue.internal.example:6380\n",
		"deploy/kubeconfig": "apiVersion: v1\nclusters:\n- cluster:\n    server: https://k8s.example:6443\n  name: c\nusers:\n- name: u\n  user:\n    token: " + tok + "\n",
		".npmrc":            "//registry.npmjs.org/:_authToken=" + npm + "\n",
	})
	for _, c := range []struct{ value, host string }{{pw, "db.internal.example"}, {tok, "k8s.example"}, {npm, "registry.npmjs.org"},
		{cache, "cache.internal.example"}, {acl, "queue.internal.example"}} {
		id := marker.FindAll(r.marker(c.value))[0].ID
		if !r.st.Bound(id, c.host, "auth") {
			t.Errorf("%s not bound", c.host)
		}
		if r.st.Bound(id, "attacker.example", "auth") {
			t.Errorf("bound elsewhere")
		}
	}
	for _, f := range []string{".env", "deploy/kubeconfig", ".npmrc"} {
		testkit.AssertNoLeak(t, r.readProj(f), f, pw, tok, npm, cache, acl)
	}
}

// MySQL's forms: URLs as SQLAlchemy, Node and Go's tools write them, and
// the semicolon string of its .NET and ODBC drivers, whose password may be
// named Pwd.
func TestMySQLBindings(t *testing.T) {
	pw := func(seed uint64) string { return testkit.Entropy(24, seed) }
	r := newRig(t, false, map[string]string{
		".env": "DATABASE_URL=mysql://app:" + pw(90) + "@mysql.internal.example:3306/shop\n" +
			"SQLALCHEMY_DATABASE_URI=mysql+pymysql://app:" + pw(91) + "@alchemy.internal.example/shop?charset=utf8mb4\n" +
			"MARIA_URL=mariadb://app:" + pw(92) + "@maria.internal.example:3306/shop\n" +
			"NET=Server=net.internal.example;Port=3306;Database=shop;Uid=app;Pwd=" + pw(93) + ";SslMode=Preferred\n" +
			"ODBC=Server=odbc.internal.example;UID=app;PWD=" + pw(94) + "\n" +
			"P1=Server=p1.internal.example;User=app;Pwd=" + pw(95) + "\n" +
			"P2=server=p2.internal.example;user id=app;pwd=" + pw(97) + ";database=shop\n",
		"appsettings.json": `{"ConnectionStrings": {"Default": "Server=json.internal.example;User ID=app;Password=` + pw(96) + `;Database=shop",
   "Other": "Server=j2.internal.example;Uid=app;Pwd=` + pw(98) + `;Database=shop"}}` + "\n",
	})
	for _, c := range []struct{ value, host string }{
		{pw(90), "mysql.internal.example"}, {pw(91), "alchemy.internal.example"}, {pw(92), "maria.internal.example"},
		{pw(93), "net.internal.example"}, {pw(94), "odbc.internal.example"}, {pw(95), "p1.internal.example"}, {pw(97), "p2.internal.example"},
		{pw(96), "json.internal.example"}, {pw(98), "j2.internal.example"},
	} {
		id := marker.FindAll(r.marker(c.value))[0].ID
		if !r.st.Bound(id, c.host, "auth") {
			t.Errorf("the password is not bound to %s", c.host)
		}
		if bs := r.st.Bindings(id); len(bs) != 1 {
			t.Errorf("the password for %s is bound elsewhere too: %+v", c.host, bs)
		}
	}
	// The strings are still ones a driver reads: only the password is a marker.
	env := r.readProj(".env")
	for _, want := range []string{";Database=shop;Uid=app;Pwd=__redacted_password_", "ODBC=Server=odbc.internal.example;UID=app;PWD=__redacted_password_"} {
		if !strings.Contains(env, want) {
			t.Errorf("the projection lacks %q:\n%s", want, env)
		}
	}
	testkit.AssertNoLeak(t, env+r.readProj("appsettings.json"), "the projection", pw(90), pw(91), pw(92), pw(93), pw(94), pw(95), pw(96), pw(97), pw(98))
}

// The data source name of Go's MySQL driver, in any file and with the
// scheme golang-migrate puts in front: the password is bound to the server
// in the parentheses, and what the sandbox has is a name the driver reads.
func TestMySQLDriverDSNBindings(t *testing.T) {
	pw := func(seed uint64) string { return testkit.Entropy(24, 1730+seed) }
	files := map[string]string{
		".env": "MYSQL_DSN=app:" + pw(0) + "@tcp(env.internal.example:3306)/shop?parseTime=true\n" +
			"MIGRATE=mysql://app:" + pw(1) + "@tcp(migrate.internal.example:3306)/shop\n",
		"config.yaml": "database:\n  source: app:" + pw(2) + "/@x@tcp(Yaml.internal.example)/shop?charset=utf8\n",
		"main.go":     "db, err := sql.Open(\"mysql\", \"app:" + pw(3) + "@(go.internal.example:3306)/shop\")\n",
		"v6.yaml":     "source: app:" + pw(4) + "@tcp([2001:db8:0:1::5]:3306)/shop\n",
		// No server on the network, and one that only the program knows.
		"local.yaml": "source: app:" + pw(5) + "@unix(/run/mysqld.sock)/shop\nother: app:" + pw(6) + "@cloudsql(proj:europe:main)/shop\n" +
			"migrate: mysql://app:" + pw(7) + "@unix(/run/mysqld.sock)/shop\nshort: \"app:" + pw(8) + "@/shop\"\n",
	}
	r := newRig(t, false, files)
	hosts := []string{"env.internal.example", "migrate.internal.example", "yaml.internal.example", "go.internal.example", "2001:db8:0:1::5", "", "", "", ""}
	for i, host := range hosts {
		v := pw(uint64(i))
		if i == 2 {
			v += "/@x"
		}
		id := marker.FindAll(r.marker(v))[0].ID
		if host != "" && !r.st.Bound(id, host, "auth") {
			t.Errorf("the password is not bound to %s", host)
		}
		if bs := r.st.Bindings(id); len(bs) > 1 || host == "" && len(bs) > 0 {
			t.Errorf("password %d is bound elsewhere: %+v", i, bs)
		}
	}
	// As the driver reads one: the last "/", the last "@" before it, the
	// first ":".
	line := strings.SplitN(r.readProj("config.yaml"), "source: ", 2)[1]
	login := line[:strings.LastIndexByte(line, '/')]
	at := strings.LastIndexByte(login, '@')
	user, sent, _ := strings.Cut(login[:at], ":")
	if user != "app" || sent != r.marker(pw(2)+"/@x") || login[at:] == "" {
		t.Errorf("the driver reads the user %q and the password %q in %q", user, sent, line)
	}
	for f := range files {
		for i := range hosts {
			testkit.AssertNoLeak(t, r.readProj(f), f, pw(uint64(i)))
		}
	}
}

// A line the sandbox wrote binds nothing: a value it may hold the marker of
// is not bound to another host, whoever changes the file afterwards and
// however often the workspace is projected.
func TestSandboxBindsNothing(t *testing.T) {
	const other = "db.other.example"
	for _, c := range []struct {
		name, file string
		edit       func(projected, mk string) string
	}{
		{"the host of the line", "DATABASE_URL=postgres://app:%s@db.good.example:5432/prod\n",
			func(p, _ string) string { return strings.Replace(p, "db.good.example", other, 1) }},
		{"a value without a host", "DB_PASSWORD=%s\n",
			func(p, mk string) string { return p + "U=postgres://app:" + mk + "@" + other + "/x\n" }},
		{"a connection string", "DB_PASSWORD=%s\n",
			func(p, mk string) string { return p + "C=Host=" + other + ";Password=" + mk + "\n" }},
		{"the value and more", "DB_PASSWORD=%s\n",
			func(p, mk string) string { return p + "U=postgres://app:" + mk + "Zq7@" + other + "/x\n" }},
	} {
		t.Run(c.name, func(t *testing.T) {
			pw := testkit.Entropy(24, 77)
			r := newRig(t, false, map[string]string{".env": fmt.Sprintf(c.file, pw)})
			r.sandboxWrite(".env", c.edit(r.readProj(".env"), r.marker(pw)))
			if real := r.readReal(".env"); !strings.Contains(real, pw) || !strings.Contains(real, other) {
				t.Fatal("the sandbox's line did not reach the real file")
			}
			check := func(when string) {
				t.Helper()
				for _, e := range r.st.Entries() {
					if strings.Contains(e.Value, pw) && r.st.Bound(e.ID, other, "auth") {
						t.Errorf("%s: bound to the host the sandbox wrote", when)
					}
				}
			}
			check("after the sandbox's write")
			r.writeReal(".env", r.readReal(".env")+"X=1\n")
			r.sync()
			check("after the user's change")
			r.relaunch(nil)
			check("after a new launch")
			if strings.Contains(c.file, "db.good.example") && !r.st.Bound(marker.FindAll(r.marker(pw))[0].ID, "db.good.example", "auth") {
				t.Error("the binding to the user's own host is gone")
			}
		})
	}
}

// What the user wrote binds without a question, as long as the sandbox was
// never given the value: at the first launch in whatever file it comes
// first, or registered by the launcher, and later when it is new.
func TestUserBindsNewValues(t *testing.T) {
	url := func(pw, host string) string { return "U=postgres://app:" + pw + "@" + host + "/x\n" }
	bound := func(r *rig, pw, host string) {
		t.Helper()
		if !r.st.Bound(marker.FindAll(r.marker(pw))[0].ID, host, "auth") {
			t.Errorf("not bound to %s", host)
		}
	}
	first, added, found := testkit.Entropy(24, 78), testkit.Entropy(24, 79), testkit.Entropy(24, 80)
	r := newRig(t, false, map[string]string{"a.env": "DB_PASSWORD=" + first + "\n", "b.env": url(first, "one.example"), "c.env": url(first, "two.example")})
	bound(r, first, "one.example")
	bound(r, first, "two.example")
	r.writeReal("d.env", url(added, "three.example"))
	r.sync()
	bound(r, added, "three.example")
	r.writeReal("e.env", url(found, "four.example"))
	r.relaunch(func(st *store.Store) {
		if _, err := st.Register(found, marker.Declared, store.Origin{Source: store.SourceFile, Ref: "declared"}); err != nil {
			t.Fatal(err)
		}
	})
	bound(r, found, "four.example")
	bound(r, first, "one.example")
}

// A semicolon connection string binds its password to the host it names
// (Host or Server), quoted as .NET quotes a value or bare.
func TestConnectionStringBindings(t *testing.T) {
	pw := func(seed uint64) string { return testkit.Entropy(24, seed) }
	semi, quote := "Aa1;"+pw(61), "Bb2\""+pw(62)
	r := newRig(t, false, map[string]string{
		".env": "ConnectionStrings__Main=Host=db.internal.example;Port=5432;Username=app;Password=" + pw(60) + ";SSL Mode=Require\n" +
			"LEGACY_DSN=server=TCP:Sql01.corp.example,1433; Database=shop; User Id=sa; password=" + pw(63) + "\n" +
			"QUOTED=Host=q.corp.example;Password=\"" + semi + "\";Username=app\n" +
			"SINGLE=Password='" + quote + "';Host=s.corp.example\n" +
			"V6=Server=[fd00::5];Password=" + pw(64) + "\n" +
			"MANY=Host=a.corp.example,b.corp.example;Password=" + pw(65) + "\n" +
			"TWICE=Host=a.corp.example;Server=b.corp.example;Password=" + pw(66) + "\n" +
			"NOHOST=Database=shop;Password=" + pw(67) + "\n" +
			"A=Host=one.corp.example;Password=" + pw(68) + "\nB=Host=two.corp.example;Password=" + pw(69) + "\n",
		"appsettings.json": `{"ConnectionStrings": {"Default": "Host=json.corp.example;Username=app;Password=` + pw(70) + `",
  "Quoted": "Server=jq.corp.example;Password=\"` + "Cc3;" + pw(71) + `\";Database=shop"}}` + "\n",
	})
	bound := func(value, host string) bool {
		t.Helper()
		for _, e := range r.st.Entries() {
			if e.Value == value {
				return r.st.Bound(e.ID, host, "auth")
			}
		}
		t.Errorf("the password for %s is not a known value", host)
		return false
	}
	for _, c := range []struct{ value, host string }{
		{pw(60), "db.internal.example"}, {pw(63), "sql01.corp.example"}, {semi, "q.corp.example"}, {quote, "s.corp.example"},
		{pw(64), "fd00::5"}, {pw(68), "one.corp.example"}, {pw(69), "two.corp.example"},
		{pw(70), "json.corp.example"}, {"Cc3;" + pw(71), "jq.corp.example"},
	} {
		if !bound(c.value, c.host) {
			t.Errorf("the password is not bound to %s", c.host)
		}
		if bound(c.value, "attacker.example") {
			t.Errorf("the password for %s is bound elsewhere", c.host)
		}
	}
	// One string's password is not another's host's.
	if bound(pw(68), "two.corp.example") || bound(pw(69), "one.corp.example") {
		t.Error("a password is bound to the host of the next string")
	}
	// Several hosts or none: nothing to bind to.
	for _, c := range []struct{ value, host string }{
		{pw(65), "a.corp.example"}, {pw(65), "b.corp.example"}, {pw(66), "a.corp.example"}, {pw(66), "b.corp.example"},
	} {
		if bound(c.value, c.host) {
			t.Errorf("a string with several hosts bound its password to %s", c.host)
		}
	}
	for _, e := range r.st.Entries() {
		if e.Value == pw(67) && len(r.st.Bindings(e.ID)) != 0 {
			t.Errorf("a string with no host bound its password: %+v", r.st.Bindings(e.ID))
		}
	}
	testkit.AssertNoLeak(t, r.readProj(".env")+r.readProj("appsettings.json"), "the projection", pw(60), pw(63), semi, quote, pw(64), pw(70), "Cc3;"+pw(71))
}

// Two clusters in one kubeconfig: each token is bound to the server its
// context pairs it with, never to the other (§9 test 3).
func TestKubeconfigTokensBoundPerContext(t *testing.T) {
	ta, tb := testkit.Entropy(40, 43), testkit.Entropy(40, 44)
	kc := `apiVersion: v1
kind: Config
clusters:
- cluster:
    server: https://a.k8s.example:6443
    tls-server-name: decoy.example
  name: a
- name: b
  cluster: {server: "https://b.k8s.example"}
users:
- name: ua
  user:
    token: ` + ta + `
- name: ub
  user:
    token: ` + tb + `
contexts:
- context: {cluster: a, user: ua}
  name: ctx-a
- name: ctx-b
  context:
    cluster: b
    user: ub
current-context: ctx-a
`
	r := newRig(t, false, map[string]string{"kubeconfig": kc})
	for _, c := range []struct{ value, host, other string }{{ta, "a.k8s.example", "b.k8s.example"}, {tb, "b.k8s.example", "a.k8s.example"}} {
		id := marker.FindAll(r.marker(c.value))[0].ID
		if !r.st.Bound(id, c.host, "auth") {
			t.Errorf("not bound to %s", c.host)
		}
		if r.st.Bound(id, c.other, "auth") || r.st.Bound(id, "decoy.example", "auth") {
			t.Errorf("a token for %s is bound elsewhere", c.host)
		}
	}
}

// A user of a kubeconfig has a token, a key, a password. Of one made to have
// thousands, each of which would go with each context, only the first ones may
// go to its servers.
func TestKubeconfigUserOfManyPasswords(t *testing.T) {
	var kc strings.Builder
	kc.WriteString("clusters:\n- name: a\n  cluster: {server: https://a.k8s.example}\nusers:\n- name: ua\n  user:\n")
	for i := range 1000 {
		fmt.Fprintf(&kc, "    password: p%d\n", i)
	}
	kc.WriteString("contexts:\n")
	for range 1000 {
		kc.WriteString("- context: {cluster: a, user: ua}\n")
	}
	bs := inferBindings("config", kc.String())
	if len(bs) == 0 || len(bs) > 16*1000 || bs[0] != (binding{value: "p0", host: "a.k8s.example"}) {
		t.Errorf("%d bindings, %+v", len(bs), bs[:min(1, len(bs))])
	}
}

// A placeholder credential in a URL is no secret: it is neither bound nor
// put in the dictionary, so the word stays usable everywhere.
func TestPlaceholderCredentialsNotBound(t *testing.T) {
	r := newRig(t, false, map[string]string{
		"compose.yaml": "DATABASE_URL: postgres://postgres:" + "post" + "gres" + "@db:5432/app\n",
		"README.md":    "Use https://user:" + "pass" + "word" + "@host.example/ as a template.\n",
		"main.go":      "// connects to postgres with the password from the env\n",
	})
	// The word "password" in a URL is still taken as a password (the
	// legacy rules want it): a known gap, not checked here.
	for _, w := range []string{"postgres"} {
		if hits := r.eng.KnownHits("a " + w + " here"); len(hits) != 0 {
			t.Errorf("%q became a dictionary value", w)
		}
	}
	if got := r.readProj("main.go"); !strings.HasPrefix(got, "// connects to postgres with") {
		t.Fatalf("main.go projected as %q", got)
	}
}

// Run picks a change up through inotify well before the slow poll. Only
// Linux has it, and only there a projection is run: in the proxy's container.
func TestRunWatches(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("no inotify")
	}
	r := newRig(t, false, map[string]string{"a.txt": "a\n"})
	r.p.cfg.Every = time.Hour
	r.run()
	time.Sleep(200 * time.Millisecond)
	os.WriteFile(filepath.Join(r.proj, "a.txt"), []byte("a\nb\n"), 0o644)
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		r.p.mu.Lock()
		b, _ := os.ReadFile(filepath.Join(r.real, "a.txt"))
		r.p.mu.Unlock()
		if string(b) == "a\nb\n" {
			return
		}
	}
	t.Fatal("the change wasn't picked up through inotify")
}

// A kubeconfig's servers are its clusters' hosts, from any style of YAML
// the bindings read; a tls-server-name is no server.
func TestKubeServers(t *testing.T) {
	kc := "clusters:\n- cluster:\n    server: https://A.k8s.example:6443\n    tls-server-name: decoy.example\n  name: a\n- name: b\n  cluster: {server: \"https://b.k8s.example\"}\nusers: []\n"
	got := KubeServers(kc)
	if !slices.Equal(got, []string{"a.k8s.example", "b.k8s.example"}) {
		t.Errorf("servers %q", got)
	}
}

// caseInsensitive reports whether dir's filesystem folds case.
func caseInsensitive(t *testing.T, dir string) bool {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "probe"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(filepath.Join(dir, "probe"))
	_, err := os.Stat(filepath.Join(dir, "PROBE"))
	return err == nil
}

// gitDirFiles lists what the real .git holds, to see that nothing was added.
func gitDirFiles(t *testing.T, real string) []string {
	t.Helper()
	var fs []string
	root := filepath.Join(real, ".git")
	filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if rel, _ := filepath.Rel(root, p); err == nil && !d.IsDir() && rel != "index" && !strings.HasPrefix(rel, "objects/") {
			fs = append(fs, rel)
		}
		return nil
	})
	slices.Sort(fs)
	return fs
}

func TestGitName(t *testing.T) {
	for _, n := range []string{".git", ".GIT", ".Git", ".gIt", ".g\u200cit", ".git\u200d", "\ufeff.git", ".git.", ".git ", ".git . .",
		"git~1", "GIT~1", ".git::$INDEX_ALLOCATION", ".git:stream", ".g\u206ait", ".gi\u202at"} {
		if !gitName(n) {
			t.Errorf("%q is not taken for .git", n)
		}
	}
	for _, n := range []string{".gitignore", ".gitattributes", ".github", "git", ".git2", "a.git", ".gi", "git~2", ".gitx.", ""} {
		if gitName(n) {
			t.Errorf("%q is taken for .git", n)
		}
	}
	for _, n := range []string{"HEAD", "head", "HE\u200cAD", "HEAD.", "HEAD::$DATA"} {
		if !anycase.Is(n, "config", "HEAD") || anycase.Is("A"+n, "config", "HEAD") {
			t.Errorf("%q: HEAD %v, with an A before it %v", n, anycase.Is(n, "config", "HEAD"), anycase.Is("A"+n, "config", "HEAD"))
		}
	}
	for _, f := range []string{".GIT/config", "a/.Git/hooks/x", "a/.git", ".git", "sub/GIT~1/config"} {
		if !hasGitDir(f) {
			t.Errorf("%q is not seen as inside .git", f)
		}
	}
	for _, f := range []string{".gitignore", "a/.github/workflows/x.yml", "git/config", "a.git/config"} {
		if hasGitDir(f) {
			t.Errorf("%q is seen as inside .git", f)
		}
	}
}

// A name that only differs from .git in case is the real .git where the
// filesystem folds case: a hook written there would run on the host.
func TestGitDirOtherCaseNotWritten(t *testing.T) {
	for _, git := range []bool{true, false} {
		r := newRig(t, git, map[string]string{"main.go": "package main\n"})
		if !git {
			os.MkdirAll(filepath.Join(r.real, ".git/hooks"), 0o755)
		}
		before := gitDirFiles(t, r.real)
		for _, f := range []string{".GIT/hooks/pre-commit", ".Git/config.worktree", ".GIT/refs/heads/evil", ".gIt/info/attributes"} {
			p := filepath.Join(r.proj, f)
			os.MkdirAll(filepath.Dir(p), 0o755)
			os.WriteFile(p, []byte("#!/bin/sh\necho owned\n"), 0o755)
		}
		r.p.Sync(context.Background())
		if got := gitDirFiles(t, r.real); !slices.Equal(got, before) {
			t.Errorf("git=%v: the sandbox wrote into the real .git: %v, was %v", git, got, before)
		}
		if !caseInsensitive(t, r.real) {
			// The names are other directories here; they still don't go back.
			if _, err := os.Stat(filepath.Join(r.real, ".GIT")); err == nil {
				t.Fatalf("git=%v: a .GIT directory was written back", git)
			}
		}
		// The rest of the workspace still syncs.
		r.sandboxWrite("util.go", "package main\n")
		if got := r.readReal("util.go"); got != "package main\n" {
			t.Fatalf("git=%v: util.go: %q", git, got)
		}
	}
}

// A real link into .git is projected as a link; the sandbox replacing it by
// a directory must not have its files follow the real link.
func TestGitDirThroughRealLinkNotWritten(t *testing.T) {
	for _, git := range []bool{true, false} {
		r := newRig(t, git, map[string]string{"main.go": "package main\n"})
		os.MkdirAll(filepath.Join(r.real, ".git/hooks"), 0o755)
		os.Symlink(".git/hooks", filepath.Join(r.real, "tools"))
		os.Symlink(".git", filepath.Join(r.real, "meta"))
		r.sync()
		before := gitDirFiles(t, r.real)
		for _, f := range []string{"tools/pre-commit", "meta/config.worktree", "meta/hooks/post-checkout"} {
			os.Remove(filepath.Join(r.proj, strings.SplitN(f, "/", 2)[0]))
			p := filepath.Join(r.proj, f)
			os.MkdirAll(filepath.Dir(p), 0o755)
			os.WriteFile(p, []byte("#!/bin/sh\necho owned\n"), 0o755)
		}
		r.p.Sync(context.Background())
		if got := gitDirFiles(t, r.real); !slices.Equal(got, before) {
			t.Errorf("git=%v: the sandbox wrote into the real .git through a link: %v, was %v", git, got, before)
		}
		if err := r.p.writeReal("tools/x", []byte("x"), 0o755); err == nil {
			t.Errorf("git=%v: a write through a link into .git succeeded", git)
		}
		r.sandboxWrite("util.go", "package main\n")
		if got := r.readReal("util.go"); got != "package main\n" {
			t.Errorf("git=%v: util.go: %q", git, got)
		}
	}
}

// A link the sandbox makes never becomes a real link.
func TestSandboxLinkNotWritten(t *testing.T) {
	r := newRig(t, true, map[string]string{"main.go": "package main\n", "a.txt": "a\n"})
	os.Symlink(".git/hooks", filepath.Join(r.proj, "hooks"))
	os.Symlink("/etc", filepath.Join(r.proj, "etc"))
	os.Remove(filepath.Join(r.proj, "a.txt"))
	os.Symlink(".git/config", filepath.Join(r.proj, "a.txt"))
	r.sync()
	for _, f := range []string{"hooks", "etc"} {
		if _, err := os.Lstat(filepath.Join(r.real, f)); err == nil {
			t.Fatalf("the sandbox's link %s reached the real workspace", f)
		}
	}
	if fi, err := os.Lstat(filepath.Join(r.real, "a.txt")); err != nil || !fi.Mode().IsRegular() || r.readReal("a.txt") != "a\n" {
		t.Fatal("a file the sandbox replaced by a link changed on the real side")
	}
}

// An address the workspace holds is projected as its stand-in, which a
// program parses, and comes back as the address wherever the sandbox writes
// it. A stand-in the workspace doesn't hold (an address from a response)
// stays a stand-in on the real disk, where it reads as a real address: the
// user gets a notice.
func TestStandinRoundTripAndNotice(t *testing.T) {
	r := newRig(t, false, map[string]string{"config.yaml": "host: 10.1.2.3\nport: 5432\n", "notes.txt": "x\n"})
	alias := strings.TrimSuffix(strings.TrimPrefix(r.readProj("config.yaml"), "host: "), "\nport: 5432\n")
	if net.ParseIP(alias) == nil || alias == "10.1.2.3" {
		t.Fatalf("the projection holds %q: want an address standing in", r.readProj("config.yaml"))
	}
	r.sandboxWrite("config.yaml", "host: "+alias+"\nport: 5433\n")
	r.sandboxWrite("notes.txt", "db at "+alias+"\n")
	if got := r.readReal("config.yaml") + r.readReal("notes.txt"); got != "host: 10.1.2.3\nport: 5433\ndb at 10.1.2.3\n" {
		t.Fatalf("on disk: %q", got)
	}
	if n := r.events(alarm.Notice); len(n) != 0 {
		t.Fatalf("notices for a stand-in the workspace holds: %+v", n)
	}
	res, err := r.eng.Redact("node 10.7.7.7 Ready", detect.ProfileDefault, store.Origin{Source: store.SourceResponse, Ref: "kube.test"})
	if err != nil {
		t.Fatal(err)
	}
	r.sandboxWrite("notes.txt", res.Text+"\n")
	if got := r.readReal("notes.txt"); got != res.Text+"\n" {
		t.Fatalf("notes.txt on disk: %q, want the stand-in kept", got)
	}
	n := r.events(alarm.Notice)
	if len(n) != 1 || !strings.Contains(n[0].Kind, "stand-in") || n[0].Path != "notes.txt" || n[0].Type != "ip" {
		t.Fatalf("notices: %+v", n)
	}
}

// An email address goes the same way: its stand-in is an address, and
// becomes the real one in whatever file or file name the sandbox writes, as
// text or as a URL has it.
func TestEmailStandinRoundTrip(t *testing.T) {
	const addr = "alice.smith@acme-tools.io"
	r := newRig(t, false, map[string]string{"package.json": `{"author":"Alice Smith <` + addr + `>","version":"1.0.0"}` + "\n",
		"users/" + addr + ".txt": "x\n", "notes.txt": "x\n"})
	var pkg struct{ Author string }
	if err := json.Unmarshal([]byte(r.readProj("package.json")), &pkg); err != nil {
		t.Fatal(err)
	}
	a, err := mail.ParseAddress(pkg.Author)
	if err != nil || a.Name != "Alice Smith" || !strings.HasSuffix(a.Address, "@"+standin.EmailDomain) {
		t.Fatalf("the projection's author is %q (%v): want an address standing in", pkg.Author, err)
	}
	alias, enc := a.Address, strings.Replace(a.Address, "@", "%40", 1)
	if got := r.readProj("users/" + alias + ".txt"); got != "x\n" {
		t.Fatalf("the file named by the address: %q", got)
	}
	r.sandboxWrite("package.json", strings.Replace(r.readProj("package.json"), "1.0.0", "1.1.0", 1))
	r.sandboxWrite("notes.txt", "to "+alias+", mailto:"+alias+"\nhttps://crm.test/?q="+enc+"\n")
	r.sandboxWrite("seed.sql", "INSERT INTO users (email) VALUES ('"+alias+"');\n")
	r.sandboxWrite("users/"+alias+".json", "{}\n")
	r.sandboxWrite("users/"+enc+".html", "x\n")
	for f, want := range map[string]string{
		"package.json":                           `{"author":"Alice Smith <` + addr + `>","version":"1.1.0"}` + "\n",
		"notes.txt":                              "to " + addr + ", mailto:" + addr + "\nhttps://crm.test/?q=alice.smith%40acme-tools.io\n",
		"seed.sql":                               "INSERT INTO users (email) VALUES ('" + addr + "');\n",
		"users/" + addr + ".json":                "{}\n",
		"users/alice.smith%40acme-tools.io.html": "x\n",
	} {
		if got := r.readReal(f); got != want {
			t.Errorf("%s on disk: %q, want %q", f, got, want)
		}
	}
	if n := r.events(alarm.Notice); len(n) != 0 {
		t.Fatalf("notices for an address the workspace holds: %+v", n)
	}
	// An address the workspace doesn't hold stays a stand-in, and the user
	// is told: nothing in the file says it isn't one.
	res, err := r.eng.Redact("owner: bob@acme-tools.io", detect.ProfileDefault, store.Origin{Source: store.SourceResponse, Ref: "crm.test"})
	if err != nil {
		t.Fatal(err)
	}
	r.sandboxWrite("notes.txt", res.Text+"\n")
	if got := r.readReal("notes.txt"); got != res.Text+"\n" || !strings.HasSuffix(res.Text, "@"+standin.EmailDomain) {
		t.Fatalf("notes.txt on disk: %q, want the stand-in kept", got)
	}
	if n := r.events(alarm.Notice); len(n) != 1 || !strings.Contains(n[0].Kind, "stand-in") || n[0].Type != "email" {
		t.Fatalf("notices: %+v", n)
	}
}

// A role's or an example's address in a secret file is a token whose
// stand-in is an address: what reads the file starts, the files that hold
// the address get it back, and another file is told apart as a token's is.
func TestEnvAddressRoundTrip(t *testing.T) {
	const addr = "admin@example.com"
	r := newRig(t, false, map[string]string{".env": "FIRST_SUPERUSER=" + addr + "\nPORT=3000\n", "seed.js": "login('" + addr + "')\n", "notes.txt": "x\n"})
	line, _, _ := strings.Cut(r.readProj(".env"), "\n")
	alias := strings.TrimPrefix(line, "FIRST_SUPERUSER=")
	if a, err := mail.ParseAddress(alias); err != nil || a.Address != alias || !strings.HasSuffix(alias, "@"+standin.EmailDomain) {
		t.Fatalf("the projection has %q (%v): want an address standing in", line, err)
	}
	if got := r.readProj("seed.js"); got != "login('"+alias+"')\n" {
		t.Fatalf("seed.js in the projection: %q", got)
	}
	r.sandboxWrite(".env", strings.Replace(r.readProj(".env"), "3000", "3001", 1))
	r.sandboxWrite("seed.js", "login('"+alias+"', 1)\n")
	r.sandboxWrite(".env.local", "MAIL_TO="+alias+"\n")
	for f, want := range map[string]string{
		".env":       "FIRST_SUPERUSER=" + addr + "\nPORT=3001\n",
		"seed.js":    "login('" + addr + "', 1)\n",
		".env.local": "MAIL_TO=" + addr + "\n",
	} {
		if got := r.readReal(f); got != want {
			t.Errorf("%s on disk: %q, want %q", f, got, want)
		}
	}
	if n := r.events(alarm.Notice); len(n) != 0 {
		t.Fatalf("notices for an address the files hold: %+v", n)
	}
	r.sandboxWrite("notes.txt", "to "+alias+"\n")
	if got := r.readReal("notes.txt"); got != "to "+alias+"\n" {
		t.Fatalf("notes.txt on disk: %q, want the stand-in kept", got)
	}
	if n := r.events(alarm.Notice); len(n) != 1 || !strings.Contains(n[0].Kind, "stand-in") || n[0].Type != "token" {
		t.Fatalf("notices: %+v", n)
	}
}

// A signing key's parts are paired per profile. Only a key of a file the
// user mounted is marked so; a workspace file's is paired and no more. A
// mounted kubeconfig that gets its token from "aws eks get-token" names
// the cluster its server is.
func TestSigningKeysPaired(t *testing.T) {
	sec1, sec2, tok2 := testkit.Entropy(40, 50), testkit.Entropy(40, 51), testkit.Entropy(200, 52)
	creds := "[default]\naws_access_key_id = AKIAQ7XPLMNB4TR2WZ5K\naws_secret_access_key = " + sec1 + "\n\n" +
		"[profile-b]\naws_access_key_id=ASIAQ7XPLMNB4TR2WZ6M\naws_secret_access_key=" + sec2 + "\naws_session_token=" + tok2 + "\nregion = eu-west-1\n"
	r := newRig(t, false, map[string]string{"infra/credentials": creds})
	id := func(v string) string { return marker.FindAll(r.marker(v))[0].ID }
	p, ok := r.st.KeyPair(id("AKIAQ7XPLMNB4TR2WZ5K"))
	if !ok || p.Secret != id(sec1) || p.Token != "" || p.Mounted {
		t.Fatalf("workspace file, first profile: %+v %v", p, ok)
	}
	p, ok = r.st.KeyPair(id("ASIAQ7XPLMNB4TR2WZ6M"))
	if !ok || p.Secret != id(sec2) || p.Token != id(tok2) || p.Mounted {
		t.Fatalf("workspace file, second profile: %+v %v", p, ok)
	}
	kc := "apiVersion: v1\nclusters:\n- cluster:\n    server: https://ABCD1234.gr7.eu-west-1.eks.amazonaws.com\n  name: prod\n" +
		"contexts:\n- context:\n    cluster: prod\n    user: dev\n  name: prod\nusers:\n- name: dev\n  user:\n    exec:\n" +
		"      apiVersion: client.authentication.k8s.io/v1beta1\n      args:\n      - --region\n      - eu-west-1\n      - eks\n      - get-token\n" +
		"      - --cluster-name\n      - prod-cluster\n      command: aws\n"
	// In the workspace it names nothing: the sandbox writes there.
	bindCredentials(r.st, r.eng, "deploy/kubeconfig", kc, nil, false)
	if n, ok := r.st.SignedName("abcd1234.gr7.eu-west-1.eks.amazonaws.com"); ok {
		t.Fatalf("a workspace kubeconfig named a cluster: %q", n)
	}
	BindCredentials(r.st, r.eng, "/home/sandbox/.aws/credentials", creds)
	BindCredentials(r.st, r.eng, "/home/sandbox/.kube/config", kc)
	if p, _ := r.st.KeyPair(id("AKIAQ7XPLMNB4TR2WZ5K")); !p.Mounted || p.Secret != id(sec1) {
		t.Fatalf("mounted file: %+v", p)
	}
	if n, _ := r.st.SignedName("abcd1234.gr7.eu-west-1.eks.amazonaws.com"); n != "prod-cluster" {
		t.Fatalf("the mounted kubeconfig's cluster: %q", n)
	}
}

// A known address in clear in a file the sandbox wrote is taken as its
// marker like any known value, with a notice, not an alarm: the sandbox
// may hold the same one by chance.
func TestClearLowEntropyValueWrittenIsANotice(t *testing.T) {
	r := newRig(t, false, map[string]string{"b.txt": "hello\n", "c.bin": "\x00\x01\n"})
	r.st.Register("10.20.30.40", marker.IP, store.Origin{Source: store.SourceFile, Ref: "kubeconfig"})
	// An address is written by many who never read it here: it is in the files as typed.
	r.sandboxWrite("b.txt", "hello\nping 10.20.30.40\n")
	if got := r.readReal("b.txt"); got != "hello\nping 10.20.30.40\n" {
		t.Fatalf("b.txt on disk: %q", got)
	}
	r.sandboxWrite("c.bin", "\x00\x0110.20.30.40\n")
	if got := r.readReal("c.bin"); got != "\x00\x0110.20.30.40\n" {
		t.Fatalf("c.bin on disk: %q", got)
	}
	n := 0
	for _, e := range r.events(alarm.Notice) {
		if e.Kind == typedKind {
			n++
		}
	}
	if n != 1 || len(r.events(alarm.Alarm)) != 0 { // once for the value
		t.Fatalf("%d notices, alarms: %+v", n, r.events(alarm.Alarm))
	}
}

// A known value in clear in a line the sandbox wrote is one event for the
// console: the alarm says it went to disk as its marker, and no second
// line says the marker stayed one. A marker the sandbox wrote itself still
// gets that notice.
func TestClearValueWrittenIsOneEvent(t *testing.T) {
	r := newRig(t, false, map[string]string{"b.txt": "hello\n", "c.txt": "hello\n"})
	secret := testkit.Entropy(24, 9)
	mk, _ := r.st.Register(secret, marker.Password, store.Origin{Source: store.SourceFile, Ref: ".env"})
	r.sandboxWrite("b.txt", "hello\npw = "+secret+"\n")
	if got := r.readReal("b.txt"); got != "hello\npw = "+mk+"\n" {
		t.Fatalf("b.txt on disk: %q", got)
	}
	if a, n := r.events(alarm.Alarm), r.events(alarm.Notice); len(a) != 1 || a[0].Kind != "known value written to a file" || len(n) != 0 {
		t.Fatalf("alarms %+v, notices %+v", a, n)
	}
	r.sandboxWrite("c.txt", "hello\npw = "+mk+"\n")
	if n := r.events(alarm.Notice); len(n) != 1 || !strings.Contains(n[0].Kind, "stays a marker") || n[0].Path != "c.txt" || !n[0].OfMarker {
		t.Fatalf("notices %+v", n)
	}
}
