package fsproj

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/alarm"
	"redactproxy/internal/testkit"
)

// dirRig is a workspace's rig with a second projector for a directory
// beside it (launch -mount), on the same store, engine, bus and state.
func dirRig(t *testing.T, files map[string]string) (r, d *rig) {
	t.Helper()
	r = newRig(t, false, map[string]string{"main.txt": "main\n"})
	dir := t.TempDir()
	d = &rig{t: t, real: filepath.Join(dir, "real"), proj: filepath.Join(testkit.Volume(t), "proj"), st: r.st, eng: r.eng, bus: r.bus}
	for _, p := range []string{d.real, d.proj} {
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for f, c := range files {
		d.writeReal(f, c)
	}
	d.cfg = r.cfg
	d.cfg.Real, d.cfg.Proj, d.cfg.Name = d.real, d.proj, "/mnt/lib"
	var err error
	if d.p, err = New(d.cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.p.Close)
	if err := d.p.Initial(context.Background()); err != nil {
		t.Fatal(err)
	}
	return r, d
}

// A directory beside the workspace is projected as the workspace is: a
// secret in one of its files is a marker in the sandbox's view, an edit
// comes back with the value where the marker stayed, and a marker the
// sandbox writes into the file that holds the value becomes the value.
func TestDirSecretIsAMarkerAndComesBack(t *testing.T) {
	tok := testkit.GitHub(11)
	orig := "name: lib\ntoken: " + tok + "\nreplicas: 1\n"
	r, d := dirRig(t, map[string]string{"conf/app.yaml": orig})
	got := d.readProj("conf/app.yaml")
	testkit.AssertNoLeak(t, got, "the directory's projection", tok)
	mk := d.marker(tok)
	if !strings.Contains(got, mk) {
		t.Fatalf("no marker in the projection:\n%s", got)
	}
	d.sandboxWrite("conf/app.yaml", strings.Replace(got, "replicas: 1", "replicas: 3\ncopy: "+mk, 1))
	if got, want := d.readReal("conf/app.yaml"), strings.Replace(orig, "replicas: 1", "replicas: 3\ncopy: "+tok, 1); got != want {
		t.Fatalf("written back:\n%q\nwant\n%q", got, want)
	}
	// The workspace's projection has nothing of the directory.
	if _, err := os.Stat(filepath.Join(r.proj, "conf")); err == nil {
		t.Fatal("the directory's files are in the workspace's projection")
	}
	// A value known from the directory, written in clear into the
	// workspace, is caught there too: one dictionary.
	r.sandboxWrite("main.txt", "main\nleak: "+tok+"\n")
	if len(r.events(alarm.Alarm)) == 0 {
		t.Fatal("the directory's value written in clear into the workspace raised no alarm")
	}
}

// What the sandbox deletes in the directory goes to the same trash, under
// the directory's name; events and origins name the file under it too.
func TestDirDeleteGoesToTrashUnderItsName(t *testing.T) {
	tok := testkit.GitHub(12)
	_, d := dirRig(t, map[string]string{"old.txt": "old\n", "main.txt": "token: " + tok + "\n"})
	os.Remove(filepath.Join(d.proj, "old.txt"))
	d.sync()
	if _, err := os.Stat(filepath.Join(d.real, "old.txt")); err == nil {
		t.Fatal("not deleted")
	}
	m, _ := filepath.Glob(filepath.Join(d.cfg.State, "trash", "*", "mnt", "lib", "old.txt"))
	if len(m) != 1 {
		t.Fatalf("not in the trash under the directory's name: %v", m)
	}
	for _, e := range d.st.Entries() {
		if e.Value == tok && e.Ref != "/mnt/lib/main.txt" {
			t.Fatalf("the value's origin is %q", e.Ref)
		}
	}
	d.sandboxWrite("note.txt", "x: "+tok+"\n")
	ev := d.events(alarm.Alarm)
	if len(ev) == 0 || ev[len(ev)-1].Path != "/mnt/lib/note.txt" {
		t.Fatalf("the alarm's path: %+v", ev)
	}
}

// A link out of the directory brings nothing in, as in the workspace: the
// sandbox gets the link, never the file it points to on the host.
func TestDirLinkOutBringsNothingIn(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(outside, []byte("token: "+testkit.GitHub(13)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, d := dirRig(t, map[string]string{"a.txt": "a\n"})
	if err := os.Symlink(outside, filepath.Join(d.real, "out")); err != nil {
		t.Fatal(err)
	}
	d.sync()
	if fi, err := os.Lstat(filepath.Join(d.proj, "out")); err == nil && fi.Mode().IsRegular() {
		t.Fatal("the link's target was copied into the projection")
	}
	// Written through the name in the sandbox, nothing reaches the target.
	os.Remove(filepath.Join(d.proj, "out"))
	d.sandboxWrite("out", "changed\n")
	if b, _ := os.ReadFile(outside); !strings.Contains(string(b), "token: ") {
		t.Fatalf("the file outside the directory was written: %q", b)
	}
}

// What a document gives as a password's value is no secret if the code has it as a
// name. Only the workspace's code says so: the names are learned before a directory
// beside it is read.
func TestDirNamesOfItsCode(t *testing.T) {
	files := map[string]string{"a.go": "auth = cf_auth_type\n", "README.md": "Set `password: cf_auth_type` before you start.\n"}
	if got := newRig(t, false, files).readProj("a.go"); got != files["a.go"] {
		t.Errorf("in the workspace: %q", got)
	}
	_, d := dirRig(t, files)
	got := d.readProj("a.go")
	testkit.Check(t, testkit.FalsePositive, got == files["a.go"], "in a directory beside it: %q", got)
}
