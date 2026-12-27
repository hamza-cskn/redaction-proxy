package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/launch"
)

// setUp is a project whose files ask for a host and a database, and its state
// directory: as after a first start if started.
func setUp(t *testing.T, docker string, started bool) (ws, state string) {
	t.Helper()
	fakeTools(t, docker, "")
	ws = launch.OnDisk(t.TempDir())
	t.Chdir(ws)
	os.WriteFile(filepath.Join(ws, "build.gradle"), []byte("repositories {\n    maven { url 'https://maven.stirlingpdf.example/releases' }\n}\n"), 0o644)
	os.WriteFile(filepath.Join(ws, ".env"), []byte("DATABASE_URL=postgres://app@localhost:5432/app\n"), 0o644)
	state, err := launch.StateDir(ws)
	if err != nil {
		t.Fatal(err)
	}
	if started {
		if err := os.MkdirAll(state, 0o700); err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(state, "launch.json"), []byte("{\"closed\": [\"host maven.stirlingpdf.example\", \"database localhost:5432\"]}\n"), 0o600)
	}
	return ws, state
}

// "setup" asks again about what a start left closed, and takes back what the
// user names: the next start has it so.
func TestSetupAsksAgainAndTakesBack(t *testing.T) {
	_, state := setUp(t, "exit 0", true)
	remembered := func() string {
		b, _ := os.ReadFile(filepath.Join(state, "launch.json"))
		return strings.Join(strings.Fields(string(b)), " ")
	}
	types(t, "1\n")
	code, said := atTerminal(t, true, "linux", "setup")
	for _, want := range []string{"Nothing is open that a start of this project asked about.\n", "  1  maven.stirlingpdf.example   a Maven repository in build.gradle\n",
		"  2  localhost:5432              (PostgreSQL) in .env\n", "Open them?  y: all   1 3: only these   Enter: none", "Open for downloads: maven.stirlingpdf.example.\n", "Left closed: localhost:5432.\n"} {
		if !strings.Contains(said, want) {
			t.Errorf("exit %d, it said\n%s\nwithout: %s", code, said, want)
		}
	}
	if got, want := remembered(), `{ "downloads": [ "maven.stirlingpdf.example" ], "closed": [ "database localhost:5432" ] }`; code != 0 || got != want {
		t.Errorf("exit %d, remembered %s\nwant %s", code, got, want)
	}
	// Enter at the question, and the host's name to take it back.
	types(t, "\nmaven.stirlingpdf.example\n")
	code, said = atTerminal(t, true, "linux", "setup")
	for _, want := range []string{"Open for downloads: maven.stirlingpdf.example.\n", "  1  localhost:5432 ", "To take one back, type its name as it stands above. Enter: all of it stays",
		"Closed again from the next start on: maven.stirlingpdf.example.\n"} {
		if !strings.Contains(said, want) {
			t.Errorf("exit %d, it said\n%s\nwithout: %s", code, said, want)
		}
	}
	if got := remembered(); code != 0 || strings.Contains(got, "downloads") || !strings.Contains(got, `"host maven.stirlingpdf.example"`) {
		t.Errorf("exit %d, remembered %s", code, got)
	}
	// With nothing open there is nothing to take back, and Enter leaves all closed.
	types(t, "\n")
	if code, said := atTerminal(t, true, "linux", "setup"); code != 0 || strings.Contains(said, "take one back") || strings.Contains(said, "Before the sandbox starts") || strings.Contains(remembered(), "downloads") {
		t.Errorf("exit %d, it said\n%s\nand remembered %s", code, said, remembered())
	}
}

// "setup -show" and a setup that nobody can answer say what is closed and
// change nothing. So does one while the sandbox runs, or before the first start.
func TestSetupOnlyShows(t *testing.T) {
	for _, c := range []struct {
		name, docker string
		started, tty bool
		args         []string
		want         string
	}{
		{"-show", "exit 0", true, true, []string{"-show"}, "asks again.\n"},
		{"a pipe", "exit 0", true, false, nil, "Nobody is here to answer: run it in a terminal.\n"},
		{"the sandbox runs", "echo 0a1b2c", true, true, nil, "The sandbox of this project runs, with the answers it started with. To change them, stop it first: Ctrl-C in its window, or redactproxy stop.\n"},
		{"before the first start", "exit 0", false, true, nil, "This project wasn't started yet. Its first start asks this: redactproxy\n"},
	} {
		_, state := setUp(t, c.docker, c.started)
		before, _ := os.ReadFile(filepath.Join(state, "launch.json"))
		types(t, "y\ny\ny\n")
		code, said := atTerminal(t, c.tty, "linux", append([]string{"setup"}, c.args...)...)
		after, _ := os.ReadFile(filepath.Join(state, "launch.json"))
		if code != 0 || !strings.HasSuffix(said, c.want) || !strings.Contains(said, "  1  maven.stirlingpdf.example ") || strings.Contains(said, "Open them?") || string(before) != string(after) {
			t.Errorf("%s: exit %d, it said\n%s\nlaunch.json: %s", c.name, code, said, after)
		}
		if _, err := os.Stat(state); c.started != (err == nil) {
			t.Errorf("%s: the state directory: %v", c.name, err)
		}
	}
}
