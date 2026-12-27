package launch

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// noteMounts is where the sandbox of p has the note: target → source.
func noteMounts(t *testing.T, p Project) map[string]string {
	t.Helper()
	at := map[string]string{}
	for _, v := range svc(composeOf(t, p), "sandbox")["volumes"].([]any) {
		m := v.(map[string]any)
		if slices.Contains(agentNoteFiles, m["target"].(string)) {
			if m["type"] != "bind" || m["read_only"] != true {
				t.Errorf("the note's mount: %v", m)
			}
			at[m["target"].(string)] = m["source"].(string)
		}
	}
	return at
}

// The agent is told what a marker and a stand-in are, and how a file can be proposed
// for showing as it is: a read-only file where OpenCode's configuration names it and
// where Claude Code reads the system's instructions. In paranoid mode nothing is
// proposed, since no file is shown as it is there.
func TestAgentNote(t *testing.T) {
	for _, paranoid := range []bool{false, true} {
		state := t.TempDir()
		sc, err := scrubAll(Config{StateDir: state, Paranoid: paranoid}, make([]byte, 32), "c", proxyCA(t), func(string) string { return "" }, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(sc.note)
		if err != nil {
			t.Fatal(err)
		}
		note := string(b)
		if filepath.Dir(sc.note) != filepath.Join(state, "mounts") || len(sc.files) != 0 {
			t.Errorf("the note is at %s, with %d credential files", sc.note, len(sc.files))
		}
		for _, w := range []string{"__redacted_<type>_<32 hex>__", "198.19.0.0/16", "redacted.test", "redacted.example.com", "Use them as they are"} {
			if !strings.Contains(note, w) {
				t.Errorf("paranoid %v: the note doesn't say %q", paranoid, w)
			}
		}
		for _, w := range []string{"show_real_values_in", "redactproxy.json", "test files are shown as they are", "nothing changes\n  before they say yes"} {
			if strings.Contains(note, w) == paranoid {
				t.Errorf("paranoid %v: %q in the note: %v", paranoid, w, !paranoid)
			}
		}
		if n := strings.Count(note, "\n"); n > 16 {
			t.Errorf("the note has %d lines", n)
		}
		p := project()
		p.AgentNote = sc.note
		if at := noteMounts(t, p); len(at) != 2 || at[openCodeNote] != sc.note || at[claudeNote] != sc.note {
			t.Errorf("the note is mounted at %v", at)
		}
	}
	oc, err := OpenCodeConfig(nil)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct{ Instructions []string }
	if err := json.Unmarshal([]byte(oc), &cfg); err != nil || !slices.Equal(cfg.Instructions, []string{openCodeNote}) {
		t.Errorf("OpenCode's instructions: %v, %v", cfg.Instructions, err)
	}
}

// The note stands in place of nothing that the user brings along: a file mounted where it
// would be keeps its place, and so does a directory over it. It is no file of the
// workspace or of the sandbox's home, where the user's own instructions are.
func TestAgentNoteLeavesTheUsersFiles(t *testing.T) {
	const note = "/state/mounts/" + agentNoteName
	p := project()
	p.AgentNote = note
	p.Files = map[string]string{claudeNote: "/state/mounts/0-CLAUDE.md"}
	if at := noteMounts(t, p); len(at) != 2 || at[claudeNote] != "/state/mounts/0-CLAUDE.md" || at[openCodeNote] != note {
		t.Errorf("with the user's file: %v", at)
	}
	p = project()
	p.AgentNote = note
	p.Dirs = map[string]string{"/etc/claude-code": "/home/u/rules"}
	if at := noteMounts(t, p); len(at) != 1 || at[openCodeNote] != note {
		t.Errorf("with the user's directory: %v", at)
	}
	p = project()
	if at := noteMounts(t, p); len(at) != 0 {
		t.Errorf("without a note: %v", at)
	}
	for _, target := range agentNoteFiles {
		if under(target, workspaceDir) || under(target, sandboxHome) || under(target, homeFiles) {
			t.Errorf("%s is among the user's files", target)
		}
	}
}
