package launch

// The agent in the sandbox is told, in a few lines of its standing instructions, what it
// is looking at: a marker and a stand-in explain themselves to nobody, and a model that
// takes 198.19.4.7 for a mistake "corrects" it. The lines are a read-only file of the
// proxy's own, outside the workspace and outside the sandbox's home, so they stand in
// place of nothing that the user wrote: OpenCode reads the file because its configuration
// names it ("instructions"), Claude Code because it is the system's CLAUDE.md
// (/etc/claude-code). Both were read off the pinned programs, OpenCode 2.2.7 and Claude
// Code 2.1.323.

const (
	// agentNoteName is the note's file among the copies in the state directory.
	agentNoteName = "agent-note.md"
	// openCodeNote is where OpenCode finds it, claudeNote where Claude Code does.
	openCodeNote = "/etc/redactproxy/AGENTS.md"
	claudeNote   = "/etc/claude-code/CLAUDE.md"
)

// agentNoteFiles are the places in the sandbox that have the note.
var agentNoteFiles = []string{openCodeNote, claudeNote}

// agentNote is what the agent is told. In paranoid mode no file is shown as it is, and
// nothing can be proposed.
func agentNote(paranoid bool) string {
	note := `# This workspace is behind redact-proxy

- Secrets in the files are replaced. ` + "`__redacted_<type>_<32 hex>__`" + `, an address in 198.19.0.0/16, a host
  under ` + "`redacted.test`" + ` and an e-mail address at ` + "`redacted.example.com`" + ` each stand for a real value
  of the user's. Use them as they are, in files, commands and requests: the real value takes their place where
  it leaves for the host it belongs to. Don't correct them, and don't tell the user that they are the real ones.
- Nothing here computes with the real value: a hash, a signature or the length of a stand-in is the stand-in's.
`
	if paranoid {
		return note
	}
	return note + `- The project's test files are shown as they are, but for values that its settings hold too.
- If a test fails because a value in a fixture or a seed file is replaced, add the file's path to the list
  "show_real_values_in" in ` + "`redactproxy.json`" + ` at the project's root (from the root; ` + "`dir/`" + ` for a folder with all
  below it, ` + "`*`" + ` inside one name) and tell the user. They are asked at the next start, and nothing changes
  before they say yes. Don't list a file that holds a real secret.
`
}

// brings reports whether the user brings along what the sandbox has at target: a file
// mounted there, or a directory over it. The note never stands in its place.
func (p Project) brings(target string) bool {
	if _, ok := p.Files[target]; ok {
		return true
	}
	for dir := range p.Dirs {
		if under(target, dir) {
			return true
		}
	}
	return false
}
