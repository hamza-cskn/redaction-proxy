package launch

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"slices"
	"strconv"

	"redactproxy/internal/detect"
	"redactproxy/internal/gateway"
	"redactproxy/internal/tools"
)

// A project can say what it needs that no package file names: in
// redactproxy.json at its root. The file opens nothing. What it lists is asked
// about at the start with the rest, in the launcher's words, and it has no
// place for a reason: whoever wrote it, a person or an agent, can't put a
// sentence before the user. What a start doesn't ask about (a host that isn't
// inspected, a mount, a secret's approval) it can't ask for.

// ProposalFile is its name, at the workspace's root.
const ProposalFile = "redactproxy.json"

const (
	maxProposalFile = 64 << 10
	maxProposed     = 64 // of a kind
)

// proposals are what the file asks for.
type proposals struct {
	// Downloads are hosts to open for downloads, Allow for everything; names
	// only. IgnoredFiles are settings files that git ignores, by path.
	Downloads    []string
	Allow        []string
	IgnoredFiles []string
	// Shown are paths whose files the agent would read as they are
	// (detect.CheckShownPath).
	Shown []string
	// Notes say what of the file was left out, in the launcher's words.
	Notes []string
}

// proposalKeys are the lists that the file can have, and how each entry must
// read.
var proposalKeys = map[string]func(string) bool{
	"downloads":     tools.HostName,
	"allow":         tools.HostName,
	"ignored_files": func(p string) bool { return p != "" && len(p) <= 1024 },
	exemptionKey:    func(p string) bool { return detect.CheckShownPath(p) == nil },
}

// readProposals reads the workspace's proposal file; without one it has
// nothing.
func readProposals(workspace string) (p proposals) {
	root, err := os.OpenRoot(workspace)
	if err != nil {
		return p
	}
	defer root.Close()
	fi, err := root.Lstat(ProposalFile)
	if err != nil {
		return p
	}
	note := func(format string, args ...any) {
		p.Notes = append(p.Notes, ProposalFile+" "+fmt.Sprintf(format, args...))
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxProposalFile {
		note("is no file of proposals (a link, a folder, or too long): left out.")
		return p
	}
	b, err := root.ReadFile(ProposalFile)
	var lists map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(b))
	if err != nil || dec.Decode(&lists) != nil || dec.More() {
		note("can't be read: left out.")
		return p
	}
	for _, key := range slices.Sorted(maps.Keys(lists)) {
		ok, known := proposalKeys[key]
		var entries []string
		switch {
		case !known:
			note("asks for %s, which no start asks about: left out.", strconv.Quote(gateway.Quiet(cleanTo(60, key))))
			continue
		case json.Unmarshal(lists[key], &entries) != nil:
			note("has no list of names under %q: left out.", key)
			continue
		}
		bad := 0
		entries = slices.DeleteFunc(entries, func(e string) bool {
			if !ok(e) {
				bad++
			}
			return !ok(e)
		})
		if len(entries) > maxProposed {
			bad += len(entries) - maxProposed
			entries = entries[:maxProposed]
		}
		if bad > 0 {
			what := "no host's whole name"
			switch key {
			case "ignored_files":
				what = "no file's path"
			case exemptionKey:
				what = "no path from the project's root (tests/data/, e2e/*.sql)"
			}
			note("has %d under %q that are left out: %s, or more than %d.", bad, key, what, maxProposed)
		}
		switch key {
		case "downloads":
			p.Downloads = entries
		case "allow":
			p.Allow = entries
		case "ignored_files":
			p.IgnoredFiles = entries
		case exemptionKey:
			p.Shown = entries
		}
	}
	return p
}

// exemptionKey is the list of paths whose files the agent reads as they are,
// with the real values in them. It hides nothing from the agent: the name says
// so, since lists of paths for agents mostly mean the opposite.
const exemptionKey = "show_real_values_in"
