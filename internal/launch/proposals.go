package launch

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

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

// told is what the file proposes, in one sentence for the console; "" if it
// proposes nothing.
func (p proposals) told() string {
	var parts []string
	for _, k := range []struct {
		words string
		names []string
	}{{"for downloads", p.Downloads}, {"for everything, sending too", p.Allow}, {"ignored settings files", p.IgnoredFiles}, {"files that the agent reads as they are", p.Shown}} {
		if len(k.names) == 0 {
			continue
		}
		names := make([]string, 0, 5)
		for _, n := range k.names[:min(len(k.names), 4)] {
			names = append(names, shown(n))
		}
		if more := len(k.names) - len(names); more > 0 {
			names = append(names, fmt.Sprintf("%d more", more))
		}
		parts = append(parts, k.words+": "+strings.Join(names, ", "))
	}
	return strings.Join(parts, "; ")
}

// watchProposals says on the console when the project's redactproxy.json
// proposes something else than before: the agent can write that file. What it
// says opens nothing, in this sandbox or a later one, before the user has
// answered the next start's question.
func (r *Running) watchProposals(ctx context.Context, out io.Writer) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(again):
		}
		now := readProposals(r.workspace).told()
		r.proposed.Lock()
		changed := now != r.proposed.is
		r.proposed.is = now
		r.proposed.Unlock()
		switch {
		case !changed:
		case now == "":
			fmt.Fprintln(out, ProposalFile+" changed, and proposes nothing now.")
		default:
			fmt.Fprintln(out, ProposalFile+" changed. It now proposes: "+now+". Nothing of it is open. The next start asks you about it, and only your answer there opens it.")
		}
	}
}
