package fsproj

import (
	"bytes"
	"strings"

	"redactproxy/internal/store"
)

// A marker is put back in a file that had its value, or, if the value says who
// or where somebody is, in a workspace that had it. That is known by the
// markers in the projection. For a value that only other rules than these took
// for a secret (store.SetRules) there is none any more: the sandbox reads it in
// clear. But the agent's session is older than these rules, has the marker, and
// writes it. So such a value is looked for as it is.

// holds reports whether the file e had the value of ent when it was projected,
// or the workspace did, if it is an identifier.
func (p *Projector) holds(e *entry, ent store.Entry) bool {
	return e.holders[ent.ID] || ent.Stale && e.shows(ent.Value) || p.inRepo(ent)
}

// inRepo reports whether ent is an identifier that the workspace has.
func (p *Projector) inRepo(ent store.Entry) bool {
	return identifier(ent.Type) && (p.held[ent.ID] || p.readInClear(ent))
}

// readInClear reports whether ent is stale and the sandbox reads its value in a
// file or in a file's name. It is looked for once in a run: the sandbox can
// write many a marker, and a workspace is large.
func (p *Projector) readInClear(ent store.Entry) bool {
	if !ent.Stale {
		return false
	}
	is, ok := p.clear[ent.ID]
	if !ok {
		for _, e := range p.byReal {
			if is = e.shows(ent.Value) || strings.Contains(e.proj, ent.Value); is {
				break
			}
		}
		if p.clear == nil {
			p.clear = map[string]bool{}
		}
		p.clear[ent.ID] = is
	}
	return is
}

// shows reports whether the sandbox reads v in e as it is.
func (e *entry) shows(v string) bool {
	return e.kind == kindText && bytes.Contains(e.p0, []byte(v))
}
