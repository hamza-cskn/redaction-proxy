package postgres

import (
	"redactproxy/internal/alarm"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
)

// position is where a login's password sits, as the store's bindings and
// approvals name it: the auth position of the other faces.
const position = "auth"

// password is what goes to the server for the password a client sent.
type password struct {
	value  string
	secret bool   // a value of the store's, put back for a marker
	id     string // its marker ID
}

// resolve decides what the password a client sent stands for (brief §6).
// A marker becomes its value only toward a host the value is bound to, in
// the auth position, or one the user approved it for: the mode of the
// policy does not widen that. Anything that holds no marker and no known
// value is the sandbox's own password.
func (f *Face) resolve(sent, host string) (password, error) {
	ms := standin.FindAll(f.cfg.Store, sent)
	if len(ms) == 0 {
		// The sandbox holds no real value: one in clear is a leak or a guess.
		if hits := f.cfg.Engine.KnownHits(sent); len(hits) > 0 {
			f.cfg.Alarms.Raise(alarm.Event{Severity: alarm.InClear(hits[0].Type), Face: "postgres", Kind: "known value in clear as a database password",
				MarkerID: hits[0].ID, Type: string(hits[0].Type), Dest: host, Detail: "refused"})
			return password{}, refusal{"28000", "the password is a value the sandbox must not have, in clear"}
		}
		return password{value: sent}, nil
	}
	m := ms[0]
	if len(ms) != 1 || m.Start != 0 || m.End != len(sent) {
		return password{}, refusal{"28000", "the password holds a marker and more: a marker resolves only when it is the whole password"}
	}
	e, ok := f.cfg.Store.InScope(m.ID)
	if !ok || e.Type != m.Type {
		return password{}, refusal{"28000", "the password is a marker this sandbox was not issued"}
	}
	if e.Type.Personal() {
		return password{}, refusal{"28000", "personal data is never de-redacted"}
	}
	if !f.cfg.Store.Bound(e.ID, host, position) && !f.cfg.Store.Approved(e.ID, host, position) {
		f.cfg.Store.Queue(store.Approval{ID: e.ID, Host: host, Position: position, Reason: "a database password that is not bound to this host"})
		f.cfg.Log.Warn("postgres login: marker blocked", "marker_id", e.ID, "type", string(e.Type), "host_sha256", hashed(host), "approval", true)
		return password{}, refusal{"28000", "the password's marker is not bound to this host: the login waits for approval on the redactproxy console, then connect again"}
	}
	return password{value: e.Value, secret: true, id: e.ID}, nil
}
