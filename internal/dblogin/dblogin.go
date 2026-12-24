// Package dblogin holds what the database logins (internal/postgres,
// internal/redis) have in common: the decision on the password a client
// sent, and the copying of bytes once a login is done.
package dblogin

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"net"
	"strings"

	"redactproxy/internal/alarm"
	"redactproxy/internal/audit"
	"redactproxy/internal/database"
	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
)

// position is where a login's password sits, as the store's bindings and
// approvals name it: the auth position of the other faces.
const position = "auth"

// Passwords decides on the passwords of one face's logins.
type Passwords struct {
	Face   string // the face's name in alarms and logs: "postgres"
	Engine *detect.Engine
	Store  *store.Store
	Alarms *alarm.Bus
	Log    *slog.Logger
	Audit  *audit.Log // records each password put back for its marker
}

// Password is what goes to the server for the password a client sent.
type Password struct {
	Value  string
	Secret bool   // a value of the store's, put back for a marker
	ID     string // its marker ID
	Type   marker.Type
}

// Refusal is why a password is refused, as the client is told: a fixed
// phrase that names a rule, never a value.
type Refusal string

func (r Refusal) Error() string { return string(r) }

// Resolve decides what the password a client sent stands for (brief §6).
// A marker becomes its value only toward a host the value is bound to, in
// the auth position or for such logins alone (store.Login), or one the user
// approved it for: the mode of the policy does not widen that. Anything
// that holds no marker and no known value is the sandbox's own password. An
// error is a Refusal.
//
// The user's own computer has several names, and many servers under each. So there a value is
// bound to a port, and by all the names: "localhost:5432". A binding of an earlier version
// has no port and counts for none.
func (p Passwords) Resolve(sent, host string, port uint16) (Password, error) {
	if database.IsLocal(host) {
		host = database.Address{Host: database.Local, Port: port}.String()
	}
	ms := standin.FindAll(p.Store, sent)
	if len(ms) == 0 {
		// The sandbox holds no real value: one in clear is a leak or a guess.
		if hits := p.Engine.KnownHits(sent); len(hits) > 0 {
			p.Alarms.Raise(alarm.Event{Severity: alarm.InClear(hits[0].Type), Face: p.Face, Kind: "known value in clear as a database password",
				MarkerID: hits[0].ID, Type: string(hits[0].Type), Dest: host, Detail: "refused"})
			return Password{}, Refusal("the password is a value the sandbox must not have, in clear")
		}
		return Password{Value: sent}, nil
	}
	m := ms[0]
	if len(ms) != 1 || m.Start != 0 || m.End != len(sent) {
		return Password{}, Refusal("the password holds a marker and more: a marker resolves only when it is the whole password")
	}
	e, ok := p.Store.InScope(m.ID)
	if !ok || e.Type != m.Type {
		return Password{}, Refusal("the password is a marker this sandbox was not issued")
	}
	if e.Type.Personal() {
		return Password{}, Refusal("personal data is never de-redacted")
	}
	if !p.Store.Bound(e.ID, host, position) && !p.Store.Bound(e.ID, host, store.Login) && !p.Store.Approved(e.ID, host, position) {
		denied := p.Store.Queue(store.Approval{ID: e.ID, Host: host, Position: position, Reason: "a database password that is not bound to this host"})
		p.Log.Warn(p.Face+" login: marker blocked", "marker_id", e.ID, "type", string(e.Type), "host_sha256", Hashed(host), "approval", true)
		if denied {
			return Password{}, Refusal("the password's marker is not bound to this host, and the user said no to it on the redactproxy console")
		}
		return Password{}, Refusal("the password's marker is not bound to this host: the login waits for approval on the redactproxy console, then connect again")
	}
	p.Audit.Record(audit.Event{Event: audit.Swapped, Face: p.Face, Host: host, MarkerID: e.ID, Type: string(e.Type), Position: position})
	return Password{Value: e.AsRead(), Secret: true, ID: e.ID, Type: e.Type}, nil
}

// Hashed is how a host name appears in logs: it may be a secret (an
// internal name), so never in clear.
func Hashed(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:6])
}

// NormHost is a host name as bindings and approvals hold it.
func NormHost(h string) string { return strings.TrimSuffix(strings.ToLower(h), ".") }

// Relay copies bytes both ways until both sides are done.
func Relay(client, up net.Conn) {
	done := make(chan struct{})
	go func() {
		io.Copy(up, client)
		CloseWrite(up)
		close(done)
	}()
	io.Copy(client, up)
	CloseWrite(client)
	<-done
}

// CloseWrite ends c's outgoing side, where the connection can.
func CloseWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
	}
}
