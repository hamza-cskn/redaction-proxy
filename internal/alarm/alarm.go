// Package alarm is the proxy's out-of-band alarm channel (brief §4.3, §5.1).
// An alarm says that a value the dictionary knows appeared in clear in data
// from the marker zone, or that the proxy refused something on a holder rule.
// Alarms carry facts the proxy verified (a face, a kind, a marker ID, a path
// or destination, a rule), never text the model wrote, and never a value.
// They reach the user through the launcher's console, never the TUI.
package alarm

import (
	"log/slog"
	"sync"
	"time"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
)

// Severity of an event.
type Severity string

const (
	// Alarm: a dictionary value appeared in clear in marker-zone data. Each
	// one may leak a bit; enough of them freeze the session.
	Alarm Severity = "alarm"
	// Notice: something the user should know (a write kept as a marker, a
	// conflict, a withheld file); it doesn't count toward the freeze.
	Notice Severity = "notice"
)

// InClear returns the severity of a known value of type t found in clear.
// An address or a host name has few forms, so the sandbox may hold the same
// one by chance: a notice. A value of any other type is random or a
// person's, and the sandbox doesn't come to it by chance: an alarm.
func InClear(t marker.Type) Severity {
	if t == marker.IP || t == marker.Hostname {
		return Notice
	}
	return Alarm
}

// Event is one alarm or notice.
type Event struct {
	Seq      uint64    `json:"seq"`
	Time     time.Time `json:"time"`
	Severity Severity  `json:"severity"`
	Face     string    `json:"face"` // files, vendor, ui, egress, dns, gateway
	Kind     string    `json:"kind"` // what happened, a fixed phrase
	MarkerID string    `json:"marker_id,omitempty"`
	Type     string    `json:"type,omitempty"`   // the value's marker type
	Path     string    `json:"path,omitempty"`   // a real workspace path, for the files face
	Dest     string    `json:"dest,omitempty"`   // a destination host
	Detail   string    `json:"detail,omitempty"` // a fixed phrase from the proxy, never agent text
	// Allow is the entry that opens Dest, where the event says no more than
	// that a host with a public name isn't in the allow list: the console
	// tells of several such at once (launch, together).
	Allow string `json:"allow,omitempty"`
	// Count is how many times the event was raised: one that says of a
	// value what a kept one says is counted there, not kept again.
	Count int `json:"count,omitempty"`
	// Origin says where the value was first found. The console fills it in
	// from the store when it sends the event; the log never has it.
	Origin string `json:"origin,omitempty"`
	// OfMarker: the sandbox wrote or sent the value's marker, not the
	// value. Nothing in that says the value is no secret, so the console
	// doesn't offer to exempt it: the sandbox holds a marker of every
	// secret and could ask for each this way. It is not set when the marker
	// has the value matched in more places (fsproj, stayHidden): to exempt
	// the value is what takes that back.
	OfMarker bool `json:"of_marker,omitempty"`
	// TooLarge: the store doesn't keep the value, only what it knows it by.
	// The console fills it in, as it does Origin.
	TooLarge bool `json:"too_large,omitempty"`
	// Approval is the request this event says is waiting (store.OnQueue).
	Approval *store.Approval `json:"approval,omitempty"`
	// ConsoleOnly: the raiser logs the event itself, with names hashed
	// (N2); the bus doesn't log it.
	ConsoleOnly bool `json:"-"`
}

// repeats reports whether e says of the same value what kept says.
func (e Event) repeats(kept Event) bool {
	return e.MarkerID != "" && e.Approval == nil && kept.Approval == nil && e.MarkerID == kept.MarkerID &&
		e.Severity == kept.Severity && e.Face == kept.Face && e.Kind == kept.Kind && e.Type == kept.Type &&
		e.Path == kept.Path && e.Dest == kept.Dest && e.Detail == kept.Detail
}

// Config sets the freeze threshold.
type Config struct {
	// FreezeAfter alarms within Window freeze the session. Zero, the
	// default, never freezes: a value in clear is redacted wherever it can
	// be, and alarms only inform the console.
	FreezeAfter int
	Window      time.Duration
	Log         *slog.Logger
	Now         func() time.Time
}

// Bus fans events out to subscribers and keeps the recent ones. It is safe
// for concurrent use.
type Bus struct {
	cfg    Config
	mu     sync.Mutex
	seq    uint64
	recent []Event
	alarms []time.Time
	frozen bool
	subs   map[chan Event]struct{}
}

const keep = 512

// New returns a bus.
func New(cfg Config) *Bus {
	if cfg.Window <= 0 {
		cfg.Window = 10 * time.Minute
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Bus{cfg: cfg, subs: map[chan Event]struct{}{}}
}

// Raise logs e, records it and sends it to every subscriber. A full
// subscriber misses events; the console reads Recent on reconnect.
func (b *Bus) Raise(e Event) {
	if b == nil {
		return
	}
	b.mu.Lock()
	e.Time = b.cfg.Now().UTC()
	if e.Severity == "" {
		e.Severity = Alarm
	}
	if e.Severity == Alarm {
		cut := e.Time.Add(-b.cfg.Window)
		kept := b.alarms[:0]
		for _, t := range b.alarms {
			if t.After(cut) {
				kept = append(kept, t)
			}
		}
		b.alarms = append(kept, e.Time)
		if b.cfg.FreezeAfter > 0 && len(b.alarms) >= b.cfg.FreezeAfter && !b.frozen {
			b.frozen = true
			b.cfg.Log.Error("session frozen", "alarms", len(b.alarms))
		}
	}
	// The console gets an event once: line after line of the same value
	// for the same reason hides the next one that matters.
	repeat := false
	for i := range b.recent {
		if e.repeats(b.recent[i]) {
			b.recent[i].Count++
			repeat = true
			break
		}
	}
	if !repeat {
		b.seq++
		e.Seq, e.Count = b.seq, 1
		b.recent = append(b.recent, e)
		if len(b.recent) > keep {
			b.recent = b.recent[len(b.recent)-keep:]
		}
		for c := range b.subs {
			select {
			case c <- e:
			default:
			}
		}
	}
	b.mu.Unlock()
	if e.ConsoleOnly {
		return
	}
	attrs := []any{"severity", e.Severity, "face", e.Face, "kind", e.Kind}
	for _, kv := range [][2]string{{"marker_id", e.MarkerID}, {"type", e.Type}, {"path", e.Path}, {"dest", e.Dest}, {"detail", e.Detail}} {
		if kv[1] != "" {
			attrs = append(attrs, kv[0], kv[1])
		}
	}
	if e.Severity == Alarm {
		b.cfg.Log.Warn("alarm", attrs...)
	} else {
		b.cfg.Log.Info("notice", attrs...)
	}
}

// Frozen reports whether the session is frozen: the faces then forward
// nothing from the marker zone until the user resumes.
func (b *Bus) Frozen() bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.frozen
}

// Resume lifts a freeze and forgets the alarms that caused it.
func (b *Bus) Resume() {
	b.mu.Lock()
	b.frozen, b.alarms = false, nil
	b.mu.Unlock()
	b.cfg.Log.Info("session resumed")
}

// Seq is the number of the last kept event.
func (b *Bus) Seq() uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.seq
}

// Recent returns the kept events after seq.
func (b *Bus) Recent(after uint64) []Event {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []Event
	for _, e := range b.recent {
		if e.Seq > after {
			out = append(out, e)
		}
	}
	return out
}

// Subscribe returns a channel of new events and a function that ends the
// subscription.
func (b *Bus) Subscribe() (<-chan Event, func()) {
	c := make(chan Event, 64)
	b.mu.Lock()
	b.subs[c] = struct{}{}
	b.mu.Unlock()
	return c, func() {
		b.mu.Lock()
		delete(b.subs, c)
		b.mu.Unlock()
	}
}
