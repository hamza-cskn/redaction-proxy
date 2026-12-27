// Package audit is the proxy's audit trail: what it decided in a session,
// one JSON line per event, in audit.ndjson of the project's state
// directory. Each line holds its number and the SHA-256 of the line before
// it, so a line changed, taken out or moved is found by Verify. Nothing
// signs the file: lines cut off at its end are not found.
//
// A line holds fixed fields only, never a value, a part of one, a body or
// a URL: a host or an allow entry is written as Hide gives it, which puts
// a value of the store's as its marker.
package audit

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync"
	"time"
)

// What an event is.
const (
	SessionStart    = "session_start"
	SessionStop     = "session_stop"
	Allowed         = "destination_allowed" // Entry is the allow entry that let it through
	Blocked         = "destination_blocked" // Reason says why
	ApprovalAsked   = "approval_asked"
	ApprovalGranted = "approval_granted"
	ApprovalDenied  = "approval_denied"
	Swapped         = "secret_swapped"    // a marker put back for its value, toward Host
	FalsePositive   = "false_positive"    // the user said a value is no secret
	PolicyAllow     = "policy_allow"      // an allow entry added while the proxy runs
	PolicyDeny      = "policy_deny"       // a database that the user closed
	ShownAsIs       = "files_shown_as_is" // Entry says how many files the agent reads as they are: tests:412/approved:38
)

// ByUser: the user decided, at the console.
const ByUser = "user"

// Event is one line of the trail.
type Event struct {
	Seq      uint64    `json:"seq"`
	Time     time.Time `json:"time"`
	Prev     string    `json:"prev"` // SHA-256 of the line before, hex; "" for the first
	Event    string    `json:"event"`
	Face     string    `json:"face,omitempty"` // the part of the proxy: gateway, egress, postgres...
	Host     string    `json:"host,omitempty"`
	Port     uint16    `json:"port,omitempty"`
	Entry    string    `json:"entry,omitempty"`
	Reason   string    `json:"reason,omitempty"` // a fixed phrase of the proxy's
	MarkerID string    `json:"marker_id,omitempty"`
	Type     string    `json:"type,omitempty"` // the value's marker type
	Position string    `json:"position,omitempty"`
	By       string    `json:"by,omitempty"`
}

// maxName is the most of a host or an entry a line holds.
const maxName = 100

// Log appends events to the trail. A nil *Log records nothing. It is safe
// for concurrent use.
type Log struct {
	// Hide, if set before the first Record, gives the text a host or an
	// entry is written as.
	Hide func(string) string
	log  *slog.Logger
	mu   sync.Mutex
	f    *os.File
	seq  uint64
	prev string
	size int64 // of the whole lines
}

// Open opens the trail at path, made 0600 if it is new, to go on with its
// chain. log, if set, is told of a line that could not be written.
func Open(path string, log *slog.Logger) (*Log, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("audit: %w", err)
	}
	if log == nil {
		log = slog.Default()
	}
	l := &Log{f: f, log: log}
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	sc.Split(wholeLines)
	for sc.Scan() {
		l.seq++
		l.prev = Hash(sc.Bytes())
		l.size += int64(len(sc.Bytes())) + 1
	}
	if err = sc.Err(); err == nil {
		err = l.cut()
	}
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("audit: %w", err)
	}
	return l, nil
}

// wholeLines is bufio.ScanLines without a last line that has no end: a
// computer that went off left it, and the next one would stand behind it.
func wholeLines(data []byte, _ bool) (int, []byte, error) {
	i := bytes.IndexByte(data, '\n')
	if i < 0 {
		return 0, nil, nil
	}
	return i + 1, data[:i], nil
}

// cut takes what stands behind the last whole line out of the file: half a
// line is no event.
func (l *Log) cut() error {
	fi, err := l.f.Stat()
	if err == nil && fi.Mode().IsRegular() && fi.Size() > l.size {
		err = l.f.Truncate(l.size)
	}
	return err
}

// Hash is what the next line's prev holds for line (without its newline).
func Hash(line []byte) string {
	sum := sha256.Sum256(line)
	return hex.EncodeToString(sum[:])
}

// Record appends e, numbered and chained. A line that can't be written is
// logged, and the proxy goes on.
func (l *Log) Record(e Event) {
	if l == nil {
		return
	}
	e.Host, e.Entry = l.clean(e.Host), l.clean(e.Entry)
	l.mu.Lock()
	defer l.mu.Unlock()
	e.Seq, e.Time, e.Prev = l.seq+1, time.Now().UTC(), l.prev
	b, err := json.Marshal(e)
	if err == nil {
		_, err = l.f.Write(append(b, '\n'))
	}
	if err != nil {
		l.log.Error("audit line not written", "event", e.Event, "err", errors.Join(err, l.cut())) // a full disk takes half of it
		return
	}
	l.seq, l.prev, l.size = e.Seq, Hash(b), l.size+int64(len(b))+1
}

// clean is s as a line holds it: hidden, with nothing but the signs of a
// name, an address or an allow entry, cut to maxName.
func (l *Log) clean(s string) string {
	if s != "" && l.Hide != nil {
		s = l.Hide(s)
	}
	b := []byte(s)
	for i, c := range b {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_' ||
			c == ':' || c == '*' || c == '/' || c == '[' || c == ']') {
			b[i] = '?'
		}
	}
	return string(b[:min(len(b), maxName)])
}

// Close closes the file.
func (l *Log) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.f.Close()
}

// Verify checks the chain of the trail in r and returns how many lines it
// holds. Its error names the first line that breaks the chain.
func Verify(r io.Reader) (int, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, 1<<20)
	n, prev := 0, ""
	for sc.Scan() {
		n++
		var e Event
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			return n, fmt.Errorf("line %d: not an event", n)
		}
		if e.Seq != uint64(n) {
			return n, fmt.Errorf("line %d: numbered %d", n, e.Seq)
		}
		if e.Prev != prev {
			return n, fmt.Errorf("line %d: the line before it was changed, taken out or moved", n)
		}
		prev = Hash(sc.Bytes())
	}
	return n, sc.Err()
}
