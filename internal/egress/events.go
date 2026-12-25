package egress

import (
	"bytes"
	"errors"
	"strings"

	"redactproxy/internal/detect"
	"redactproxy/internal/store"
)

// eventStream redacts a stream of server-sent events. Each is read as a whole
// once its end is in, its data as a short answer is, and goes on at once. One
// larger than the text buffer ends the stream: in pieces it would be read with
// less care than a short one, and the sandbox can choose which it gets.
type eventStream struct {
	h    *handler
	o    store.Origin
	text *detect.TextStream // the events one below the other
	buf  []byte             // events whose end isn't in yet
	line int                // where the first line of buf starts that isn't read
	seen int                // up to where of buf that line was looked at
	data bool               // the event has a data line
}

var errEventTooLong = errors.New("egress: an event too long to redact")

// eventTooLong is what the reader sees of it: a comment, which no client takes
// for an event.
const eventTooLong = ": redaction proxy: the stream ends here, before an event too long to redact\n\n"

func newEventStream(h *handler, o store.Origin) *eventStream {
	s := &eventStream{h: h, o: o, text: h.engine().NewTextStream(detect.ProfileDefault, o)}
	s.text.Reads = dataAlone
	return s
}

// Write adds a part of the stream and returns the redacted events that have
// ended. With an error it returns what goes on before it.
func (s *eventStream) Write(text string) (_ string, err error) {
	s.buf = append(s.buf, text...)
	var out strings.Builder
	start, limit := 0, s.h.e.cfg.BufferLimit
	for s.seen-start <= limit {
		i := bytes.IndexAny(s.buf[s.seen:], "\r\n")
		if i < 0 {
			s.seen = len(s.buf)
			break
		}
		end := s.seen + i + 1
		if s.buf[end-1] == '\r' {
			if end == len(s.buf) {
				s.seen = end - 1 // its "\n" may be yet to come
				break
			}
			if s.buf[end] == '\n' {
				end++
			}
		}
		line := string(bytes.TrimRight(s.buf[s.line:end], "\r\n"))
		s.line, s.seen = end, end
		// The blank line ends the event. Some servers send none: then it is a
		// first line of data that is a whole document.
		said, ok := dataOf(line)
		if line != "" && !(ok && !s.data && detect.JSONDocument(said)) {
			s.data = s.data || ok
			continue
		}
		if end-start > limit {
			break
		}
		event, err2 := s.event(string(s.buf[start:end]))
		if err = err2; err != nil {
			break
		}
		out.WriteString(event)
		start, s.data = end, false
	}
	if start > 0 {
		s.buf = append(s.buf[:0], s.buf[start:]...)
		s.line, s.seen = s.line-start, s.seen-start
	}
	if err == nil && len(s.buf) > limit {
		err = errEventTooLong
	}
	done, err2 := s.text.By(s.h.engine()).Whole(out.String())
	if err == errEventTooLong {
		done += eventTooLong
	}
	return done, errors.Join(err, err2)
}

// Lines is Write: an event that has ended has gone on.
func (s *eventStream) Lines(text string) (string, error) { return s.Write(text) }

// Close returns the redacted rest of the stream.
func (s *eventStream) Close() (string, error) {
	event, err := s.event(string(s.buf))
	if err != nil {
		return "", err
	}
	s.buf = nil
	done, err := s.text.By(s.h.engine()).Whole(event)
	if err != nil {
		return "", err
	}
	rest, err := s.text.Close()
	return done + rest, err
}

// event redacts the data of event if it is a JSON document, as a short answer
// with it is redacted.
func (s *eventStream) event(event string) (string, error) {
	var said []string
	for line := range strings.Lines(event) {
		if d, ok := dataOf(strings.TrimRight(line, "\r\n")); ok {
			said = append(said, d)
		}
	}
	doc := strings.Join(said, "\n") // as the client reads it
	if !detect.JSONDocument(doc) {
		return event, nil
	}
	redacted, err := s.h.redactWhole(doc, s.o)
	if err != nil || redacted == doc {
		return event, err
	}
	var b strings.Builder
	for line := range strings.Lines(event) {
		said := strings.TrimRight(line, "\r\n")
		d, ok := dataOf(said)
		if !ok {
			b.WriteString(line)
			continue
		}
		for l := range strings.Lines(redacted) {
			b.WriteString(strings.TrimSuffix(said, d) + strings.TrimRight(l, "\r\n") + line[len(said):])
		}
		redacted = "" // all of it stands on its first line
	}
	return b.String(), nil
}

// dataOf returns what line, of an event, says as its data.
func dataOf(line string) (string, bool) {
	d, ok := strings.CutPrefix(line, "data:")
	return strings.TrimPrefix(d, " "), ok
}

// dataAlone returns events as their data reads, with blanks in the place of the
// "data:" before each line: behind it a list's item or a block of base64 is none.
func dataAlone(events string) string {
	const field = "data:"
	if !strings.Contains(events, field) {
		return events
	}
	b := []byte(events)
	for i := 0; i < len(b); {
		if bytes.HasPrefix(b[i:], []byte(field)) {
			copy(b[i:], strings.Repeat(" ", len(field)))
		}
		n := bytes.IndexByte(b[i:], '\n')
		if n < 0 {
			break
		}
		i += n + 1
	}
	return string(b)
}
