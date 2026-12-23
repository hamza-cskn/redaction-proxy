package detect

import (
	"strings"
	"unicode/utf8"

	"redactproxy/internal/store"
)

const (
	streamHoldBack   = 64       // bytes of text always held back
	streamContext    = 256      // text already passed on, kept as detection context
	streamMaxPending = 64 << 10 // longest text held back waiting for a word to end
)

// TextStream redacts text that arrives in pieces, such as a streamed
// response (D-55). It holds back the end of the text until a value there
// can no longer continue, and never cuts a value in two. It is not safe for
// concurrent use.
type TextStream struct {
	e       *Engine
	p       Profile
	o       store.Origin
	pending string // text not yet passed on
	sent    string // tail of the original text already passed on
}

// NewTextStream returns a stream that redacts with profile p and registers
// values with origin o.
func (e *Engine) NewTextStream(p Profile, o store.Origin) *TextStream {
	return &TextStream{e: e, p: p, o: o}
}

// Write adds text and returns the redacted text that can be passed on now.
func (s *TextStream) Write(text string) (string, error) {
	s.pending += text
	return s.drain(false)
}

// Close returns the redacted rest of the text.
func (s *TextStream) Close() (string, error) { return s.drain(true) }

// drain redacts and returns the part of the pending text that can be passed
// on. A value is never split: the cut moves before any finding crossing it.
func (s *TextStream) drain(final bool) (_ string, err error) {
	defer caught(&err)
	p := s.pending
	cut := len(p)
	if !final {
		if cut = safeCut(p); cut > 0 {
			for _, f := range s.e.Scan(s.sent+p, s.p) {
				fs, fe := f.Start-len(s.sent), f.End-len(s.sent)
				if fs < cut && fe > cut {
					cut = max(0, fs)
				}
			}
		}
	}
	if cut <= 0 {
		return "", nil
	}
	chunk := p[:cut]
	res, err := s.e.redactBetween(s.sent, chunk, p[cut:], s.p, s.o)
	if err != nil {
		return "", err
	}
	s.pending = p[cut:]
	s.sent = tail(s.sent+chunk, streamContext)
	return res.Text, nil
}

// safeCut returns how much pending text may be passed on: all but the last
// streamHoldBack bytes, never inside a word (values are runs of non-space
// characters) and never inside an unfinished PEM block.
func safeCut(p string) int {
	cut := len(p) - streamHoldBack
	if cut <= 0 {
		return 0
	}
	if i := strings.LastIndexAny(p[:cut], " \t\r\n"); i >= 0 {
		cut = i + 1
	} else if len(p) < streamMaxPending {
		return 0
	}
	if i := strings.LastIndex(p, "-----BEGIN"); i >= 0 && i < cut && !strings.Contains(p[i:], "-----END") && len(p) < streamMaxPending {
		cut = i
	}
	for cut > 0 && cut < len(p) && !utf8.RuneStart(p[cut]) {
		cut--
	}
	return cut
}

func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	t := s[len(s)-n:]
	for i := 0; i < len(t); i++ {
		if utf8.RuneStart(t[i]) {
			return t[i:]
		}
	}
	return ""
}
