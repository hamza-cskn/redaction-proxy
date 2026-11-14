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
	lines   bool   // complete lines go on at once (NewLineStream)
	pending string // text not yet passed on
	sent    string // tail of the original text already passed on
}

// NewTextStream returns a stream that redacts with profile p and registers
// values with origin o.
func (e *Engine) NewTextStream(p Profile, o store.Origin) *TextStream {
	return &TextStream{e: e, p: p, o: o}
}

// NewLineStream is NewTextStream for text made of lines that each mean
// something on their own, such as a Kubernetes watch's events or a followed
// log: a complete line goes on at once instead of waiting for more text,
// since no value but a PEM block runs past the end of a line.
func (e *Engine) NewLineStream(p Profile, o store.Origin) *TextStream {
	return &TextStream{e: e, p: p, o: o, lines: true}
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
func (s *TextStream) drain(final bool) (string, error) {
	p := s.pending
	cut := len(p)
	if !final {
		if cut = safeCut(p, s.lines); cut > 0 {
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
	res, err := s.e.RedactAfter(s.sent, chunk, s.p, s.o)
	if err != nil {
		return "", err
	}
	s.pending = p[cut:]
	s.sent = tail(s.sent+chunk, streamContext)
	return res.Text, nil
}

// safeCut returns how much pending text may be passed on: all but the last
// streamHoldBack bytes, never inside a word (values are runs of non-space
// characters) and never inside an unfinished PEM block. With lines, all
// complete lines may go too.
func safeCut(p string, lines bool) int {
	cut := len(p) - streamHoldBack
	switch i := strings.LastIndexAny(p[:max(cut, 0)], " \t\r\n"); {
	case cut > 0 && i >= 0:
		cut = i + 1
	case cut > 0 && len(p) >= streamMaxPending:
	default:
		cut = 0
	}
	if i := strings.LastIndexByte(p, '\n'); lines && i+1 > cut {
		cut = i + 1
	}
	if cut <= 0 {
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
