package llm

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"redactproxy/internal/detect"
	"redactproxy/internal/jsontree"
)

// Response redaction (R5) for SSE streams (D-55). Text is streamed on with a
// hold-back window; a tool call's input is held until the block ends and is
// then redacted as JSON; thinking blocks pass untouched (D-70) and are
// recorded as relayed (D-81).

const (
	holdBack   = 64       // bytes of text always held back
	contextLen = 256      // text already sent on, kept as detection context
	maxPending = 64 << 10 // longest text held back waiting for a word to end
)

var errBadEvent = errors.New("llm: malformed stream event")

type sseEvent struct{ name, data string }

type blockKind int

const (
	blockPass blockKind = iota
	blockText
	blockTool
	blockThinking
)

type blockState struct {
	kind    blockKind
	pending string          // text not yet sent on
	sent    string          // tail of the original text already sent on
	input   strings.Builder // tool input JSON, or thinking text
	sig     strings.Builder // thinking signature
}

type streamRedactor struct {
	h      *Handler
	w      *walker
	blocks map[int64]*blockState
}

func (h *Handler) redactResponse(body []byte) ([]byte, error) {
	w := &walker{h: h, fromAnthropic: true, origin: h.responseOrigin()}
	v, err := jsontree.Parse(body)
	if err != nil {
		// Not JSON (an HTML error page, for example): redact it as text.
		res, err := h.engine.Redact(string(body), detect.ProfileDefault, w.origin)
		return []byte(res.Text), err
	}
	out, err := w.walk(v, true, detect.ProfileDefault)
	if err != nil {
		return nil, err
	}
	return jsontree.Encode(out)
}

func (h *Handler) relayStream(w http.ResponseWriter, resp *http.Response) {
	flusher, _ := w.(http.Flusher)
	w.WriteHeader(resp.StatusCode)
	s := &streamRedactor{h: h, w: &walker{h: h, fromAnthropic: true, origin: h.responseOrigin()}, blocks: map[int64]*blockState{}}
	emit := func(evs []sseEvent) {
		for _, e := range evs {
			writeEvent(w, e)
		}
		if flusher != nil {
			flusher.Flush()
		}
	}
	defer h.flush()
	rd := bufio.NewReaderSize(resp.Body, 64<<10)
	var name string
	var data []string
	for {
		line, err := rd.ReadString('\n')
		if line != "" {
			line = strings.TrimRight(line, "\r\n")
			switch {
			case line == "":
				if name != "" || data != nil {
					evs, rerr := s.event(name, strings.Join(data, "\n"))
					if rerr != nil {
						// Fail closed: stop the stream rather than pass unscanned text.
						h.cfg.Log.Error("llm stream could not be scanned; stopped")
						emit([]sseEvent{streamError()})
						return
					}
					emit(evs)
				}
				name, data = "", nil
			case strings.HasPrefix(line, "event:"):
				name = strings.TrimSpace(line[len("event:"):])
			case strings.HasPrefix(line, "data:"):
				data = append(data, strings.TrimPrefix(line[len("data:"):], " "))
			}
			// SSE comments and other fields are dropped.
		}
		if err != nil {
			// An event without its closing blank line is dropped, as SSE requires.
			return
		}
	}
}

func (s *streamRedactor) event(name, data string) ([]sseEvent, error) {
	v, err := jsontree.Parse([]byte(data))
	if err != nil {
		return nil, err
	}
	obj, ok := v.(jsontree.Object)
	if !ok {
		return nil, errBadEvent
	}
	switch obj.String("type") {
	case "ping", "message_stop":
		return []sseEvent{{name, data}}, nil
	case "content_block_start":
		return s.start(name, data, obj)
	case "content_block_delta":
		return s.delta(name, data, obj)
	case "content_block_stop":
		return s.stop(name, data, obj)
	}
	return s.walked(name, obj) // message_start, message_delta, error and unknown events
}

func (s *streamRedactor) walked(name string, obj jsontree.Object) ([]sseEvent, error) {
	out, err := s.w.walk(obj, true, detect.ProfileDefault)
	if err != nil {
		return nil, err
	}
	b, err := jsontree.Encode(out)
	if err != nil {
		return nil, err
	}
	return []sseEvent{{name, string(b)}}, nil
}

func (s *streamRedactor) start(name, data string, obj jsontree.Object) ([]sseEvent, error) {
	idx, ok := index(obj)
	if !ok {
		return nil, errBadEvent
	}
	cb := obj.Object("content_block")
	switch cb.String("type") {
	case "text":
		st := &blockState{kind: blockText}
		s.blocks[idx] = st
		if t := cb.String("text"); t != "" {
			// Text in the start event is held back like a delta.
			st.pending = t
			b, err := jsontree.Encode(obj.With("content_block", cb.With("text", "")))
			if err != nil {
				return nil, err
			}
			data = string(b)
		}
		return []sseEvent{{name, data}}, nil
	case "thinking":
		st := &blockState{kind: blockThinking}
		st.input.WriteString(cb.String("thinking"))
		st.sig.WriteString(cb.String("signature"))
		s.blocks[idx] = st
		return []sseEvent{{name, data}}, nil
	case "redacted_thinking":
		s.blocks[idx] = &blockState{kind: blockPass}
		s.w.unscanned(cb) // records the data as relayed
		return []sseEvent{{name, data}}, nil
	case "tool_use", "server_tool_use", "mcp_tool_use":
		s.blocks[idx] = &blockState{kind: blockTool}
	default:
		s.blocks[idx] = &blockState{kind: blockPass}
	}
	return s.walked(name, obj)
}

func (s *streamRedactor) delta(name, data string, obj jsontree.Object) ([]sseEvent, error) {
	idx, ok := index(obj)
	if !ok {
		return nil, errBadEvent
	}
	st := s.blocks[idx]
	d := obj.Object("delta")
	switch d.String("type") {
	case "thinking_delta", "signature_delta":
		if st != nil && st.kind == blockThinking {
			st.input.WriteString(d.String("thinking"))
			st.sig.WriteString(d.String("signature"))
		}
		return []sseEvent{{name, data}}, nil // D-70
	case "text_delta":
		if st != nil && st.kind == blockText {
			st.pending += d.String("text")
			text, err := s.drain(st, false)
			if err != nil || text == "" {
				return nil, err
			}
			return []sseEvent{textDelta(idx, text)}, nil
		}
	case "input_json_delta":
		if st != nil && st.kind == blockTool {
			st.input.WriteString(d.String("partial_json"))
			return nil, nil
		}
	}
	return s.walked(name, obj)
}

func (s *streamRedactor) stop(name, data string, obj jsontree.Object) ([]sseEvent, error) {
	idx, ok := index(obj)
	if !ok {
		return nil, errBadEvent
	}
	st := s.blocks[idx]
	delete(s.blocks, idx)
	var out []sseEvent
	if st != nil {
		switch st.kind {
		case blockText:
			text, err := s.drain(st, true)
			if err != nil {
				return nil, err
			}
			if text != "" {
				out = append(out, textDelta(idx, text))
			}
		case blockTool:
			in, err := s.toolInput(st.input.String())
			if err != nil {
				return nil, err
			}
			if in != "" {
				out = append(out, inputDelta(idx, in))
			}
		case blockThinking:
			s.h.store.AddRelayed(thinkingHash(st.input.String(), st.sig.String()))
		}
	}
	return append(out, sseEvent{name, data}), nil
}

// drain redacts and returns the part of the pending text that can be sent
// on. A value is never split: the cut moves before any finding crossing it.
func (s *streamRedactor) drain(st *blockState, final bool) (string, error) {
	p := st.pending
	cut := len(p)
	if !final {
		if cut = safeCut(p); cut > 0 {
			for _, f := range s.h.engine.Scan(st.sent+p, detect.ProfileDefault) {
				fs, fe := f.Start-len(st.sent), f.End-len(st.sent)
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
	res, err := s.h.engine.RedactAfter(st.sent, chunk, detect.ProfileDefault, s.w.origin)
	if err != nil {
		return "", err
	}
	st.pending = p[cut:]
	st.sent = tail(st.sent+chunk, contextLen)
	return res.Text, nil
}

// safeCut returns how much pending text may be sent: all but the last
// holdBack bytes, never inside a word (values are runs of non-space
// characters) and never inside an unfinished PEM block.
func safeCut(p string) int {
	cut := len(p) - holdBack
	if cut <= 0 {
		return 0
	}
	if i := strings.LastIndexAny(p[:cut], " \t\r\n"); i >= 0 {
		cut = i + 1
	} else if len(p) < maxPending {
		return 0
	}
	if i := strings.LastIndex(p, "-----BEGIN"); i >= 0 && i < cut && !strings.Contains(p[i:], "-----END") && len(p) < maxPending {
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

// toolInput redacts a tool call's complete input JSON.
func (s *streamRedactor) toolInput(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", nil
	}
	v, err := jsontree.Parse([]byte(raw))
	if err != nil {
		// Not valid JSON: redact it as text, so nothing leaves unscanned.
		res, err := s.h.engine.Redact(raw, detect.ProfileDefault, s.w.origin)
		return res.Text, err
	}
	out, err := s.w.walk(v, false, detect.ProfileDefault) // every string in a tool input is content
	if err != nil {
		return "", err
	}
	b, err := jsontree.Encode(out)
	return string(b), err
}

func index(obj jsontree.Object) (int64, bool) {
	v, _ := obj.Get("index")
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	i, err := n.Int64()
	return i, err == nil
}

func textDelta(idx int64, text string) sseEvent {
	return deltaEvent(idx, jsontree.Obj("type", "text_delta", "text", text))
}

func inputDelta(idx int64, partial string) sseEvent {
	return deltaEvent(idx, jsontree.Obj("type", "input_json_delta", "partial_json", partial))
}

func deltaEvent(idx int64, delta jsontree.Object) sseEvent {
	b, _ := jsontree.Encode(jsontree.Obj("type", "content_block_delta",
		"index", json.Number(strconv.FormatInt(idx, 10)), "delta", delta))
	return sseEvent{"content_block_delta", string(b)}
}

func streamError() sseEvent {
	b, _ := jsontree.Encode(jsontree.Obj("type", "error",
		"error", jsontree.Obj("type", "api_error", "message", "redaction proxy: the response could not be scanned")))
	return sseEvent{"error", string(b)}
}

func writeEvent(w io.Writer, e sseEvent) {
	var b strings.Builder
	if e.name != "" {
		b.WriteString("event: " + e.name + "\n")
	}
	for _, line := range strings.Split(e.data, "\n") {
		b.WriteString("data: " + line + "\n")
	}
	b.WriteString("\n")
	io.WriteString(w, b.String())
}
