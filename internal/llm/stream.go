package llm

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"redactproxy/internal/detect"
	"redactproxy/internal/jsontree"
)

// Response redaction (R5) for SSE streams (D-55). Text is streamed on with a
// hold-back window; a tool call's input is held until the block ends and is
// then redacted as JSON; thinking blocks pass untouched (D-70) and are
// recorded as relayed (D-81).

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
	kind  blockKind
	text  *detect.TextStream // text blocks: redacted with a hold-back window
	input strings.Builder    // tool input JSON, or thinking text
	sig   strings.Builder    // thinking signature
	tool  string             // a client tool call's name: its input is restored (D-86)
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
	return jsontree.Encode(h.restoreToolCalls(out))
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
		st := &blockState{kind: blockText, text: s.h.engine.NewTextStream(detect.ProfileDefault, s.w.origin)}
		s.blocks[idx] = st
		t := cb.String("text")
		if t == "" {
			return []sseEvent{{name, data}}, nil
		}
		// Text in the start event is held back like a delta.
		b, err := jsontree.Encode(obj.With("content_block", cb.With("text", "")))
		if err != nil {
			return nil, err
		}
		out := []sseEvent{{name, string(b)}}
		text, err := st.text.Write(t)
		if err != nil {
			return nil, err
		}
		if text != "" {
			out = append(out, textDelta(idx, text))
		}
		return out, nil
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
	case "tool_use":
		s.blocks[idx] = &blockState{kind: blockTool, tool: cb.String("name")}
	case "server_tool_use", "mcp_tool_use":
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
			text, err := st.text.Write(d.String("text"))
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
			text, err := st.text.Close()
			if err != nil {
				return nil, err
			}
			if text != "" {
				out = append(out, textDelta(idx, text))
			}
		case blockTool:
			in, err := s.toolInput(st)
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

// toolInput redacts a tool call's complete input JSON; a client tool call's
// input then gets the values the sandbox holds back (D-86).
func (s *streamRedactor) toolInput(st *blockState) (string, error) {
	raw := st.input.String()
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
	if st.tool != "" {
		out = s.h.restored(st.tool, out)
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
