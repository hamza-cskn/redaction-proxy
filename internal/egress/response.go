package egress

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"redactproxy/internal/detect"
	"redactproxy/internal/store"
)

// relay passes the response on, redacted (R5): header values, and the body
// as text or, if binary, scanned for known values.
func (h *handler) relay(w http.ResponseWriter, resp *http.Response) {
	e := h.e
	o := store.Origin{Source: store.SourceResponse, Ref: h.d.Host}
	if enc := resp.Header.Get("Content-Encoding"); enc != "" && !strings.EqualFold(enc, "identity") {
		h.refuse(w, http.StatusBadGateway, "response encoding can't be scanned")
		return
	}
	for k, vs := range resp.Header {
		if isHop(k) || k == "Content-Length" {
			continue
		}
		for _, v := range vs {
			rv, err := h.redactHeader(k, v, o)
			if err != nil {
				h.refuse(w, http.StatusBadGateway, "response could not be scanned")
				return
			}
			w.Header().Add(k, rv)
		}
	}
	br := bufio.NewReaderSize(resp.Body, 4096)
	ct := resp.Header.Get("Content-Type")
	lines := kubeStream(ct, resp.Request)
	var head []byte
	if !lines {
		head, _ = br.Peek(512)
	}
	var err error
	switch {
	case lines:
		// A stream that never ends: its headers go out at once, its lines as
		// they come.
		w.Header().Del("Content-Length")
		w.WriteHeader(resp.StatusCode)
		err = h.relayLines(w, br, o)
	case isText(ct, head):
		w.Header().Del("Content-Length") // redacting may change the length
		w.WriteHeader(resp.StatusCode)
		err = h.relayText(w, br, o, ct)
	case isArchive(ct, head) && !e.cfg.Policy.Registry(h.d.Host):
		err = h.relayArchive(w, resp, br)
	default:
		// Public registries' archives, and other binaries, stream through
		// the known-value scan on their raw bytes.
		setLength(w, resp)
		w.WriteHeader(resp.StatusCode)
		err = h.relayBinary(w, br)
	}
	if e.cfg.Store != nil {
		if ferr := e.cfg.Store.Flush(); ferr != nil {
			e.cfg.Log.Error("marker store flush failed", "err", ferr)
		}
	}
	if err != nil && !errors.Is(err, errRefused) {
		// The status is out: cut the connection so the client sees a broken
		// response rather than a complete one.
		panic(http.ErrAbortHandler)
	}
}

func setLength(w http.ResponseWriter, resp *http.Response) {
	if resp.ContentLength >= 0 {
		w.Header().Set("Content-Length", itoa(resp.ContentLength))
	}
}

func isHop(k string) bool {
	for _, h := range hopHeaders {
		if strings.EqualFold(k, h) {
			return true
		}
	}
	return false
}

func itoa(n int64) string {
	var b [20]byte
	i := len(b)
	for {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
		if n == 0 {
			return string(b[i:])
		}
	}
}

// redactHeader redacts a response header value. A cookie's value is a
// session secret issued by this host: it becomes a marker bound to the host
// (§7), so the client sends it back as a marker.
func (h *handler) redactHeader(k, v string, o store.Origin) (string, error) {
	eng := h.e.cfg.Engine
	if strings.EqualFold(k, "Set-Cookie") {
		name, rest, ok := strings.Cut(v, "=")
		if ok {
			val, attrs, _ := strings.Cut(rest, ";")
			if plausibleCookie(val) {
				res, err := eng.RedactAs(val, "token", "set-cookie", o)
				if err != nil {
					return "", err
				}
				v = name + "=" + res.Text
				if attrs != "" || strings.Contains(rest, ";") {
					v += ";" + attrs
				}
				return v, nil
			}
		}
	}
	res, err := eng.RedactField(k, v, detect.ProfileDefault, o)
	return res.Text, err
}

// plausibleCookie: session identifiers are long and random; short values
// like "en" or "1" are preferences.
func plausibleCookie(v string) bool {
	v = strings.Trim(v, `"`)
	return len(v) >= 16
}

// isText decides how a body is handled, from its type or, when the type
// says nothing, from its first bytes.
func isText(contentType string, head []byte) bool {
	mt, _, _ := mime.ParseMediaType(contentType)
	switch {
	case strings.HasPrefix(mt, "text/"), mt == "application/json", strings.HasSuffix(mt, "+json"),
		mt == "application/xml", strings.HasSuffix(mt, "+xml"), mt == "application/javascript",
		mt == "application/x-www-form-urlencoded", mt == "application/yaml", mt == "application/x-yaml", strings.HasSuffix(mt, "+yaml"),
		mt == "application/x-ndjson", mt == "application/graphql-response+json":
		return true
	case mt == "" || mt == "application/octet-stream":
		return len(head) > 0 && utf8.Valid(trimPartialRune(head)) && !strings.ContainsRune(string(head), 0)
	}
	return false
}

// trimPartialRune drops a rune cut off at the end of a peeked prefix.
func trimPartialRune(b []byte) []byte {
	for i := 0; i < utf8.UTFMax && len(b) > 0; i++ {
		if utf8.Valid(b) {
			return b
		}
		b = b[:len(b)-1]
	}
	return b
}

// kubeStream reports whether a response is a Kubernetes stream that never
// ends, by what the server answered as much as by what was asked: a watch
// (kubectl get -w, rollout status, wait) is JSON marked stream=watch, or
// JSON to a watch request; a followed log (kubectl logs -f) is plain text
// to a follow request.
func kubeStream(contentType string, req *http.Request) bool {
	mt, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		return false
	}
	if params["stream"] == "watch" {
		return true
	}
	if req == nil {
		return false
	}
	asked := func(k string) bool { v := req.URL.Query().Get(k); return v == "1" || v == "true" }
	switch {
	case mt == "text/plain":
		return asked("follow")
	case mt == "application/json" || strings.HasSuffix(mt, "+json"):
		return asked("watch")
	}
	return false
}

// secretListRE finds a Secret or SecretList at the start of a JSON body:
// the API server writes kind first.
var secretListRE = regexp.MustCompile(`^\s*\{\s*"kind"\s*:\s*"Secret(?:List)?"`)

// secretListLimit bounds a Kubernetes Secret or SecretList buffered whole
// to be redacted by its structure, past the text buffer.
const secretListLimit = 64 << 20

// relayLines redacts a stream of lines, such as a Kubernetes watch's events
// or a followed log, line by line as each line comes, the way a whole body
// is redacted: a JSON event with its keys as context and a Secret by its
// structure. A PEM block is held back until it ends.
func (h *handler) relayLines(w http.ResponseWriter, r *bufio.Reader, o store.Origin) error {
	e := h.e
	flusher, _ := w.(http.Flusher)
	if flusher != nil {
		flusher.Flush()
	}
	var pending []byte
	flushed := time.Now()
	for {
		chunk, rerr := r.ReadSlice('\n')
		pending = append(pending, chunk...)
		if len(pending) > e.cfg.BufferLimit {
			return errors.New("egress: a line too long to redact")
		}
		if rerr == bufio.ErrBufferFull {
			continue
		}
		if rerr != nil && rerr != io.EOF {
			return rerr
		}
		end := rerr == io.EOF
		if len(pending) > 0 && (end || !openPEM(pending)) {
			text, err := h.redactKubeSecrets(bytes.TrimSuffix(pending, []byte("\n")), o)
			if err != nil {
				return err
			}
			if bytes.HasSuffix(pending, []byte("\n")) {
				text = append(text, '\n')
			}
			res, err := e.cfg.Engine.Redact(string(text), detect.ProfileDefault, o)
			if err != nil {
				return err
			}
			if _, err := io.WriteString(w, res.Text); err != nil {
				return err
			}
			if flusher != nil {
				flusher.Flush()
			}
			pending = pending[:0]
			// A stream can last for hours: what it taught the store is kept.
			if time.Since(flushed) > 5*time.Second && e.cfg.Store != nil {
				if err := e.cfg.Store.Flush(); err != nil {
					e.cfg.Log.Error("marker store flush failed", "err", err)
				}
				flushed = time.Now()
			}
		}
		if end {
			return nil
		}
	}
}

// openPEM reports whether b ends inside a PEM block.
func openPEM(b []byte) bool {
	i := bytes.LastIndex(b, []byte("-----BEGIN"))
	return i >= 0 && !bytes.Contains(b[i:], []byte("-----END"))
}

// relayText redacts a text body: as a whole when it fits the buffer, so
// JSON keys give context (D-59), otherwise as a stream. A Kubernetes Secret
// or SecretList is buffered whole up to secretListLimit, to be redacted by
// its structure, and cut off past it, never streamed as text.
func (h *handler) relayText(w http.ResponseWriter, r io.Reader, o store.Origin, contentType string) error {
	e := h.e
	streaming := strings.HasPrefix(contentType, "text/event-stream")
	buf := make([]byte, 0, 32<<10)
	if !streaming {
		var err error
		buf, err = io.ReadAll(io.LimitReader(r, int64(e.cfg.BufferLimit)+1))
		if err != nil {
			return err
		}
		fits := len(buf) <= e.cfg.BufferLimit
		if !fits && secretListRE.Match(buf[:min(len(buf), 4096)]) {
			more, err := io.ReadAll(io.LimitReader(r, int64(secretListLimit-len(buf))+1))
			if err != nil {
				return err
			}
			if buf = append(buf, more...); len(buf) > secretListLimit {
				return errors.New("egress: Kubernetes secrets too large to redact by their structure")
			}
			fits = true
		}
		if fits {
			if buf, err = h.redactKubeSecrets(buf, o); err != nil {
				return err
			}
			res, err := e.cfg.Engine.Redact(string(buf), detect.ProfileDefault, o)
			if err != nil {
				return err
			}
			_, err = io.WriteString(w, res.Text)
			return err
		}
	}
	s := e.cfg.Engine.NewTextStream(detect.ProfileDefault, o)
	flusher, _ := w.(http.Flusher)
	emit := func(t string) error {
		if t == "" {
			return nil
		}
		if _, err := io.WriteString(w, t); err != nil {
			return err
		}
		if flusher != nil {
			flusher.Flush()
		}
		return nil
	}
	if len(buf) > 0 {
		t, err := s.Write(string(buf))
		if err != nil || emit(t) != nil {
			return errors.Join(err, errors.New("write failed"))
		}
	}
	chunk := make([]byte, 32<<10)
	for {
		n, rerr := r.Read(chunk)
		if n > 0 {
			t, err := s.Write(string(chunk[:n]))
			if err != nil {
				return err
			}
			if err := emit(t); err != nil {
				return err
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return rerr
		}
	}
	t, err := s.Close()
	if err != nil {
		return err
	}
	return emit(t)
}

var errKnownValue = errors.New("egress: known value in response")

// relayBinary passes a binary body on byte for byte, holding back what could
// be the start of a known value; a known value cuts the response off.
func (h *handler) relayBinary(w http.ResponseWriter, r io.Reader) error {
	s := h.e.cfg.Engine.NewKnownScanner()
	flusher, _ := w.(http.Flusher)
	var held []byte // scanned but not yet passed on
	var sent int64
	chunk := make([]byte, 32<<10)
	for {
		n, rerr := r.Read(chunk)
		if n > 0 {
			held = append(held, chunk[:n]...)
			if hit := s.Write(chunk[:n]); hit != nil {
				h.e.cfg.Log.Warn("known value in response", "type", string(hit.Type), "marker_id", hit.ID,
					"host_sha256", hashed(h.d.Host))
				return errKnownValue
			}
			if safe := s.Safe(); safe > sent {
				k := int(safe - sent)
				if _, err := w.Write(held[:k]); err != nil {
					return err
				}
				if flusher != nil {
					flusher.Flush() // downloads stream through
				}
				held, sent = append(held[:0], held[k:]...), safe
			}
		}
		if rerr == io.EOF {
			_, err := w.Write(held)
			return err
		}
		if rerr != nil {
			return rerr
		}
	}
}
