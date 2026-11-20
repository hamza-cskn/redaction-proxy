package egress

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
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
		// A stream that never ends may never fill the peek.
		head, _ = br.Peek(512)
	}
	var err error
	switch {
	case lines:
		// Its headers go out at once, its lines as they come.
		w.Header().Del("Content-Length")
		w.WriteHeader(resp.StatusCode)
		err = h.relayLines(w, br, o, isJSON(ct))
	case isText(ct, head):
		w.Header().Del("Content-Length") // redacting may change the length
		w.WriteHeader(resp.StatusCode)
		err = h.relayText(w, br, o, ct)
	case e.cfg.Strict && !e.cfg.Policy.Registry(h.d.Host) && !e.cfg.Policy.Uninspected(h.d.Host):
		// Binary and archives can't be redacted: what they hold that the
		// dictionary doesn't know would reach the sandbox in clear.
		h.refuse(w, http.StatusBadGateway, "a binary or archive response can't be redacted")
		return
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
		mt == "application/x-www-form-urlencoded", mt == "application/yaml", mt == "application/x-yaml",
		mt == "application/x-ndjson", mt == "application/graphql-response+json":
		return true
	case mt == "" || mt == "application/octet-stream":
		return len(head) > 0 && utf8.Valid(trimPartialRune(head)) && !strings.ContainsRune(string(head), 0)
	}
	return false
}

// isJSON reports whether a body's type says it is JSON.
func isJSON(contentType string) bool {
	mt, _, _ := mime.ParseMediaType(contentType)
	return mt == "application/json" || strings.HasSuffix(mt, "+json")
}

// isYAML reports whether a body's type says it is YAML.
func isYAML(contentType string) bool {
	mt, _, _ := mime.ParseMediaType(contentType)
	return mt == "application/yaml" || mt == "application/x-yaml" || mt == "text/yaml" || mt == "text/x-yaml" || strings.HasSuffix(mt, "+yaml")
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

// relayText redacts a text body: as a whole when it fits the buffer, so
// JSON keys give context (D-59), otherwise as a stream.
func (h *handler) relayText(w http.ResponseWriter, r io.Reader, o store.Origin, contentType string) error {
	e := h.e
	streaming := strings.HasPrefix(contentType, "text/event-stream")
	yaml := isYAML(contentType)
	buf := make([]byte, 0, 32<<10)
	if !streaming {
		var err error
		buf, err = io.ReadAll(io.LimitReader(r, int64(e.cfg.BufferLimit)+1))
		if err != nil {
			return err
		}
		fits := len(buf) <= e.cfg.BufferLimit
		if !fits && kubeSecretRE.Match(buf) {
			// Secrets are redacted by their structure, which needs the
			// whole body: past the text buffer, up to kubeSecretLimit.
			more, err := io.ReadAll(io.LimitReader(r, int64(kubeSecretLimit-len(buf))+1))
			if err != nil {
				return err
			}
			if buf = append(buf, more...); len(buf) > kubeSecretLimit {
				return errors.New("egress: Kubernetes Secrets too large to redact by their structure")
			}
			fits = true
		}
		if fits && yaml && kubeYAMLSecretRE.Match(buf) {
			return errKubeSecretYAML
		}
		if fits {
			if buf, err = h.redactKubeSecrets(buf, isJSON(contentType), o); err != nil {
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
	// A Secret is never streamed as text: one that shows only past the
	// buffer, or in a stream, cuts the response off before its data.
	var seen []byte
	secret := func(b []byte) bool {
		seen = append(seen, b...)
		hit := kubeSecretRE.Match(seen) || yaml && kubeYAMLSecretRE.Match(seen)
		seen = append([]byte(nil), seen[max(0, len(seen)-128):]...)
		return hit
	}
	if secret(buf) {
		return errKubeSecretStream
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
			if secret(chunk[:n]) {
				return errKubeSecretStream
			}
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

// kubeSecretLimit bounds a body holding Kubernetes Secrets, buffered
// whole past the text buffer to be redacted by its structure.
const kubeSecretLimit = 64 << 20

var errKubeSecretStream = errors.New("egress: a Kubernetes Secret in a streamed body")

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

// kubeStream reports whether a response is a Kubernetes stream that never
// ends, from the API server's paths only, by what the server answered as
// much as by what was asked: a watch (kubectl get -w, rollout status,
// wait) is JSON marked stream=watch, or JSON to a watch request; a
// followed log (kubectl logs -f) is plain text to a follow request for a
// pod's log.
func kubeStream(contentType string, req *http.Request) bool {
	if req == nil || (!strings.HasPrefix(req.URL.Path, "/api/") && !strings.HasPrefix(req.URL.Path, "/apis/")) {
		return false
	}
	mt, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		return false
	}
	asked := func(k string) bool { v := req.URL.Query().Get(k); return v == "1" || v == "true" }
	switch {
	case mt == "text/plain":
		return asked("follow") && strings.HasSuffix(req.URL.Path, "/log")
	case mt == "application/json" || strings.HasSuffix(mt, "+json"):
		return params["stream"] == "watch" || asked("watch")
	}
	return false
}

// lineContext is how much of the lines already passed on is kept as
// context for the next.
const lineContext = 256

// relayLines redacts a stream of lines, such as a Kubernetes watch's events
// or a followed log, line by line as each comes: a JSON line the way a
// whole JSON body is, its keys as context and a Secret by its structure;
// any other line with the lines before it as context. A PEM block is held
// back until it ends. json: the stream says it is JSON, so a line that
// names a Secret but isn't JSON cuts it off.
func (h *handler) relayLines(w http.ResponseWriter, r *bufio.Reader, o store.Origin, isJSON bool) error {
	e := h.e
	flusher, _ := w.(http.Flusher)
	if flusher != nil {
		flusher.Flush()
	}
	var pending []byte
	var before string // the raw lines already passed on, as context
	checked := 0      // the size of pending when holdBack last parsed it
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
		if len(pending) > 0 && (end || !holdBack(pending, &checked)) {
			checked = 0
			line := bytes.TrimSuffix(pending, []byte("\n"))
			text, err := h.redactKubeSecrets(line, isJSON, o)
			if err != nil {
				return err
			}
			var res detect.Result
			if json.Valid(text) {
				res, err = e.cfg.Engine.Redact(string(text), detect.ProfileDefault, o)
			} else {
				res, err = e.cfg.Engine.RedactAfter(before, string(text), detect.ProfileDefault, o)
			}
			if err != nil {
				return err
			}
			out := res.Text
			if len(line) < len(pending) {
				out += "\n"
			}
			if _, err := io.WriteString(w, out); err != nil {
				return err
			}
			if flusher != nil {
				flusher.Flush()
			}
			before = lastBytes(before+string(pending), lineContext)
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

// holdBack reports whether a block of lines must wait for more: inside a
// PEM block, or inside a JSON document that has begun but not ended (one
// pretty-printed in a log), which then goes whole, its keys as context, as
// a body that is one JSON document does. A block that turns out not to be
// JSON goes as text. checked keeps the cost of parsing a growing block in
// bounds: past 16 KiB it is parsed again only once it has doubled.
func holdBack(b []byte, checked *int) bool {
	if openPEM(b) {
		return true
	}
	t := bytes.TrimLeft(b, " \t\r\n")
	if len(t) == 0 || (t[0] != '{' && t[0] != '[') {
		return false
	}
	if len(b) > 16<<10 && len(b) < 2**checked {
		return true
	}
	*checked = len(b)
	var se *json.SyntaxError
	return errors.As(json.Unmarshal(b, &json.RawMessage{}), &se) && se.Error() == "unexpected end of JSON input"
}

// openPEM reports whether b ends inside a PEM block.
func openPEM(b []byte) bool {
	i := bytes.LastIndex(b, []byte("-----BEGIN"))
	return i >= 0 && !bytes.Contains(b[i:], []byte("-----END"))
}

// lastBytes is the end of s, at most n bytes, starting on a rune.
func lastBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[len(s)-n:]
	for len(s) > 0 && !utf8.RuneStart(s[0]) {
		s = s[1:]
	}
	return s
}
