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
			w.Header().Add(k, h.scrubResolved(rv))
		}
	}
	br := bufio.NewReaderSize(resp.Body, 4096)
	ct := resp.Header.Get("Content-Type")
	lines := h.kubeAPI() && kubeStream(ct, resp.Request) && len(h.resolved) == 0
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
		err = h.relayLines(w, br, o, ct)
	case isText(ct, head):
		w.Header().Del("Content-Length") // redacting may change the length
		w.WriteHeader(resp.StatusCode)
		err = h.relayText(w, br, o, ct)
	case len(h.resolved) > 0:
		// Values just put back could come back in it unseen.
		h.refuse(w, http.StatusBadGateway, "a binary response to a request with values put back can't be checked")
		return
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
	// A response the sweep looks for values in (h.resolved) isn't
	// streamed, event streams included: it is read whole, up to
	// kubeSecretLimit, and swept whole; past the limit it is cut off.
	sweep := len(h.resolved) > 0
	streaming := strings.HasPrefix(contentType, "text/event-stream") && !sweep
	yaml := isYAML(contentType)
	kube := h.kubeAPI()
	buf := make([]byte, 0, 32<<10)
	if !streaming {
		var err error
		buf, err = io.ReadAll(io.LimitReader(r, int64(e.cfg.BufferLimit)+1))
		if err != nil {
			return err
		}
		fits := len(buf) <= e.cfg.BufferLimit
		if !fits && sweep {
			more, err := io.ReadAll(io.LimitReader(r, int64(kubeSecretLimit-len(buf))+1))
			if err != nil {
				return err
			}
			if buf = append(buf, more...); len(buf) > kubeSecretLimit {
				return errors.New("egress: a response to a request with values put back is too large to sweep whole")
			}
			fits = true
		}
		if !fits && kube {
			// Past the text buffer, a Kubernetes API host's body is read
			// whole, up to
			// kubeSecretLimit, before any of it goes out: a Secret can name
			// itself after its data (a last applied configuration, a YAML
			// list's kind last), so only the whole body tells.
			more, err := io.ReadAll(io.LimitReader(r, int64(kubeSecretLimit-len(buf))+1))
			if err != nil {
				return err
			}
			buf = append(buf, more...)
			switch {
			case kubeIndicated(buf, yaml) && len(buf) > kubeSecretLimit:
				return errors.New("egress: Kubernetes Secrets too large to redact by their structure")
			case kubeIndicated(buf, yaml):
				fits = true // redacted whole, by structure
			}
		}
		// On every host, not only Kubernetes API hosts: stricter than main,
		// which passes a YAML Secret through default redaction, and kept
		// so on purpose, as YAML isn't redacted by structure here.
		if fits && yaml && kubeIndicated(buf, true) {
			return errKubeSecretYAML
		}
		if fits {
			if buf, err = h.redactKubeSecrets(buf, kube, o); err != nil {
				return err
			}
			res, err := e.cfg.Engine.Redact(string(buf), detect.ProfileDefault, o)
			if err != nil {
				return err
			}
			_, err = io.WriteString(w, h.scrubResolved(res.Text))
			return err
		}
	}
	s := e.cfg.Engine.NewTextStream(detect.ProfileDefault, o)
	flusher, _ := w.(http.Flusher)
	emit := func(t string) error {
		if t == "" {
			return nil
		}
		if _, err := io.WriteString(w, h.scrubResolved(t)); err != nil {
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
		if !kube {
			return false // as on main: other hosts' streams go through
		}
		seen = append(seen, b...)
		hit := kubeIndicated(seen, yaml)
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

// kubeSecretLimit bounds a text body over the text buffer, read whole
// before any of it goes out, so a Secret anywhere in it is found first;
// one that holds a Secret is redacted whole, by its structure. Past it,
// the rest streams, cut off where a Secret shows.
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

// kubeAPI reports whether the destination is a Kubernetes API server.
func (h *handler) kubeAPI() bool { return h.e.cfg.KubeAPI != nil && h.e.cfg.KubeAPI(h.d.Host) }

// kubeStream reports whether a response is a Kubernetes watch, which never
// ends (kubectl get -w, rollout status, wait): from the API server's paths
// only, JSON marked stream=watch or JSON to a watch request.
func kubeStream(contentType string, req *http.Request) bool {
	if req == nil || (!strings.HasPrefix(req.URL.Path, "/api/") && !strings.HasPrefix(req.URL.Path, "/apis/")) {
		return false
	}
	mt, params, err := mime.ParseMediaType(contentType)
	if err != nil || (mt != "application/json" && !strings.HasSuffix(mt, "+json")) {
		return false
	}
	v := req.URL.Query().Get("watch")
	return params["stream"] == "watch" || v == "1" || v == "true"
}

// relayLines redacts a watch's events as each comes, one per line, the way
// a whole JSON body is redacted: its keys as context and a Secret by its
// structure. Each line must be a whole JSON value: a body whose first line
// isn't goes to relayText whole, and a later line that isn't cuts the
// watch off, so no line of a document goes out alone.
func (h *handler) relayLines(w http.ResponseWriter, r *bufio.Reader, o store.Origin, contentType string) error {
	e := h.e
	flusher, _ := w.(http.Flusher)
	if flusher != nil {
		flusher.Flush()
	}
	var pending []byte
	first := true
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
		if first && rerr == nil && len(bytes.TrimSpace(pending)) == 0 {
			continue // leading blank lines wait for the first line that says something
		}
		if len(pending) > 0 {
			line := bytes.TrimSuffix(pending, []byte("\n"))
			if t := bytes.TrimSpace(line); len(t) > 0 && !json.Valid(t) {
				// Not a watch event: a pretty document answering a watch
				// query is read and redacted whole; a watch whose later
				// line isn't a whole event is cut off there.
				if first {
					return h.relayText(w, io.MultiReader(bytes.NewReader(pending), r), o, contentType)
				}
				return errors.New("egress: a watch line that isn't a whole JSON event")
			}
			first = false
			text, err := h.redactKubeSecrets(line, true, o)
			if err != nil {
				return err
			}
			res, err := e.cfg.Engine.Redact(string(text), detect.ProfileDefault, o)
			if err != nil {
				return err
			}
			out := res.Text
			if len(line) < len(pending) {
				out += "\n"
			}
			if _, err := io.WriteString(w, h.scrubResolved(out)); err != nil {
				return err
			}
			if flusher != nil {
				flusher.Flush()
			}
			pending = pending[:0]
			// A watch can last for hours: what it taught the store is kept.
			if time.Since(flushed) > 5*time.Second && e.cfg.Store != nil {
				if err := e.cfg.Store.Flush(); err != nil {
					e.cfg.Log.Error("marker store flush failed", "err", err)
				}
				flushed = time.Now()
			}
		}
		if rerr == io.EOF {
			return nil
		}
	}
}
