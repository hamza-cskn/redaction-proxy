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
	o := store.Origin{Source: store.SourceResponse, Ref: h.d.Host, Chosen: h.kubeAPI() && kubeLog(resp.Request)}
	br := bufio.NewReaderSize(resp.Body, 4096)
	ct := resp.Header.Get("Content-Type")
	lines := h.kubeAPI() && kubeStream(ct, resp.Request) && len(h.resolved) == 0
	follow := h.kubeAPI() && kubeLogFollow(ct, resp.Request) && len(h.resolved) == 0
	var head []byte
	empty := false
	if !lines && !follow && !eventsType(ct) {
		// A stream that never ends may never fill the peek.
		var end error
		head, end = br.Peek(512)
		empty = len(head) == 0 && end == io.EOF // no other end: a body that broke off
	}
	if enc := resp.Header.Get("Content-Encoding"); enc != "" && !strings.EqualFold(enc, "identity") && !empty {
		h.refuse(w, http.StatusBadGateway, "response encoding can't be scanned")
		return
	}
	// In strict mode a body that can't be redacted stays out, unless it is a file that
	// everybody gets; held is why it isn't.
	held := ""
	if e.cfg.Strict && !empty && !follow && !lines && !isText(ct, head) && !h.publicFiles() && !e.cfg.Policy.Uninspected(h.d.Host) {
		if held = h.publicFile(resp); held == "" {
			resp.Header.Del("Set-Cookie") // with it, the client's next request would have a login
		}
	}
	if !h.relayHeader(w, resp.Header, "", o) {
		return
	}
	var err error
	switch {
	case follow:
		// A followed log never ends: its lines go out as they come.
		w.Header().Del("Content-Length")
		w.WriteHeader(resp.StatusCode)
		err = h.relayFollow(w, br, o)
	case lines:
		// Its headers go out at once, its lines as they come.
		w.Header().Del("Content-Length")
		w.WriteHeader(resp.StatusCode)
		err = h.relayLines(w, br, o, ct)
	case empty:
		// Nothing in it could be a secret, whatever its type says: 204, 304, a
		// redirect without a page, the answer to a HEAD.
		if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusNotModified {
			setLength(w, resp)
		}
		w.WriteHeader(resp.StatusCode)
	case h.clone(resp, ct):
		setLength(w, resp)
		w.WriteHeader(resp.StatusCode)
		_, err = io.Copy(w, br)
	case h.published(resp):
		setLength(w, resp)
		w.WriteHeader(resp.StatusCode)
		err = h.relayPublished(w, br)
	case isText(ct, head) && h.publicRegistry():
		// A public registry's metadata (an npm packument of 20 MB, a PyPI
		// index) is public: the detectors find maintainers' e-mails and
		// look-alikes there, thousands per install, and take seconds a
		// document. Known values are still masked: an author's e-mail a
		// workspace file holds too (composer.lock), and the user's own.
		w.Header().Del("Content-Length") // masking may change the length
		if resp.Request != nil && resp.Request.Method == http.MethodHead {
			setLength(w, resp)
		}
		w.WriteHeader(resp.StatusCode)
		err = h.relayKnown(w, br)
	case isText(ct, head):
		w.Header().Del("Content-Length") // redacting may change the length
		if resp.Request != nil && resp.Request.Method == http.MethodHead {
			setLength(w, resp) // no body to redact: the length is what the header says
		}
		w.WriteHeader(resp.StatusCode)
		err = h.relayText(w, br, o, ct)
	case len(h.resolved) > 0:
		// Values just put back could come back in it unseen.
		h.refuse(w, http.StatusBadGateway, "a binary response to a request with values put back can't be checked")
		return
	case held != "":
		// Binary and archives can't be redacted: what they hold that the
		// dictionary doesn't know would reach the sandbox in clear.
		if e.cfg.HeldBack != nil {
			e.cfg.HeldBack(h.d)
		}
		h.refuse(w, http.StatusBadGateway, "a binary or archive response can't be redacted. One that everybody gets comes in, but "+held+
			". The user lets the host's files in by listing it under \"registries\" in the policy file")
		return
	case isArchive(ct, head) && !h.publicFiles():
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

// relayHeader redacts the header (or, with prefix http.TrailerPrefix, the
// trailer) of a response into w's. It reports false, the response refused,
// when a value can't be scanned.
func (h *handler) relayHeader(w http.ResponseWriter, hdr http.Header, prefix string, o store.Origin) bool {
	for k, vs := range hdr {
		if isHop(k) || k == "Content-Length" {
			continue
		}
		for _, v := range vs {
			rv, err := h.redactHeader(k, v, o)
			if err != nil {
				if prefix == "" {
					h.refuse(w, http.StatusBadGateway, "response could not be scanned")
				}
				return false
			}
			w.Header().Add(prefix+k, h.scrubResolved(rv))
		}
	}
	return true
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
	eng := h.engine()
	if h.publicRegistry() {
		// A public registry's headers are no secrets of the user's: its
		// CDN's cookie (Cloudflare's __cf_bm on every npm answer), an ETag
		// and a digest on every rubygems answer. Taken for secrets, each
		// was one more value in the store, and every new value rebuilds
		// the known-value matcher and re-scrubs the projection. Known
		// values are masked, as in the body.
		masked, _ := eng.MaskKnown(v)
		return masked, nil
	}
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

// publicRegistry: the host serves public packages (the policy's registries)
// and the request had no value put back.
func (h *handler) publicRegistry() bool { return len(h.resolved) == 0 && h.publicFiles() }

// publicFiles: what the host answers is public, a package of a registry's or
// a download that GitHub gives to everybody.
func (h *handler) publicFiles() bool {
	return h.github || h.e.cfg.Policy != nil && h.e.cfg.Policy.Registry(h.d.Host)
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
		mt == "application/x-ndjson", mt == "application/graphql-response+json",
		strings.HasPrefix(mt, "application/x-amz-json-"): // AWS's JSON protocols, 1.0 and 1.1
		return true
	case mt == "" || mt == "application/octet-stream":
		return len(head) > 0 && utf8.Valid(trimPartialRune(head)) && !strings.ContainsRune(string(head), 0)
	}
	return false
}

// eventsType reports whether a body's type says it is a stream of events.
func eventsType(contentType string) bool { return strings.HasPrefix(contentType, "text/event-stream") }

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

// redactWhole redacts a text body, or a part of one that says something by itself.
func (h *handler) redactWhole(text string, o store.Origin) (string, error) {
	body, err := h.redactKubeSecrets([]byte(text), h.kubeAPI(), o)
	if err != nil {
		return "", err
	}
	// Base64 that holds text (a kubeconfig in an answer) stays base64,
	// redacted inside, so the client still decodes it.
	res, err := h.engine().RedactEncoded(string(body), detect.ProfileDefault, o)
	if err != nil {
		return "", err
	}
	h.learnKeyPairs(string(body))
	return res.Text, nil
}

// relayText redacts a text body: as a whole when it fits the buffer, so
// JSON keys give context (D-59), otherwise as a stream.
func (h *handler) relayText(w http.ResponseWriter, r io.Reader, o store.Origin, contentType string) error {
	e := h.e
	// A response the sweep looks for values in (h.resolved) isn't
	// streamed, event streams included: it is read whole, up to
	// kubeSecretLimit, and swept whole; past the limit it is cut off.
	sweep := len(h.resolved) > 0
	streaming := eventsType(contentType) && !sweep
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
			text, err := h.redactWhole(string(buf), o)
			if err != nil {
				return err
			}
			_, err = io.WriteString(w, h.scrubResolved(text))
			return err
		}
	}
	flusher, _ := w.(http.Flusher)
	var s interface {
		Write(text string) (string, error)
		Lines(text string) (string, error) // Write, for a text that comes slowly
		Close() (string, error)
	} = h.engine().NewTextStream(detect.ProfileDefault, o)
	switch t := bytes.TrimLeft(buf, " \t\r\n\ufeff"); {
	case len(t) > 0 && (t[0] == '{' || t[0] == '['):
		s = newJSONStream(h, o)
	case streaming:
		s = newEventStream(h, o)
		if flusher != nil {
			flusher.Flush() // the first event may come much later
		}
	}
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
	secret := func(b string) bool {
		if !kube {
			return false // as on main: other hosts' streams go through
		}
		seen = append(seen, b...)
		hit := kubeIndicated(seen, yaml)
		seen = append([]byte(nil), seen[max(0, len(seen)-128):]...)
		return hit
	}
	// add adds a text to the stream and passes on what goes on with it.
	add := func(with func(string) (string, error), text string) error {
		for {
			t, err := with(text)
			if err := errors.Join(emit(t), err); err != nil || t == "" {
				return err
			}
			text = "" // more of what has come may go on
		}
	}
	parts, stop := partsOf(io.MultiReader(bytes.NewReader(buf), r))
	defer stop()
	pause := time.NewTimer(textIdle)
	defer pause.Stop()
	for {
		var err error
		select {
		case p, ok := <-parts:
			switch {
			case !ok:
				t, err := s.Close()
				return errors.Join(emit(t), err)
			case p.err != nil:
				return p.err
			case secret(p.text):
				return errKubeSecretStream
			}
			err = add(s.Write, p.text)
			pause.Reset(textIdle)
		case <-pause.C:
			err = add(s.Lines, "")
		}
		if err != nil {
			return err
		}
	}
}

// textIdle is how long a long text pauses before the lines that have come go on:
// a download has come to its end by then, or waits for the network.
const textIdle = 250 * time.Millisecond

// bodyPart is a part of a body as it came, or what ended it too early.
type bodyPart struct {
	text string
	err  error
}

// partsOf reads r on its own, so that a pause in it shows, up to its end or until
// stop is called.
func partsOf(r io.Reader) (_ <-chan bodyPart, stop func()) {
	parts, done := make(chan bodyPart), make(chan struct{})
	send := func(p bodyPart) bool {
		select {
		case parts <- p:
			return true
		case <-done:
			return false
		}
	}
	go func() {
		defer close(parts)
		b := make([]byte, 32<<10)
		for {
			n, err := r.Read(b)
			if n > 0 && !send(bodyPart{text: string(b[:n])}) || err == io.EOF {
				return
			}
			if err != nil {
				send(bodyPart{err: err})
				return
			}
		}
	}()
	return parts, func() { close(done) }
}

// kubeSecretLimit bounds a text body over the text buffer, read whole
// before any of it goes out, so a Secret anywhere in it is found first;
// one that holds a Secret is redacted whole, by its structure. Past it,
// the rest streams, cut off where a Secret shows.
const kubeSecretLimit = 64 << 20

var errKubeSecretStream = errors.New("egress: a Kubernetes Secret in a streamed body")

var errKnownValue = errors.New("egress: known value in response")

// registryTextLimit is the most of a registry's text masked whole; the rest
// of a larger one goes through the known-value scan, which refuses it on a
// hit.
const registryTextLimit = 64 << 20

// published reports whether resp is a published file, as anyone gets it: from
// a host that serves only those, to a request that says no more than which.
//
// It goes on as it is. pip, go and Bundler check its hash (.metadata, go.sum,
// Repr-Digest), so a value masked in it or a cut stops the install, and tells the
// sandbox which piece of a public text is the user's secret. The file itself
// says nothing about the user.
func (h *handler) published(resp *http.Response) bool {
	r := resp.Request
	return h.publicRegistry() && h.e.cfg.Policy.PublishedFiles(h.d.Host) && r != nil &&
		(r.Method == http.MethodGet || r.Method == http.MethodHead) && r.URL.RawQuery == "" &&
		r.Header.Get("Authorization") == "" && r.Header.Get("Cookie") == "" &&
		(resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusPartialContent)
}

// relayPublished passes a published file on. A known value in it is logged:
// the user may not know that it is public.
func (h *handler) relayPublished(w http.ResponseWriter, r io.Reader) error {
	_, err := io.Copy(w, io.TeeReader(r, &knownLog{h: h, s: h.e.cfg.Engine.NewKnownScanner()}))
	return err
}

// knownLog logs the first known value in what is written to it.
type knownLog struct {
	h     *handler
	s     *detect.KnownScanner
	found bool
}

func (k *knownLog) Write(p []byte) (int, error) {
	if k.found {
		return len(p), nil
	}
	if hit := k.s.Write(p); hit != nil {
		k.found = true
		k.h.e.cfg.Log.Warn("known value in a published file, passed on", "type", string(hit.Type), "marker_id", hit.ID,
			"host_sha256", hashed(k.h.d.Host))
	}
	return len(p), nil
}

// relayKnown passes a public registry's text on with the known values in it
// masked, and nothing else redacted.
func (h *handler) relayKnown(w http.ResponseWriter, r io.Reader) error {
	b, err := io.ReadAll(io.LimitReader(r, registryTextLimit+1))
	if err != nil {
		return err
	}
	if len(b) > registryTextLimit {
		return h.relayBinary(w, io.MultiReader(bytes.NewReader(b), r))
	}
	text, _ := h.engine().MaskKnown(string(b))
	_, err = io.WriteString(w, text)
	return err
}

// relayBinary passes a binary body on byte for byte, holding back what could
// be the start of a known value; a known value cuts the response off.
func (h *handler) relayBinary(w http.ResponseWriter, r io.Reader) error {
	s := h.engine().NewKnownScanner()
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
			if hit := s.End(); hit != nil {
				h.e.cfg.Log.Warn("known value in response", "type", string(hit.Type), "marker_id", hit.ID,
					"host_sha256", hashed(h.d.Host))
				return errKnownValue
			}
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
			res, err := h.engine().RedactEncoded(string(text), detect.ProfileDefault, o)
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

// kubeLog reports whether req asks the API server for a pod's log.
func kubeLog(req *http.Request) bool {
	return req != nil && strings.HasPrefix(req.URL.Path, "/api/") && strings.HasSuffix(req.URL.Path, "/log")
}

// kubeLogFollow reports whether a response is a pod's log being followed
// (kubectl logs -f), which never ends: text from the log path of the API
// server, asked for with follow.
func kubeLogFollow(contentType string, req *http.Request) bool {
	if !kubeLog(req) {
		return false
	}
	if mt, _, _ := mime.ParseMediaType(contentType); mt != "text/plain" {
		return false
	}
	v := req.URL.Query().Get("follow")
	return v == "1" || v == "true"
}

// relayFollow redacts a followed log as its lines come.
func (h *handler) relayFollow(w http.ResponseWriter, r io.Reader, o store.Origin) error {
	flusher, _ := w.(http.Flusher)
	if flusher != nil {
		flusher.Flush()
	}
	s := &lineStream{h: h, o: o, kube: true}
	emit := func(t string, err error) error {
		if err != nil || t == "" {
			return err
		}
		if _, err := io.WriteString(w, t); err != nil {
			return err
		}
		if flusher != nil {
			flusher.Flush()
		}
		return nil
	}
	chunk := make([]byte, 32<<10)
	for {
		n, rerr := r.Read(chunk)
		if n > 0 {
			if err := emit(s.write(chunk[:n])); err != nil {
				return err
			}
		}
		if rerr == io.EOF {
			return emit(s.flush())
		}
		if rerr != nil {
			return rerr
		}
	}
}

// lineStream redacts text that comes in pieces and must go on while it
// still comes, such as a followed log or a command's output: whole lines
// go on at once, each redacted with the lines before it as context, and a
// private key block waits for its end. It is not safe for concurrent use.
type lineStream struct {
	h    *handler
	o    store.Origin
	kube bool // a Secret printed in the text is redacted by its structure
	text *detect.TextStream
}

func (s *lineStream) stream() *detect.TextStream {
	if s.text == nil {
		s.text = s.h.engine().NewTextStream(detect.ProfileDefault, s.o)
		if s.kube {
			s.text.Before = func(text string) (string, error) {
				b, err := s.h.redactKubeInText([]byte(text), s.o)
				return string(b), err
			}
		}
	}
	return s.text.By(s.h.engine())
}

// write adds b and returns the redacted lines that can be passed on now.
func (s *lineStream) write(b []byte) (string, error) { return s.stream().Lines(string(b)) }

// words returns the redacted words of a line that hasn't ended.
func (s *lineStream) words() (string, error) { return s.stream().Words() }

// flush returns the redacted rest of the text: a line that hasn't ended.
func (s *lineStream) flush() (string, error) { return s.stream().Close() }
