package egress

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"redactproxy/internal/detect"
	"redactproxy/internal/store"
)

// WebSocket connections. The handshake is a request like any other: checked,
// its markers put back by the rules, its answer's headers redacted. After
// it, each message is handled whole. Text is redacted toward the sandbox
// and known values in it masked on the way out. Binary can't be redacted:
// it passes, scanned for known values, only to and from a host the policy
// lets go uninspected (kubectl port-forward). The exception is Kubernetes'
// channel protocol (kubectl exec, attach), whose binary messages carry a
// command's input and output: the output is redacted as text, the input
// checked for known values. kubectl cp is exec of tar: its archive can't
// be redacted as text, so it goes only to uninspected hosts, the text
// files in a downloaded archive redacted.

// wsIdle is how long a command's output waits for a line to end before the
// words of it that have come go on (a prompt).
const wsIdle = 50 * time.Millisecond

// isWebSocket reports whether r asks to switch to WebSocket.
func isWebSocket(r *http.Request) bool {
	return r.Method == http.MethodGet && r.ProtoMajor == 1 && strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
}

// kubeChannels reports whether one of the subprotocols in the header lines
// is Kubernetes' channel protocol in binary messages (v5.channel.k8s.io
// and those before it).
func kubeChannels(lines ...string) bool {
	for _, l := range lines {
		for _, p := range strings.Split(l, ",") {
			p = strings.TrimSpace(p)
			if strings.HasSuffix(p, "channel.k8s.io") && !strings.HasPrefix(p, "base64.") {
				return true
			}
		}
	}
	return false
}

// execOfTar reports whether r asks to run tar in a pod, as kubectl cp does.
func execOfTar(r *http.Request) bool {
	cmd := r.URL.Query()["command"]
	return strings.HasSuffix(r.URL.Path, "/exec") && len(cmd) > 0 && cmd[0] == "tar"
}

// unredactable is why a request to switch protocols is refused before it
// is sent: its stream couldn't be redacted and the policy doesn't let the
// host go uninspected. "" when it isn't. kubectl, refused a WebSocket,
// asks again for SPDY: both get the same answer.
func (h *handler) unredactable(r *http.Request) string {
	switch {
	case h.e.cfg.Policy.Uninspected(h.d.Host):
	case execOfTar(r):
		return "files copied through tar (kubectl cp) can't be redacted: they go only to hosts the policy lists as uninspected"
	case strings.HasPrefix(r.URL.Path, "/api/") && strings.HasSuffix(r.URL.Path, "/portforward"):
		return "a forwarded port can't be redacted: it goes only to hosts the policy lists as uninspected"
	}
	return ""
}

// upgrade serves a WebSocket handshake and, once the upstream accepts it,
// the connection.
func (h *handler) upgrade(w http.ResponseWriter, r *http.Request) {
	e, d := h.e, h.d
	uninspected := e.cfg.Policy.Uninspected(d.Host)
	if reason := h.unredactable(r); reason != "" {
		h.refuse(w, http.StatusBadGateway, reason)
		return
	}
	cmd := r.URL.Query()["command"]
	archive := execOfTar(r)
	out := r.Clone(r.Context())
	out.RequestURI = ""
	out.Body, out.ContentLength = nil, 0
	out.Trailer, out.TransferEncoding = nil, nil
	for _, k := range hopHeaders {
		out.Header.Del(k)
	}
	// No extension: a compressed message couldn't be read.
	out.Header.Del("Sec-Websocket-Extensions")
	if _, blk := h.prepare(out, nil); blk != nil {
		h.reject(w, blk)
		return
	}
	out.Header.Set("Connection", "Upgrade")
	out.Header.Set("Upgrade", "websocket")
	out.URL.Scheme = h.scheme
	out.URL.Host = net.JoinHostPort(d.Host, strconv.Itoa(int(d.Port)))
	out.Host = out.URL.Host
	if (h.scheme == "https" && d.Port == 443) || (h.scheme == "http" && d.Port == 80) {
		out.Host = d.Host
	}

	// The upstream side is a connection of its own, in HTTP/1.1.
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	var up net.Conn
	var err error
	if h.scheme == "https" {
		up, err = e.dialTLS(ctx, d, h.standin, "http/1.1")
	} else {
		up, err = e.cfg.Dial(ctx, d)
	}
	if err != nil {
		h.unreached(w, err)
		return
	}
	defer up.Close()
	up.SetDeadline(time.Now().Add(30 * time.Second))
	ubr := bufio.NewReader(up)
	var resp *http.Response
	if err = out.Write(up); err == nil {
		resp, err = http.ReadResponse(ubr, out)
	}
	if err != nil {
		h.unreached(w, err)
		return
	}
	up.SetDeadline(time.Time{})
	if resp.StatusCode != http.StatusSwitchingProtocols {
		// Refused upstream: an answer like any other.
		defer resp.Body.Close()
		h.relay(w, resp)
		return
	}
	if !strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") || resp.Header.Get("Sec-Websocket-Extensions") != "" {
		h.refuse(w, http.StatusBadGateway, "the upstream switched to a protocol that can't be read")
		return
	}
	o := store.Origin{Source: store.SourceResponse, Ref: d.Host}
	hdr := http.Header{}
	for k, vs := range resp.Header {
		if isHop(k) {
			continue
		}
		for _, v := range vs {
			rv, err := h.redactHeader(k, v, o)
			if err != nil {
				h.refuse(w, http.StatusBadGateway, "response could not be scanned")
				return
			}
			hdr.Add(k, rv)
		}
	}
	hdr.Set("Connection", "Upgrade")
	hdr.Set("Upgrade", "websocket")
	client, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		h.refuse(w, http.StatusInternalServerError, "the connection can't be switched")
		return
	}
	defer h.release()
	defer client.Close()
	var b bytes.Buffer
	b.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
	hdr.Write(&b)
	b.WriteString("\r\n")
	if _, err := client.Write(b.Bytes()); err != nil {
		return
	}
	o.Chosen = kubeChannels(resp.Header.Get("Sec-Websocket-Protocol"))
	s := &wsSession{h: h, o: o, client: client, up: up, binary: uninspected,
		channels: o.Chosen, text: h.engine().NewTextStream(detect.ProfileDefault, o),
		outs: map[byte]*chanOut{}, ins: map[byte]*detect.KnownScanner{}}
	s.archive = s.channels && archive && len(cmd) > 1 && strings.HasPrefix(cmd[1], "c")
	s.run(&wsReader{r: brw.Reader, limit: e.cfg.BufferLimit}, &wsReader{r: ubr, limit: e.cfg.BufferLimit})
	if e.cfg.Store != nil {
		if err := e.cfg.Store.Flush(); err != nil {
			e.cfg.Log.Error("marker store flush failed", "err", err)
		}
	}
}

// wsSession is one WebSocket connection being relayed.
type wsSession struct {
	h          *handler
	o          store.Origin
	client, up net.Conn
	cmu, umu   sync.Mutex // one writer at a time on each side
	binary     bool       // the host goes uninspected: binary messages pass, scanned
	channels   bool       // Kubernetes' channel protocol
	archive    bool       // channel 1 carries a tar archive (kubectl cp from a pod)
	outs       map[byte]*chanOut
	ins        map[byte]*detect.KnownScanner // per channel toward the upstream; 0 without channels
	inScan     *detect.KnownScanner          // binary messages from the upstream
	text       *detect.TextStream            // text messages from it, but for JSON
	tarIn      *io.PipeWriter
	tarDone    chan error
	cutOnce    sync.Once
}

// Close codes (RFC 6455 §7.4.1).
const (
	wsUnsupported = 1003
	wsPolicy      = 1008
)

func (s *wsSession) toClient(op byte, p []byte) error {
	s.cmu.Lock()
	defer s.cmu.Unlock()
	return wsWrite(s.client, op, p, false)
}

func (s *wsSession) toUp(op byte, p []byte) error {
	s.umu.Lock()
	defer s.umu.Unlock()
	return wsWrite(s.up, op, p, true)
}

// cut ends the connection on both sides with a reason the agent can read;
// the reason names a rule, never a value.
func (s *wsSession) cut(code uint16, reason string) {
	s.cutOnce.Do(func() {
		s.h.e.cfg.Log.Warn("connection cut off", "reason", reason, "host_sha256", hashed(s.h.d.Host))
		p := append(binary.BigEndian.AppendUint16(nil, code), "redaction proxy: "+reason...)
		s.toClient(wsClose, p[:min(len(p), 125)])
		s.toUp(wsClose, p[:2])
		s.client.Close()
		s.up.Close()
	})
}

// run relays messages both ways until a side ends.
func (s *wsSession) run(fromClient, fromUp *wsReader) {
	done := make(chan bool, 1)
	go func() {
		closed := s.outward(fromClient)
		if closed {
			// The upstream answers a close with its own, soon.
			s.up.SetReadDeadline(time.Now().Add(10 * time.Second))
		}
		done <- closed
	}()
	s.inward(fromUp)
	// The upstream is done: so is the client. A client that closed first
	// was waiting for the upstream's answer, which has gone on now.
	s.client.Close()
	s.up.Close()
	<-done
}

// outward relays the client's messages. It reports whether the client
// closed in order.
func (s *wsSession) outward(r *wsReader) bool {
	e := s.h.e
	for {
		op, p, err := r.next()
		if err != nil {
			if errors.Is(err, errWSLarge) || errors.Is(err, errWSFrame) {
				s.cut(wsPolicy, "a message that can't be read")
			}
			s.up.Close() // the client is gone: nothing more for the upstream
			return false
		}
		switch op {
		case wsPing, wsPong:
			err = s.toUp(op, p)
		case wsClose:
			if len(p) > 2 {
				reason, _ := e.cfg.Engine.MaskKnown(string(p[2:]))
				p = append(p[:2:2], reason...)
			}
			s.toUp(wsClose, p[:min(len(p), 125)])
			return true
		case wsText:
			text, hits := e.cfg.Engine.MaskSent(string(p))
			for i := range hits {
				s.h.knownOut(&hits[i], hits[i].Sent())
			}
			err = s.toUp(wsText, []byte(text))
		case wsBinary:
			var ch byte // the channel whose stream this message continues
			data := p
			switch {
			case s.channels && len(p) > 0:
				ch, data = p[0], p[1:]
			case s.channels:
			case !s.binary:
				s.cut(wsUnsupported, "binary messages can't be redacted: they pass only to hosts the policy lists as uninspected")
				return false
			}
			sc := s.ins[ch]
			if sc == nil {
				sc = e.cfg.Engine.NewSentScanner()
				s.ins[ch] = sc
			}
			if hit := sc.Write(data); hit != nil {
				s.h.knownOut(hit, "the stream was cut off")
				s.cut(wsPolicy, "a known value in what the sandbox sent")
				return false
			}
			err = s.toUp(wsBinary, p)
		}
		if err != nil {
			s.up.Close()
			return false
		}
	}
}

// inward relays the upstream's messages, redacted.
func (s *wsSession) inward(r *wsReader) {
	e := s.h.e
	for {
		op, p, err := r.next()
		if err != nil {
			if errors.Is(err, errWSLarge) || errors.Is(err, errWSFrame) {
				s.cut(wsPolicy, "a message that can't be read")
			} else if s.finish() != nil {
				s.cut(wsPolicy, "output that can't be redacted")
			}
			return
		}
		switch op {
		case wsPing, wsPong:
			err = s.toClient(op, p)
		case wsClose:
			if err = s.finish(); err == nil && len(p) > 2 {
				var res detect.Result
				res, err = s.h.engine().Redact(string(p[2:]), detect.ProfileDefault, s.o)
				p = append(p[:2:2], res.Text...)
			}
			if err == nil {
				s.toClient(wsClose, p[:min(len(p), 125)])
				return
			}
		case wsText:
			var text string
			if text, err = s.redact(p); err == nil {
				err = s.toClient(wsText, []byte(text))
			}
		case wsBinary:
			switch {
			case s.channels:
				err = s.channel(p)
			case !s.binary:
				s.cut(wsUnsupported, "binary messages can't be redacted: they pass only from hosts the policy lists as uninspected")
				return
			default:
				if s.inScan == nil {
					s.inScan = e.cfg.Engine.NewKnownScanner()
				}
				if hit := s.inScan.Write(p); hit != nil {
					e.cfg.Log.Warn("known value in response", "type", string(hit.Type), "marker_id", hit.ID, "host_sha256", hashed(s.h.d.Host))
					err = errKnownValue
				} else {
					err = s.toClient(wsBinary, p)
				}
			}
		}
		if err != nil {
			reason := "a message that can't be redacted"
			if errors.Is(err, errKnownValue) {
				reason = "a message holds a value the sandbox must not receive"
			}
			s.cut(wsPolicy, reason)
			return
		}
	}
}

// redact redacts a text message whole, as a text response is. One that is no JSON
// can be a line of a log: it is read below the ones before it.
func (s *wsSession) redact(p []byte) (string, error) {
	buf, err := s.h.redactKubeSecrets(p, s.h.kubeAPI(), s.o)
	if err != nil {
		return "", err
	}
	if !detect.JSONDocument(string(buf)) {
		return s.text.By(s.h.engine()).Message(string(buf))
	}
	res, err := s.h.engine().Redact(string(buf), detect.ProfileDefault, s.o)
	return res.Text, err
}

// Kubernetes' channels: a message's first byte says which.
const (
	chanStdout = 1
	chanStderr = 2
	chanError  = 3
	chanClose  = 255 // v5: the channel named in the payload has ended
)

var errChannel = errors.New("egress: a channel the proxy doesn't know")

// channel relays one message of Kubernetes' channel protocol from the
// upstream: a command's output redacted as the text stream it is, its
// final status as text, an archive (kubectl cp) entry by entry.
func (s *wsSession) channel(p []byte) error {
	if len(p) == 0 {
		return s.toClient(wsBinary, p)
	}
	ch, data := p[0], p[1:]
	switch {
	case ch == chanStdout && s.archive:
		if s.tarIn == nil {
			pr, pw := io.Pipe()
			s.tarIn, s.tarDone = pw, make(chan error, 1)
			go func() {
				err := s.h.redactTar(&chanWriter{s: s, ch: ch}, pr, s.o)
				pr.CloseWithError(err)
				s.tarDone <- err
			}()
		}
		if _, err := s.tarIn.Write(data); err != nil {
			return err
		}
		return nil
	case ch == chanStdout, ch == chanStderr:
		c := s.outs[ch]
		if c == nil {
			c = &chanOut{s: s, ch: ch, ls: &lineStream{h: s.h, o: s.o, kube: s.h.kubeAPI()}}
			s.outs[ch] = c
		}
		return c.write(data)
	case ch == chanError:
		// The command is done: what is held of its output goes first.
		if err := s.finish(); err != nil {
			return err
		}
		res, err := s.h.engine().Redact(string(data), detect.ProfileDefault, s.o)
		if err != nil {
			return err
		}
		return s.toClient(wsBinary, append([]byte{ch}, res.Text...))
	case ch == chanClose:
		// What is held of the channel's output goes first.
		if len(data) == 1 {
			if err := s.finishChannel(data[0]); err != nil {
				return err
			}
		}
		return s.toClient(wsBinary, p)
	case len(data) == 0:
		return s.toClient(wsBinary, p) // a channel being opened
	}
	return errChannel
}

// finish passes on what is held of a command's output, at its end.
func (s *wsSession) finish() error {
	first := s.finishChannel(chanStdout)
	if err := s.finishChannel(chanStderr); first == nil {
		first = err
	}
	return first
}

func (s *wsSession) finishChannel(ch byte) error {
	if c := s.outs[ch]; c != nil {
		return c.finish()
	}
	if ch == chanStdout && s.tarIn != nil {
		s.tarIn.Close()
		err := <-s.tarDone
		s.tarDone <- err // it may be asked again
		return err
	}
	return nil
}

// chanOut is one output channel of a command (stdout or stderr): text that
// goes on line by line, and a line that hasn't ended once nothing has come
// for a moment, up to its last whole word.
type chanOut struct {
	s   *wsSession
	ch  byte
	mu  sync.Mutex
	ls  *lineStream
	gen int // counts writes: a timer set before the last one does nothing
}

func (c *chanOut) send(t string, err error) error {
	if err != nil || t == "" {
		return err
	}
	return c.s.toClient(wsBinary, append([]byte{c.ch}, t...))
}

func (c *chanOut) write(data []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen++
	if err := c.send(c.ls.write(data)); err != nil {
		return err
	}
	if c.ls.stream().Holds() {
		gen := c.gen
		time.AfterFunc(wsIdle, func() {
			c.mu.Lock()
			defer c.mu.Unlock()
			if c.gen != gen {
				return
			}
			if err := c.send(c.ls.words()); err != nil {
				c.s.cut(wsPolicy, "output that can't be redacted")
			}
		})
	}
	return nil
}

func (c *chanOut) finish() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen++
	return c.send(c.ls.flush())
}

// chanWriter writes a stream to the client as messages on a channel.
type chanWriter struct {
	s  *wsSession
	ch byte
}

func (w *chanWriter) Write(p []byte) (int, error) {
	for off := 0; off < len(p); {
		n := min(len(p)-off, 32<<10)
		if err := w.s.toClient(wsBinary, append([]byte{w.ch}, p[off:off+n]...)); err != nil {
			return off, err
		}
		off += n
	}
	return len(p), nil
}

// redactTarHeader redacts what an archive says of a file besides its content.
// The command that made it chose the names, of the file and of its owner.
func (h *handler) redactTarHeader(hdr *tar.Header, o store.Origin) error {
	for _, name := range []*string{&hdr.Name, &hdr.Linkname, &hdr.Uname, &hdr.Gname} {
		res, err := h.engine().Redact(*name, detect.ProfileDefault, o)
		if err != nil {
			return err
		}
		if res.Text != *name {
			*name, hdr.Format = res.Text, tar.FormatUnknown // a marker is longer than some formats' names
		}
	}
	hdr.PAXRecords, hdr.Xattrs = nil, nil // attributes and comments; the rest is in hdr
	return nil
}

// redactTar copies a tar archive from src to dst entry by entry: a file
// that is text is redacted as text, any other scanned for known values,
// one of which ends the copy in an error.
func (h *handler) redactTar(dst io.Writer, src io.Reader, o store.Origin) error {
	e := h.e
	tr, tw := tar.NewReader(src), tar.NewWriter(dst)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if err := h.redactTarHeader(hdr, o); err != nil {
			return err
		}
		if hdr.Typeflag == tar.TypeReg && hdr.Size <= int64(e.cfg.BufferLimit) {
			body, err := io.ReadAll(tr)
			if err != nil {
				return err
			}
			if utf8.Valid(body) && bytes.IndexByte(body, 0) < 0 {
				res, err := h.engine().Redact(string(body), detect.ProfileDefault, o)
				if err != nil {
					return err
				}
				body = []byte(res.Text)
			} else if hits := h.engine().KnownHits(string(body)); len(hits) > 0 {
				e.cfg.Log.Warn("known value in response", "type", string(hits[0].Type), "marker_id", hits[0].ID,
					"host_sha256", hashed(h.d.Host), "in", "archive")
				return errKnownValue
			}
			hdr.Size = int64(len(body))
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			if _, err := tw.Write(body); err != nil {
				return err
			}
			continue
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		// Too large to hold: it streams through the known-value scan.
		s := h.engine().NewKnownScanner()
		chunk := make([]byte, 32<<10)
		for {
			n, rerr := tr.Read(chunk)
			hit := s.Write(chunk[:n])
			if hit == nil && rerr == io.EOF {
				hit = s.End()
			}
			if hit != nil {
				e.cfg.Log.Warn("known value in response", "type", string(hit.Type), "marker_id", hit.ID,
					"host_sha256", hashed(h.d.Host), "in", "archive")
				return errKnownValue
			}
			if _, err := tw.Write(chunk[:n]); err != nil {
				return err
			}
			if rerr == io.EOF {
				break
			}
			if rerr != nil {
				return rerr
			}
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	_, err := io.Copy(io.Discard, src) // the padding after the archive's end
	return err
}
