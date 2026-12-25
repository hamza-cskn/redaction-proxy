package egress

import (
	"archive/tar"
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/gateway"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// wsPeer is one end of a WebSocket connection in a test.
type wsPeer struct {
	t      *testing.T
	c      net.Conn
	r      *wsReader
	client bool
}

func (p *wsPeer) send(op byte, payload string) {
	p.t.Helper()
	if err := wsWrite(p.c, op, []byte(payload), p.client); err != nil {
		p.t.Errorf("send: %v", err)
	}
}

// read returns the next message; op 0 when the connection ended instead.
func (p *wsPeer) read() (byte, string) {
	p.c.SetReadDeadline(time.Now().Add(20 * time.Second))
	op, b, err := p.r.next()
	if err != nil {
		return 0, err.Error()
	}
	return op, string(b)
}

// stream reads binary messages on channel ch until their data holds until.
func (p *wsPeer) stream(ch byte, until string) string {
	p.t.Helper()
	var got string
	for !strings.Contains(got, until) {
		op, m := p.read()
		if op != wsBinary {
			p.t.Fatalf("got %q so far, then op %d %q", got, op, m)
		}
		if len(m) > 0 && m[0] == ch {
			got += m[1:]
		}
	}
	return got
}

// serveWS is an upstream that accepts WebSocket handshakes, with the first
// subprotocol offered, and hands the connection to fn. Other requests, and
// handshakes to /refused, get a 401 that names a secret.
func (w *world) serveWS(refusal string, fn func(p *wsPeer, r *http.Request)) *upstream {
	return w.serve(true, func(rw http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || r.URL.Path == "/refused" {
			rw.Header().Set("Content-Type", "application/json")
			rw.WriteHeader(401)
			io.WriteString(rw, refusal)
			return
		}
		c, brw, err := http.NewResponseController(rw).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		proto := ""
		if offered := r.Header.Get("Sec-Websocket-Protocol"); offered != "" {
			proto = "Sec-WebSocket-Protocol: " + strings.TrimSpace(strings.Split(offered, ",")[0]) + "\r\n"
		}
		io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: accepted\r\n"+proto+"\r\n")
		fn(&wsPeer{t: w.t, c: c, r: &wsReader{r: brw.Reader, limit: 1 << 20}}, r)
	})
}

// wsDial makes a WebSocket handshake through the proxy, as a client in the
// sandbox does. The peer is nil when the answer isn't 101.
func (w *world) wsDial(host string, up *upstream, path string, hdr map[string]string) (*wsPeer, *http.Response, string) {
	w.t.Helper()
	conn, err := w.dial(w.t.Context(), "tcp", fmt.Sprintf("%s:%d", host, up.port))
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(func() { conn.Close() })
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(w.caPEM)
	tc := tls.Client(conn, &tls.Config{RootCAs: pool, ServerName: host, NextProtos: []string{"http/1.1"}})
	req := "GET " + path + " HTTP/1.1\r\nHost: " + fmt.Sprintf("%s:%d", host, up.port) +
		"\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
		"Sec-WebSocket-Extensions: permessage-deflate\r\n"
	for k, v := range hdr {
		req += k + ": " + v + "\r\n"
	}
	tc.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(tc, req+"\r\n"); err != nil {
		w.t.Fatal(err)
	}
	br := bufio.NewReader(tc)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		w.t.Fatal(err)
	}
	tc.SetDeadline(time.Time{})
	if resp.StatusCode != http.StatusSwitchingProtocols {
		b, _ := io.ReadAll(resp.Body)
		return nil, resp, string(b)
	}
	return &wsPeer{t: w.t, c: tc, r: &wsReader{r: br, limit: 1 << 20}, client: true}, resp, ""
}

var wsPolicyConfig = gateway.PolicyConfig{Allow: []string{"*.test:*"}, Uninspected: []string{"open.test"}}

// The handshake is a request like any other: a marker in its auth header
// goes back to the host it is bound to, and a refusal comes back redacted.
func TestWebSocketHandshake(t *testing.T) {
	w := newWorld(t, wsPolicyConfig, nil)
	secret, other := testkit.GitHub(600), testkit.GitHub(601)
	mk, _ := w.store.Register(secret, marker.Token, store.Origin{Source: store.SourceResponse, Ref: "ws.test"})
	up := w.serveWS(`{"error":"bad token `+other+`"}`, func(p *wsPeer, r *http.Request) {
		p.send(wsText, "hello "+r.Header.Get("Authorization")+" extensions="+r.Header.Get("Sec-Websocket-Extensions"))
		p.read()
	})
	p, resp, _ := w.wsDial("ws.test", up, "/ws", map[string]string{"Authorization": "Bearer " + mk, "Sec-WebSocket-Protocol": "chat"})
	if p == nil || resp.Header.Get("Sec-Websocket-Accept") != "accepted" || resp.Header.Get("Sec-Websocket-Protocol") != "chat" {
		t.Fatalf("handshake: %v", resp)
	}
	op, m := p.read()
	if op != wsText || !strings.HasPrefix(m, "hello Bearer __redacted_") || !strings.HasSuffix(m, "extensions=") {
		t.Errorf("first message: %d %q", op, m)
	}
	testkit.AssertNoLeak(t, m, "message", secret)
	if r, _ := up.last(t); r.Header.Get("Authorization") != "Bearer "+secret {
		t.Errorf("the upstream got authorization %q", r.Header.Get("Authorization"))
	}

	p, resp, body := w.wsDial("ws.test", up, "/refused", nil)
	if p != nil || resp.StatusCode != 401 || !strings.Contains(body, "__redacted_") {
		t.Errorf("refused handshake: %v %q", resp, body)
	}
	testkit.AssertNoLeak(t, body, "refusal", other)

	// A value the sandbox must not hold doesn't leave in a handshake.
	n := up.count()
	if p, resp, _ = w.wsDial("ws.test", up, "/ws?token="+other, nil); p != nil || resp.StatusCode != 403 || up.count() != n {
		t.Errorf("known value in the handshake: %v", resp)
	}
}

// A value put back into a signed token of the handshake is taken out of all that
// answers it, as it is of an ordinary response: also a short one in base64, not
// at its start, which the scan for all known values leaves.
func TestWebSocketTellsNoResolvedValue(t *testing.T) {
	w := strictKubeWorld(t, nil)
	const short = "ZqR7gx"
	coded := base64.StdEncoding.EncodeToString([]byte("xx" + short))
	mk, _ := w.store.Register(short, marker.Token, store.Origin{Source: store.SourceResponse, Ref: "ws.test"})
	w.store.Queue(store.Approval{Host: "ws.test", Position: "body-base64"})
	approve(t, w, "ws.test")
	real, realPEM := rsaPEM(t)
	jwt := rs256(t, mountKey(t, w, "/home/sandbox/app.pem", realPEM, "ws.test"), `{"alg":"RS256","typ":"JWT"}`, `{"iss":"`+mk+`"}`)
	up := w.serve(true, func(rw http.ResponseWriter, r *http.Request) {
		said := "you are " + coded + " here"
		if r.URL.Path == "/plain" {
			rw.Header().Set("X-Said", said)
			io.WriteString(rw, said)
			return
		}
		c, brw, err := http.NewResponseController(rw).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: accepted\r\nSec-WebSocket-Protocol: v5.channel.k8s.io\r\nX-Said: "+said+"\r\n\r\n")
		p := &wsPeer{t: t, c: c, r: &wsReader{r: brw.Reader, limit: 1 << 20}}
		p.send(wsText, said)
		p.send(wsText, `{"said":"`+said+`"}`)
		p.send(wsBinary, "\x01"+said+"\n")
		p.send(wsBinary, "\x03"+said)
		p.send(wsClose, "\x03\xe8"+said)
		p.read()
	})
	auth := map[string]string{"Authorization": "Bearer " + jwt}
	resp, body, err := w.get(endpoint("https", "ws.test", up, "/plain"), auth)
	if err != nil || !strings.Contains(string(body), "you are") {
		t.Fatalf("an ordinary response: %v %q", err, body)
	}
	testkit.AssertNoLeak(t, resp.Header.Get("X-Said")+string(body), "an ordinary response", coded)
	r, _ := up.last(t)
	if ok, _, claims := verified(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), &real.PublicKey); !ok || !strings.Contains(claims, short) {
		t.Fatalf("the upstream got the claims %s", claims)
	}
	auth["Sec-WebSocket-Protocol"] = "v5.channel.k8s.io"
	p, resp, _ := w.wsDial("ws.test", up, "/ws", auth)
	if p == nil {
		t.Fatalf("handshake: %v", resp)
	}
	testkit.AssertNoLeak(t, resp.Header.Get("X-Said"), "the handshake's header", coded)
	for _, what := range []string{"text", "JSON", "a command's output", "its status", "the close"} {
		op, m := p.read()
		if op == 0 || !strings.Contains(m, "you are") {
			t.Errorf("%s: %d %q", what, op, m)
		}
		testkit.AssertNoLeak(t, m, what, coded)
	}
}

// Text messages are redacted toward the sandbox, each whole, and known
// values in them go out as their markers; pings and the close pass.
func TestWebSocketText(t *testing.T) {
	w := newWorld(t, wsPolicyConfig, nil)
	issued, known := testkit.GitHub(610), testkit.GitHub(611)
	mk, _ := w.store.Register(known, marker.Token, store.Origin{Source: store.SourceFile})
	got := make(chan string, 4)
	up := w.serveWS("", func(p *wsPeer, _ *http.Request) {
		// A message in two frames, a ping between them.
		wsWriteFrame(p.c, false, wsText, []byte(`{"token":"`+issued[:20]))
		p.send(wsPing, "beat")
		wsWriteFrame(p.c, true, wsContinuation, []byte(issued[20:]+`","note":"ok"}`))
		for {
			op, m := p.read()
			if op == wsClose {
				p.send(wsClose, m)
				return
			}
			if op == 0 {
				return
			}
			got <- m
		}
	})
	p, _, _ := w.wsDial("ws.test", up, "/ws", nil)
	if op, m := p.read(); op != wsPing || m != "beat" {
		t.Errorf("ping: %d %q", op, m)
	}
	op, m := p.read()
	if op != wsText || !strings.Contains(m, `"note":"ok"`) || testkit.Markers(m) != 1 {
		t.Errorf("message: %d %q", op, m)
	}
	testkit.AssertNoLeak(t, m, "message", issued)
	p.send(wsText, "use "+known+" please")
	if m := <-got; m != "use "+mk+" please" {
		t.Errorf("the upstream got %q", m)
	}
	p.send(wsClose, "\x03\xe8bye")
	if op, m := p.read(); op != wsClose || m != "\x03\xe8bye" {
		t.Errorf("close: %d %q", op, m)
	}
}

// A log over a WebSocket has a line in each message: one is read below the others.
func TestWebSocketTextOfLines(t *testing.T) {
	w := newWorld(t, wsPolicyConfig, nil)
	pw := testkit.Entropy(20, 612)
	lines := []string{`variable "db_password" {`, `  description = "` + strings.Repeat("what the shop needs for it ", 20) + `"`, `  default     = "` + pw + `"`, "}", "the end"}
	up := w.serveWS("", func(p *wsPeer, _ *http.Request) {
		for _, l := range lines {
			p.send(wsText, l)
		}
		p.read()
	})
	p, _, _ := w.wsDial("ws.test", up, "/ws", nil)
	for i, l := range lines {
		op, m := p.read()
		if op != wsText || i != 2 && m != l {
			t.Errorf("message %d: %d %q", i, op, m)
		}
		testkit.AssertNoLeak(t, m, "message", pw)
	}
	p.send(wsClose, "\x03\xe8bye")
}

// wsWriteFrame writes one unmasked frame of a message in several.
func wsWriteFrame(w io.Writer, fin bool, op byte, payload []byte) {
	b := []byte{op, byte(len(payload))}
	if fin {
		b[0] |= 0x80
	}
	w.Write(append(b, payload...))
}

// Binary messages can't be redacted: they pass, scanned for known values,
// only to and from a host the policy lets go uninspected.
func TestWebSocketBinary(t *testing.T) {
	w := newWorld(t, wsPolicyConfig, nil)
	known := testkit.GitHub(620)
	w.store.Register(known, marker.Token, store.Origin{Source: store.SourceFile})
	got := make(chan string, 8)
	up := w.serveWS("", func(p *wsPeer, r *http.Request) {
		if r.URL.Path == "/speaks-first" {
			p.send(wsBinary, "\x00\x01\xff")
		}
		for {
			op, m := p.read()
			if op != wsBinary {
				got <- fmt.Sprintf("op %d", op)
				return
			}
			got <- m
			p.send(wsBinary, m)
		}
	})
	t.Run("refused from the sandbox", func(t *testing.T) {
		p, _, _ := w.wsDial("ws.test", up, "/ws", nil)
		p.send(wsBinary, "\x00\x01\xff")
		if op, m := p.read(); op != wsClose || binary.BigEndian.Uint16([]byte(m)) != wsUnsupported || !strings.Contains(m, "uninspected") {
			t.Errorf("answer: %d %q", op, m)
		}
		if m := <-got; m != "op 8" {
			t.Errorf("the upstream got %q", m)
		}
	})
	t.Run("refused toward the sandbox", func(t *testing.T) {
		p, _, _ := w.wsDial("ws.test", up, "/speaks-first", nil)
		if op, m := p.read(); op != wsClose || !strings.Contains(m, "uninspected") {
			t.Errorf("answer: %d %q", op, m)
		}
		<-got
	})
	t.Run("passes on an uninspected host", func(t *testing.T) {
		p, _, _ := w.wsDial("open.test", up, "/ws", nil)
		p.send(wsBinary, "\x00\x01\xff")
		if op, m := p.read(); op != wsBinary || m != "\x00\x01\xff" || <-got != m {
			t.Errorf("answer: %d %q", op, m)
		}
		// A known value, even split over two messages, cuts it off.
		p.send(wsBinary, "\x00"+known[:10])
		p.read()
		<-got
		p.send(wsBinary, known[10:]+"\x00")
		if op, m := p.read(); op != wsClose || binary.BigEndian.Uint16([]byte(m)) != wsPolicy {
			t.Errorf("answer: %d %q", op, m)
		}
		if m := <-got; strings.Contains(m, known[10:]) {
			t.Errorf("the upstream got the rest of the value: %q", m)
		}
	})
	t.Run("an address's digits in a drawing are none", func(t *testing.T) {
		w.store.Register("5.5.5.5", marker.IP, store.Origin{Source: store.SourceFile})
		p, _, _ := w.wsDial("open.test", up, "/ws", nil)
		for _, m := range []string{"\x00\xff<path d=\"M16 2c.6.2.7.5.5", ".5.5z\"/>"} {
			p.send(wsBinary, m)
			if up := <-got; up != m {
				t.Errorf("the upstream got %q, want %q", up, m)
			}
		}
		// What comes back is cut off: the upstream can have put it together.
		p.read()
		if op, m := p.read(); op != wsClose || strings.Contains(m, "5.5.5.5") {
			t.Errorf("answer: %d %q", op, m)
		}
	})
}

const execPath = "/api/v1/namespaces/default/pods/web/exec?container=c&stdout=true&stderr=true"

var v5 = map[string]string{"Sec-WebSocket-Protocol": "v5.channel.k8s.io, v4.channel.k8s.io"}

// kubectl exec over WebSocket (v5.channel.k8s.io): the command's output is
// redacted as the text stream it is, however it is cut into messages; a
// prompt goes on without waiting for its line to end; input is checked for
// known values; the final status and a resize pass.
func TestKubeExecChannels(t *testing.T) {
	w := strictKubeWorld(t, nil)
	secret, known := testkit.GitHub(630), testkit.GitHub(631)
	w.store.Register(known, marker.Token, store.Origin{Source: store.SourceFile})
	got := make(chan string, 8)
	up := w.serveWS("", func(p *wsPeer, r *http.Request) {
		for ch := range 4 {
			p.send(wsBinary, string(rune(ch))) // each channel is opened
		}
		// A value cut in two by the messages that carry it.
		p.send(wsBinary, "\x01PATH=/bin\nTOKEN="+secret[:15])
		time.Sleep(3 * wsIdle)
		p.send(wsBinary, "\x01"+secret[15:]+"\nHOME=/root\n")
		p.send(wsBinary, "\x02warning: "+secret+"\n")
		p.send(wsBinary, "\x01$ ")
		for {
			op, m := p.read()
			if op != wsBinary {
				return
			}
			got <- m
			if m == "\x00exit\n" {
				p.send(wsBinary, "\x01bye")
				p.send(wsBinary, "\x03"+`{"metadata":{},"status":"Success"}`)
				p.send(wsClose, "\x03\xe8")
				return
			}
		}
	})
	p, resp, body := w.wsDial("k8s.test", up, execPath+"&command=env", v5)
	if p == nil || resp.Header.Get("Sec-Websocket-Protocol") != "v5.channel.k8s.io" {
		t.Fatalf("handshake: %v %s", resp, body)
	}
	out := p.stream(1, "$ ")
	if !strings.HasPrefix(out, "PATH=/bin\nTOKEN=__redacted_") || !strings.HasSuffix(out, "\nHOME=/root\n$ ") {
		t.Errorf("stdout %q", out)
	}
	testkit.AssertNoLeak(t, out, "stdout", secret)
	p.send(wsBinary, "\x04"+`{"Width":80,"Height":24}`)
	if m := <-got; m != "\x04"+`{"Width":80,"Height":24}` {
		t.Errorf("resize: %q", m)
	}
	p.send(wsBinary, "\x00exit\n")
	<-got
	var rest []string
	for {
		op, m := p.read()
		if op != wsBinary {
			if op != wsClose {
				t.Errorf("end: %d %q", op, m)
			}
			break
		}
		rest = append(rest, m)
	}
	if len(rest) != 2 || rest[0] != "\x01bye" || rest[1] != "\x03"+`{"metadata":{},"status":"Success"}` {
		t.Errorf("the end of the command: %q", rest)
	}

	// stderr was redacted too, on its own channel.
	p, _, _ = w.wsDial("k8s.test", up, execPath+"&command=env", v5)
	errOut := p.stream(2, "\n")
	testkit.AssertNoLeak(t, errOut, "stderr", secret)
	if !strings.HasPrefix(errOut, "warning: __redacted_") {
		t.Errorf("stderr %q", errOut)
	}
	// A known value typed into the command cuts the connection off.
	p.send(wsBinary, "\x00echo "+known+"\n")
	for {
		op, m := p.read()
		if op == wsBinary {
			continue
		}
		if op != wsClose || !strings.Contains(m, "known value") {
			t.Errorf("answer: %d %q", op, m)
		}
		break
	}
	select {
	case m := <-got:
		t.Errorf("the upstream got %q", m)
	default:
	}
}

// kubectl cp is exec of tar: an archive can't be redacted as text, so it
// is refused except toward an uninspected host, where a downloaded
// archive's text files are redacted and its other files scanned.
func TestKubeCopy(t *testing.T) {
	policy := gateway.PolicyConfig{Allow: []string{"*.test:*"}, Uninspected: []string{"open.test"}}
	w := newWorld(t, policy, func(c *Config) { c.KubeAPI = func(string) bool { return true } })
	secret, known := testkit.GitHub(640), testkit.GitHub(641)
	mk, _ := w.store.Register(known, marker.Token, store.Origin{Source: store.SourceFile})
	blob := "\x00\x01\x02binary\xff\xfe" + strings.Repeat("\x07", 300)
	var archive bytes.Buffer
	tw := tar.NewWriter(&archive)
	for _, f := range []struct{ name, body string }{{"app/config.yaml", "name: web\ntoken: " + secret + "\n"}, {"app/logo.bin", blob}} {
		tw.WriteHeader(&tar.Header{Name: f.name, Mode: 0o644, Size: int64(len(f.body)), Typeflag: tar.TypeReg, ModTime: time.Unix(1700000000, 0)})
		io.WriteString(tw, f.body)
	}
	// The command chose the files' names, their owners' and the attributes.
	tw.WriteHeader(&tar.Header{Name: "app/" + known, Linkname: known, Uname: known, Gname: known, Typeflag: tar.TypeSymlink,
		Format: tar.FormatPAX, PAXRecords: map[string]string{"SCHILY.xattr.user.x": known}})
	tw.Close()
	archive.Write(make([]byte, 4096)) // tar pads its output
	up := w.serveWS("", func(p *wsPeer, _ *http.Request) {
		for b := archive.Bytes(); len(b) > 0; {
			n := min(len(b), 700) // in pieces that cut headers and files
			p.send(wsBinary, "\x01"+string(b[:n]))
			b = b[n:]
		}
		p.send(wsBinary, "\x03"+`{"metadata":{},"status":"Success"}`)
		p.send(wsClose, "\x03\xe8")
	})
	path := execPath + "&command=tar&command=cf&command=-&command=/app"
	n := up.count()
	if p, resp, body := w.wsDial("k8s.test", up, path, v5); p != nil || resp.StatusCode != http.StatusBadGateway || !strings.Contains(body, "uninspected") || up.count() != n {
		t.Errorf("toward an inspected host: %v %q", resp, body)
	}
	// kubectl asks again for SPDY, and for a forwarded port: the same answer.
	for _, u := range []string{path, "/api/v1/namespaces/default/pods/web/portforward"} {
		resp, body, err := w.do("POST", endpoint("https", "k8s.test", up, u), map[string]string{"Connection": "Upgrade", "Upgrade": "SPDY/3.1"}, "")
		if err != nil || resp.StatusCode != http.StatusBadGateway || !strings.Contains(body, "uninspected") || up.count() != n {
			t.Errorf("SPDY for %s: %v %q", u, resp, body)
		}
	}
	if p, resp, body := w.wsDial("k8s.test", up, "/api/v1/namespaces/default/pods/web/portforward", nil); p != nil || resp.StatusCode != http.StatusBadGateway || !strings.Contains(body, "forwarded port") {
		t.Errorf("port-forward toward an inspected host: %v %q", resp, body)
	}
	p, resp, body := w.wsDial("open.test", up, path, v5)
	if p == nil {
		t.Fatalf("handshake: %v %s", resp, body)
	}
	var stdout bytes.Buffer
	for {
		op, m := p.read()
		if op != wsBinary {
			if op != wsClose {
				t.Fatalf("end: %d %q", op, m)
			}
			break
		}
		if m[0] == 1 {
			stdout.WriteString(m[1:])
		}
	}
	testkit.AssertNoLeak(t, stdout.String(), "the archive", secret, known)
	tr := tar.NewReader(&stdout)
	files := map[string]string{}
	for {
		hdr, err := tr.Next()
		if err != nil {
			if err != io.EOF {
				t.Fatalf("the archive the client got: %v", err)
			}
			break
		}
		b, _ := io.ReadAll(tr)
		files[hdr.Name] = string(b) + hdr.Linkname + hdr.Uname + hdr.Gname
	}
	if files["app/"+mk] != mk+mk+mk {
		t.Errorf("names: %q", files)
	}
	if c := files["app/config.yaml"]; !strings.HasPrefix(c, "name: web\ntoken: __redacted_") || files["app/logo.bin"] != blob {
		t.Errorf("files: %q", files)
	}
}

// SPDY, the other protocol kubectl can switch to, stays refused.
func TestSPDYRefused(t *testing.T) {
	w := newWorld(t, allowAll, nil)
	up := w.serve(true, jsonHandler(`{}`))
	resp, _, err := w.get(endpoint("https", "api.test", up, execPath), map[string]string{"Connection": "Upgrade", "Upgrade": "SPDY/3.1"})
	if err != nil || resp.StatusCode != http.StatusNotImplemented || up.count() != 0 {
		t.Fatalf("upgrade: %v %v", resp, err)
	}
}
