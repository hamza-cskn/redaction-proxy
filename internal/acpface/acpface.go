// Package acpface is the proxy's face toward an editor that speaks the
// Agent Client Protocol: the editor on the host talks to an agent in the
// sandbox through it, as the TUI talks to OpenCode's server through
// internal/uiface. It relays JSON-RPC between two byte streams, one message
// a line. How the streams come to be (the listener, the agent's process)
// is not its business.
//
// Only ACP v1 passes, and of it only what table.go names: a method that is
// in no table is refused, a member that is in no table is left out, _meta
// with them. Toward the agent, what the user typed and the files the editor
// embedded are redacted. Toward the editor, markers become real values
// under uiface's rules (internal/leaf); a marker cut over chunks of
// streamed text is held back until it is whole. Paths are moved between
// the workspace's two names.
//
// Neither side is trusted with sizes or with JSON: a line is parsed
// strictly and written anew, never passed on as it came.
package acpface

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"redactproxy/internal/alarm"
	"redactproxy/internal/detect"
	"redactproxy/internal/jsontree"
	"redactproxy/internal/leaf"
	"redactproxy/internal/store"
)

// Config configures the face.
type Config struct {
	// Workspace is the workspace's path on the host: the editor names
	// files by it, the sandbox knows it as /workspace.
	Workspace string
	Engine    *detect.Engine
	Store     *store.Store
	Alarms    *alarm.Bus
	// Bound reports whether the value with marker id belongs to host: the
	// display holder rule for URLs. Nil: no value is shown inside a URL.
	Bound func(id, host string) bool

	// Quiet is how long a stream may hold a tail back while nothing else
	// comes. A cut marker's rest came within 0.12 s in the trial.
	Quiet time.Duration
	// MaxLine bounds one message, MaxOpen one side's unanswered requests.
	MaxLine, MaxOpen int
	// MaxQueue bounds, in bytes, the messages that wait for one side to
	// read them.
	MaxQueue int
}

// Face relays editors' connections. It is safe for concurrent use.
type Face struct {
	cfg  Config
	text *leaf.Translator
	// noted: the notices already raised. One method that doesn't pass is
	// one notice, however often it is asked for.
	mu    sync.Mutex
	noted map[string]bool
}

// New returns the face.
func New(cfg Config) *Face {
	cfg.Workspace = path.Clean(cfg.Workspace)
	if cfg.Quiet <= 0 {
		cfg.Quiet = 500 * time.Millisecond
	}
	if cfg.MaxLine <= 0 {
		cfg.MaxLine = 16 << 20
	}
	if cfg.MaxOpen <= 0 {
		cfg.MaxOpen = 1024
	}
	if cfg.MaxQueue <= 0 {
		cfg.MaxQueue = 2 * cfg.MaxLine
	}
	return &Face{cfg: cfg, noted: map[string]bool{}, text: leaf.New(leaf.Config{Face: "acp", Shown: "the editor",
		Engine: cfg.Engine, Store: cfg.Store, Alarms: cfg.Alarms, Bound: cfg.Bound})}
}

// JSON-RPC's error codes, as ACP uses them.
const (
	parseError     = -32700
	methodNotFound = -32601
	invalidParams  = -32602
	internalError  = -32603
)

// conn is one editor's connection to its agent.
type conn struct {
	f             *Face
	mu            sync.Mutex
	editor, agent *side
	streams       map[string]*stream // by session
	why           string             // why the message being translated must not go to the agent
	ended         bool
	// gone gets the side that ended: its stream did, or it doesn't read.
	gone chan *side
}

// side is one end of a connection.
type side struct {
	name    string
	out     *outbox
	methods map[string]method
	// open are this side's requests the other side has not answered: an
	// answer is translated by the method it answers, and one to no request
	// is dropped.
	open map[string]request
}

type request struct {
	id              any
	method, session string
}

// stream is a session's stream of text chunks: the one its last chunk
// belonged to. like is that chunk as the editor got it. What it holds back
// is bounded by internal/leaf: a marker, or an unfinished URL.
type stream struct {
	key   string
	like  jsontree.Object
	text  leaf.Stream
	timer *time.Timer
}

// maxStreams bounds the sessions whose streams a connection remembers.
const maxStreams = 64

// outbox is the messages that wait for one side to read them, in their
// order. A writer of its own writes them, so that a side that doesn't read
// holds up nobody: an agent that is writing a large message does not read
// (Node writes to a pipe synchronously), and neither does the face then
// wait for it with the editor's next message in its hands.
type outbox struct {
	to    io.Writer
	mu    sync.Mutex
	queue [][]byte
	size  int
	last  bool          // nothing more will be put
	wake  chan struct{} // the queue or last changed
	done  chan struct{} // closed when the writer has returned
}

func newOutbox(to io.Writer) *outbox {
	return &outbox{to: to, wake: make(chan struct{}, 1), done: make(chan struct{})}
}

// put queues a message. It reports false when max bytes wait already.
func (o *outbox) put(b []byte, max int) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.size > 0 && o.size+len(b) > max {
		return false
	}
	o.queue, o.size = append(o.queue, b), o.size+len(b)
	o.signal()
	return true
}

// end lets the writer return once the queue is written.
func (o *outbox) end() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.last = true
	o.signal()
}

func (o *outbox) signal() {
	select {
	case o.wake <- struct{}{}:
	default:
	}
}

// write writes the queue until it is ended, or the side takes no more.
func (o *outbox) write() {
	defer close(o.done)
	for {
		o.mu.Lock()
		var b []byte
		if len(o.queue) > 0 {
			b, o.queue = o.queue[0], o.queue[1:]
			o.size -= len(b)
		}
		last := o.last
		o.mu.Unlock()
		switch {
		case b != nil:
			if _, err := o.to.Write(b); err != nil {
				return
			}
		case last:
			return
		default:
			<-o.wake
		}
	}
}

// lastWords is how long the side that was left has to read what the face
// still has for it, once the other has ended.
const lastWords = 5 * time.Second

// Relay relays between an editor and its agent until one of them ends:
// its stream does, or it doesn't read what waits for it. The other side's
// open requests are then answered with an error. The caller closes both
// streams afterwards; that ends what still reads from one or writes to it.
func (f *Face) Relay(editor, agent io.ReadWriter) {
	c := f.conn(editor, agent)
	go c.editor.out.write()
	go c.agent.out.write()
	go func() { c.read(editor, c.editor, c.agent); c.gone <- c.editor }()
	go func() { c.read(agent, c.agent, c.editor); c.gone <- c.agent }()
	left := c.end(<-c.gone)
	select {
	case <-left.out.done:
	case <-time.After(lastWords):
	}
}

func (f *Face) conn(toEditor, toAgent io.Writer) *conn {
	return &conn{f: f, streams: map[string]*stream{}, gone: make(chan *side, 4),
		editor: &side{name: "editor", out: newOutbox(toEditor), methods: editorMethods, open: map[string]request{}},
		agent:  &side{name: "agent", out: newOutbox(toAgent), methods: agentMethods, open: map[string]request{}}}
}

var errTooLong = errors.New("line too long")

func (c *conn) read(in io.Reader, from, to *side) {
	r := bufio.NewReaderSize(in, 64<<10)
	for {
		line, err := readLine(r, c.f.cfg.MaxLine)
		switch {
		case err == errTooLong:
			c.unreadable(from, "a message longer than the proxy takes was dropped")
			continue
		case len(bytes.TrimSpace(line)) > 0:
			c.handle(from, to, line)
		}
		if err != nil {
			return
		}
	}
}

// readLine reads one line of at most max bytes. A longer one is read to its
// end and thrown away.
func readLine(r *bufio.Reader, max int) ([]byte, error) {
	var line []byte
	for {
		part, err := r.ReadSlice('\n')
		if len(line)+len(part) > max {
			for err == bufio.ErrBufferFull {
				_, err = r.ReadSlice('\n')
			}
			if err != nil {
				return nil, err
			}
			return nil, errTooLong
		}
		line = append(line, part...)
		if err != bufio.ErrBufferFull {
			return line, err
		}
	}
}

// message is one JSON-RPC message, parsed.
type message struct {
	id          any // a string or a number; nil: none
	method      string
	params      any
	result, err any
	answered    bool // it has a result, which may be null
}

// parse reads a line strictly: valid UTF-8, one JSON object, no key twice
// at any depth (two parsers may each pick another one of the two).
func parse(line []byte) (m message, ok bool) {
	v, err := jsontree.Parse(line)
	o, isObject := v.(jsontree.Object)
	if !utf8.Valid(line) || err != nil || !isObject || twice(o) {
		return m, false
	}
	for _, e := range o {
		switch e.Key {
		case "id":
			if _, isNumber := e.Value.(json.Number); isNumber || e.Value == nil {
				m.id = e.Value
			} else if m.id, ok = e.Value.(string); !ok {
				return m, false
			}
		case "method":
			if m.method, ok = e.Value.(string); !ok || m.method == "" {
				return m, false
			}
		case "params":
			m.params = e.Value
		case "result":
			m.result, m.answered = e.Value, true
		case "error":
			m.err = e.Value
		}
	}
	return m, m.method != "" || m.id != nil && m.answered != (m.err != nil)
}

func twice(v any) bool {
	switch t := v.(type) {
	case jsontree.Object:
		seen := make(map[string]bool, len(t))
		for _, m := range t {
			if seen[m.Key] || twice(m.Value) {
				return true
			}
			seen[m.Key] = true
		}
	case jsontree.Array:
		return slices.ContainsFunc(t, twice)
	}
	return false
}

// handle takes one line from one side to the other.
func (c *conn) handle(from, to *side, line []byte) {
	m, ok := parse(line)
	if !ok {
		c.unreadable(from, "a message that is no JSON-RPC was dropped")
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case c.ended:
	case m.method == "":
		c.answer(to, m)
	default:
		c.call(from, to, m)
	}
}

// call takes a request or a notification of from's.
func (c *conn) call(from, to *side, m message) {
	toAgent := to == c.agent
	refuse := func(code int, why string) {
		if m.id != nil {
			c.send(from, "id", m.id, "error", jsontree.Obj("code", code, "message", "redaction proxy: "+why))
		}
	}
	rule, passes := from.methods[m.method]
	switch {
	case !passes:
		c.refused(m.method)
		refuse(methodNotFound, "this method doesn't pass")
		return
	case c.f.cfg.Alarms.Frozen():
		refuse(internalError, "the session is frozen; resume it on the proxy's console")
		return
	}
	if m.params == nil {
		m.params = jsontree.Object{}
	}
	in, _ := m.params.(jsontree.Object)
	session := in.String("sessionId")
	// The text of a chunk goes through its stream, not through its rule.
	update := in.Object("update")
	chunked := m.method == "session/update" && strings.HasSuffix(update.String("sessionUpdate"), "_chunk") &&
		update.Object("content").String("type") == "text"
	var chunk string
	if chunked {
		chunk = update.Object("content").String("text")
		m.params = withText(in, "")
	}
	c.why = ""
	v, ok := c.apply(rule.params, m.params, toAgent)
	if _, idOK := c.apply(id, m.id, toAgent); !idOK {
		ok = false
	}
	params, _ := v.(jsontree.Object)
	switch {
	case c.why != "":
		refuse(invalidParams, c.why)
		return
	case !ok:
		c.f.notice("a message whose content doesn't pass the redaction proxy was dropped", m.method)
		refuse(invalidParams, "this message doesn't pass as it is")
		return
	}
	switch m.method {
	case "initialize":
		// One version on a connection, and the tables are v1's. An editor
		// that asked for 2 and also speaks 1 goes on in 1.
		params = params.With("protocolVersion", json.Number("1"))
	case "session/new", "session/load", "session/resume":
		if servers, _ := value(in, "mcpServers").(jsontree.Array); len(servers) > 0 {
			c.f.notice("the editor's MCP servers were left out: they don't pass the redaction proxy", fmt.Sprint(len(servers), " of them"))
		}
		params = params.With("mcpServers", jsontree.Array{})
	case "session/prompt":
		sent, _ := value(in, "prompt").(jsontree.Array)
		binary := slices.ContainsFunc(sent, func(b any) bool {
			o, _ := b.(jsontree.Object)
			return value(o.Object("resource"), "blob") != nil
		})
		if kept, _ := value(params, "prompt").(jsontree.Array); len(kept) != len(sent) || binary {
			refuse(invalidParams, "only text passes: a picture, a sound or a block of another kind can't be redacted")
			return
		}
	}
	switch {
	case chunked:
		c.chunk(session, update, params, chunk)
		return
	case !toAgent:
		c.flush(session) // the stream's tail comes before anything else of its session
	}
	if m.id != nil {
		key := key(m.id)
		if _, open := from.open[key]; open || len(from.open) >= c.f.cfg.MaxOpen {
			refuse(invalidParams, "too many requests are open, or two with one ID")
			return
		}
		from.open[key] = request{m.id, m.method, session}
		c.send(to, "id", m.id, "method", m.method, "params", params)
		return
	}
	c.send(to, "method", m.method, "params", params)
}

// answer takes the answer to a request of to's.
func (c *conn) answer(to *side, m message) {
	key := key(m.id)
	asked, ok := to.open[key]
	if !ok {
		c.f.notice("an answer to no request was dropped", "")
		return
	}
	delete(to.open, key)
	toAgent := to == c.agent
	if !toAgent {
		c.flush(asked.session) // the answer to a prompt comes after its text
	}
	c.why = ""
	problem := "the answer doesn't pass"
	switch {
	case c.f.cfg.Alarms.Frozen():
		problem = "the session is frozen; resume it on the proxy's console"
	case m.err != nil:
		if e, ok := c.apply(failure, m.err, toAgent); ok && c.why == "" {
			c.send(to, "id", m.id, "error", e)
			return
		}
	default:
		rule := to.methods[asked.method].result
		if rule == nil {
			rule = obj{}
		}
		res, ok := c.apply(rule, m.result, toAgent)
		if o, _ := res.(jsontree.Object); asked.method == "initialize" {
			if fmt.Sprint(value(o, "protocolVersion")) != "1" {
				ok = false // the agent doesn't speak v1
			}
			// No login passes. The schema's default is this empty list; an
			// editor may still want to read it.
			res = o.With("authMethods", jsontree.Array{})
		}
		if ok && c.why == "" {
			c.send(to, "id", m.id, "result", res)
			return
		}
	}
	c.send(to, "id", m.id, "error", jsontree.Obj("code", internalError, "message", "redaction proxy: "+problem))
}

// chunk takes a chunk of streamed text from the agent. A marker may come
// cut over chunks, so a tail that could still become one is held back and
// goes with the next chunk. ACP v1 has no message that ends a stream, and
// the answer to a prompt doesn't end it either (text comes after it, when
// a command in the background ends). So a held tail is sent in a chunk of
// the proxy's own: before anything else of its session, and after Quiet.
func (c *conn) chunk(session string, update, params jsontree.Object, text string) {
	key := update.String("sessionUpdate") + "|" + update.String("messageId") + "|" + update.String("compactionId")
	st := c.streams[session]
	if st == nil || st.key != key {
		c.flush(session)
		if len(c.streams) >= maxStreams {
			for s := range c.streams {
				c.flush(s)
			}
			clear(c.streams)
		}
		st = &stream{key: key}
		c.streams[session] = st
	}
	if st.timer != nil {
		st.timer.Stop()
	}
	st.like = params
	if shown := c.f.text.Chunk(&st.text, text); shown != "" || text == "" {
		c.send(c.editor, "method", "session/update", "params", withText(params, shown))
	}
	if !st.text.Held() {
		return
	}
	var timer *time.Timer
	timer = time.AfterFunc(c.f.cfg.Quiet, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if st.timer == timer && !c.ended {
			c.flush(session)
		}
	})
	st.timer = timer
}

// flush sends the tail a session's stream holds back.
func (c *conn) flush(session string) {
	st := c.streams[session]
	if st == nil {
		return
	}
	if st.timer != nil {
		st.timer.Stop()
		st.timer = nil
	}
	if rest := c.f.text.Rest(&st.text); rest != "" {
		c.send(c.editor, "method", "session/update", "params", withText(st.like, rest))
	}
}

// end ends the connection when gone has ended: what the other side, which
// it returns, still waits for is answered with an error.
func (c *conn) end(gone *side) (left *side) {
	c.mu.Lock()
	defer c.mu.Unlock()
	left = c.editor
	if gone == c.editor {
		left = c.agent
	}
	for s := range c.streams {
		c.flush(s)
	}
	for _, key := range slices.Sorted(maps.Keys(left.open)) {
		c.send(left, "id", left.open[key].id, "error", jsontree.Obj("code", internalError, "message", "redaction proxy: the "+gone.name+" left before it answered"))
	}
	c.ended = true
	c.editor.out.end()
	c.agent.out.end()
	return left
}

// send queues a message of alternating keys and values for a side. A side
// that has not read until its queue is full ends the connection.
func (c *conn) send(to *side, kv ...any) {
	b, err := jsontree.Encode(append(jsontree.Obj("jsonrpc", "2.0"), jsontree.Obj(kv...)...))
	if err != nil || to.out.put(append(b, '\n'), c.f.cfg.MaxQueue) {
		return
	}
	c.f.notice("a side that does not read what waits for it ended the connection", "the "+to.name)
	select {
	case c.gone <- to:
	default:
	}
}

// unreadable tells from that a line of its own could not be read.
func (c *conn) unreadable(from *side, what string) {
	c.f.notice(what, "from the "+from.name)
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.ended {
		c.send(from, "id", nil, "error", jsontree.Obj("code", parseError, "message", "redaction proxy: "+what))
	}
}

// methodName is what a method's name looks like: one that does, and is
// short, can be shown on the console.
var methodName = regexp.MustCompile(`^[A-Za-z0-9_/$.-]{1,64}$`)

// refused notes a method that doesn't pass. A name that is not the
// schema's is the other side's text: it is told to the console only, so
// that a new method of ACP's can be recognised, and only when it looks
// like a method's name.
func (c *conn) refused(name string) {
	const unknown = "an ACP method that the redaction proxy doesn't know was refused"
	switch {
	case refused[name]:
		c.f.notice("an ACP method that the redaction proxy refuses was asked for", name)
	case methodName.MatchString(name):
		c.f.raise(alarm.Event{Kind: unknown, Detail: name, ConsoleOnly: true})
	default:
		c.f.notice(unknown, "")
	}
}

// maxNotices bounds the notices a face raises: their words are the
// proxy's own, but a count in one is not.
const maxNotices = 256

// notice raises a notice once.
func (f *Face) notice(kind, detail string) { f.raise(alarm.Event{Kind: kind, Detail: detail}) }

func (f *Face) raise(e alarm.Event) {
	f.mu.Lock()
	seen := f.noted[e.Kind+e.Detail] || len(f.noted) >= maxNotices
	if !seen {
		f.noted[e.Kind+e.Detail] = true
	}
	f.mu.Unlock()
	if !seen {
		e.Severity, e.Face = alarm.Notice, "acp"
		f.cfg.Alarms.Raise(e)
	}
}

// key is a request's ID as a map key: 1 and "1" are different IDs.
func key(id any) string {
	b, _ := jsontree.Encode(id)
	return string(b)
}

// value returns the member of o named key, or nil.
func value(o jsontree.Object, key string) any {
	v, _ := o.Get(key)
	return v
}

// withText returns a session/update's params with the text of the chunk
// they carry set to s.
func withText(params jsontree.Object, s string) jsontree.Object {
	update := params.Object("update")
	return params.With("update", update.With("content", update.Object("content").With("text", s)))
}
