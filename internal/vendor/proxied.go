package vendor

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"redactproxy/internal/alarm"
	"redactproxy/internal/detect"
	"redactproxy/internal/jsontree"
	"redactproxy/internal/leaf"
	"redactproxy/internal/marker"
	"redactproxy/internal/scrub"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
)

// Proxied mode: there is no sandbox. The agent runs on the user's computer, on
// the real files, and only what it says to its model comes through here. So the
// face does what the projection and the UI face do around a sandbox. On the way
// to the model every string of a request is searched by the rules, and what they
// find goes as its marker or stand-in. On the way back markers and stand-ins
// become the values again: in what the model says, and above all in the input of
// the agent's tools, which write it into the user's files.
//
// The next request has the values again, and they have to become the same
// markers, or the vendor's prompt cache is of no use. They do: a marker hangs on
// the value alone, and what was resolved here is looked up first (leaf.Recall).
//
// The agent has the vendor's real key, or a login of its own, and it goes on as
// it came, in its header and to that vendor only. The store learns it, so that it
// is hidden anywhere else.
//
// Whoever may ask here can have a marker resolved, by a request that has the model
// repeat it. So each path begins with a token, which an agent can have in its
// base URL: no web page and no other user of the computer knows it.

// Proxied configures that mode.
type Proxied struct {
	Token string // the first part of each path
	// Workspace is the project's folder: a file in it goes by its name there.
	Workspace string
}

// direct is the face in that mode.
type direct struct {
	Proxied
	eng    *detect.Engine
	store  *store.Store
	alarms *alarm.Bus
	resolv *leaf.Translator

	mu sync.Mutex
	// done has the strings of the last requests as they went out: an agent
	// sends all that was said again each time. size is how long they are.
	done map[[32]byte]sent
	size int
	// version is the store's when done and the answers were last looked at (forget).
	version uint64
	// told are the values and files that the console was told of.
	told map[string]bool
	// cuts is the text behind each cut (detect.IsCut): the store doesn't have it.
	cuts map[string]string
	// spelled is how a value stands in a string of a JSON file where that has other
	// escapes than it needs ("\/"), by the file and what stands for the value; "": in
	// more than one way.
	spelled map[string]string
	// weak are the values that a rule hides where it finds them and nowhere else, as the
	// store had them at weakAt (restored.go).
	weak   []store.Entry
	weakAt uint64
}

// sent is a string as it went out, with all that the store knew at version.
type sent struct {
	text    string
	version uint64
}

// maxDone is how much of them is kept.
const maxDone = 64 << 20

func newDirect(cfg Config) *direct {
	return &direct{version: cfg.Store.Version(), Proxied: *cfg.Proxied, eng: cfg.Engine, store: cfg.Store, alarms: cfg.Alarms,
		done: map[[32]byte]sent{}, told: map[string]bool{}, cuts: map[string]string{}, spelled: map[string]string{}, weakAt: ^uint64(0),
		resolv: leaf.New(leaf.Config{Face: "vendor", Shown: "the agent", Engine: cfg.Engine, Store: cfg.Store, Alarms: cfg.Alarms,
			// The agent may write the URL into a file, or call it: it needs the value.
			Bound: func(id, host string) bool { return true },
			Clear: "the model wrote a value that is hidden from it"})}
}

// enter takes the token off a path. ok is false where it isn't there.
func (d *direct) enter(path string) (rest string, ok bool) {
	token, rest, _ := strings.Cut(strings.TrimPrefix(path, "/"), "/")
	return "/" + rest, d.Token != "" && subtle.ConstantTimeCompare([]byte(token), []byte(d.Token)) == 1
}

// ownKeys are the headers in which an agent has its key.
var ownKeys = []string{"Authorization", "X-Api-Key", "X-Goog-Api-Key", "Api-Key"}

// learnKey keeps what the agent logs in with at vendor id as a value to hide. A
// word that a user made up for a server that asks for none is no key.
func (d *direct) learnKey(id, credential string) error {
	if _, key, ok := strings.Cut(credential, " "); ok {
		credential = strings.TrimSpace(key)
	}
	if len(credential) < 16 {
		return nil
	}
	_, err := d.store.Register(credential, marker.APIKey, KeyOrigin(id))
	return err
}

// query masks what is known in a query, but for the key that Google's clients
// can have there.
func (d *direct) query(id, raw string, mask func(string) string) (string, error) {
	parts := strings.Split(raw, "&")
	for i, p := range parts {
		if key, ok := strings.CutPrefix(p, "key="); !ok || id != "google" {
			parts[i] = mask(p)
		} else if err := d.learnKey(id, key); err != nil {
			return "", err
		}
	}
	return strings.Join(parts, "&"), nil
}

var (
	errNoJSON  = errors.New("only a request in JSON can be searched for secrets, and this one wasn't sent")
	errUnquiet = errors.New("the values to hide changed all the time; try again")
)

// toModel returns a request's body as the model gets it. What a string of it
// teaches is hidden in those before it too, so it goes on until nothing is new.
func (d *direct) toModel(body []byte) ([]byte, error) {
	if len(body) == 0 {
		return body, nil
	}
	d.forget()
	for range 10 {
		v, err := jsontree.Parse(body)
		if err != nil {
			return nil, errNoJSON
		}
		before := d.store.Version()
		m := &toModel{d: d}
		w := newWalker(m)
		w.pass = relayedMembers(v, d.store)
		v = w.message("", v)
		if m.err != nil {
			return nil, m.err
		}
		if d.store.Version() != before {
			continue
		}
		if err := d.store.Flush(); err != nil {
			return nil, err
		}
		if !m.changed {
			return body, nil
		}
		return jsontree.Encode(v)
	}
	return nil, errUnquiet
}

// toModel is the side toward the model.
type toModel struct {
	d       *direct
	changed bool
	err     error
}

func (m *toModel) became(was, is string, err error) string {
	if m.err == nil {
		m.err = err
	}
	m.changed = m.changed || was != is
	return is
}

func (m *toModel) text(file, s string) string {
	out, err := m.d.hide(file, "", s)
	return m.became(s, out, err)
}

func (m *toModel) arg(file, key, s string) string {
	out, err := m.d.hide(file, key, s)
	return m.became(s, out, err)
}

func (m *toModel) name(s string) string {
	out, _ := m.d.eng.MaskKnown(s)
	return m.became(s, out, nil)
}

// sealed is what the face relayed from no answer, or it would pass: a session that
// was begun without it, or another vendor's. The rules would take what is encrypted
// for a key.
func (m *toModel) sealed(s string) string {
	out := m.name(s)
	if out != s {
		m.d.tell("sealed "+out, "what the vendor signed has a value to hide in it, and goes with a marker: if the vendor refuses it, start a new session", "")
	}
	return out
}

// blob is searched if it is a text. A picture or a PDF goes as it is, and the
// console says so.
func (m *toModel) blob(mime, s string) string {
	enc := base64.StdEncoding
	b, err := enc.DecodeString(s)
	if err != nil {
		enc = base64.RawStdEncoding
		if b, err = enc.DecodeString(s); err != nil {
			return m.text("", s)
		}
	}
	if utf8.Valid(b) && !slices.Contains(b, 0) {
		if out := m.text("", string(b)); out != string(b) {
			return enc.EncodeToString([]byte(out))
		}
		return s
	}
	sum := sha256.Sum256(b)
	m.d.tell("blob "+string(sum[:]), "a file that is no text goes to the model as it is: nobody searched it for secrets", mimeName(mime))
	return s
}

// mimeRE is all that the console repeats of what the agent calls a file.
var mimeRE = regexp.MustCompile(`^[A-Za-z0-9.+-]{1,40}(?:/[A-Za-z0-9.+-]{1,40})?`)

func mimeName(s string) string { return mimeRE.FindString(s) }

func (m *toModel) packed(s string, unpack func(any) any) string {
	was := s
	if orig, ok := m.d.resolv.Recall(s); ok {
		s = orig
	}
	v, err := jsontree.Parse([]byte(s))
	if _, isText := v.(string); err != nil || isText {
		return m.text("", was)
	}
	before := m.changed
	m.changed = false
	v = unpack(v)
	if m.changed {
		if b, err := jsontree.Encode(v); err == nil {
			s = string(b)
		} else {
			m.err = cmp.Or(m.err, err)
		}
	}
	m.changed = before
	return m.became(was, s, nil)
}

// hide returns s with the rules' findings and what is known as markers. file is
// what it was read from or is written to, key what it is called in a tool's
// input; "": nobody says.
func (d *direct) hide(file, key, s string) (string, error) {
	if s == "" {
		return s, nil
	}
	if orig, ok := d.resolv.Recall(s); ok {
		s = orig
	}
	file = d.inWorkspace(file)
	id := sha256.Sum256([]byte(file + "\x00" + key + "\x00" + s))
	version := d.store.Version()
	d.mu.Lock()
	was, ok := d.done[id]
	d.mu.Unlock()
	if ok && (was.version == version || d.holds(was.text)) {
		d.keep(id, sent{was.text, version})
		return was.text, nil
	}
	out, err := d.search(file, key, d.hideRestored(s))
	if err != nil {
		return "", err
	}
	for _, m := range standin.FindAll(d.store, out) {
		if e, ok := d.store.InScope(m.ID); ok {
			d.tellNew(e)
		}
	}
	d.keep(id, sent{out, version})
	return out, nil
}

// holds reports whether text would go out the same now: it has no value that
// became known since. That none left the store is seen to before (forget).
func (d *direct) holds(text string) bool {
	_, hits := d.eng.MaskKnown(text)
	return len(hits) == 0
}

// forget drops what the last requests and answers left if the user has said since
// that a value is no secret: it goes in clear now, and its marker names nothing.
func (d *direct) forget() {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, version, ok := d.store.Since(d.version)
	if d.version = version; !ok {
		d.done, d.size = map[[32]byte]sent{}, 0
		d.resolv.Forget()
	}
}

func (d *direct) keep(id [32]byte, s sent) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.size > maxDone {
		d.done, d.size = map[[32]byte]sent{}, 0
	}
	if _, ok := d.done[id]; !ok {
		d.size += len(s.text)
	}
	d.done[id] = s
}

// inWorkspace is file by its name in the workspace, where it is in there.
func (d *direct) inWorkspace(file string) string {
	if rel, err := filepath.Rel(d.Workspace, file); d.Workspace != "" && filepath.IsAbs(file) && err == nil && filepath.IsLocal(rel) {
		return filepath.ToSlash(rel)
	}
	return filepath.ToSlash(file)
}

// search is hide for what wasn't sent yet.
func (d *direct) search(file, key, s string) (string, error) {
	o := store.Origin{Source: store.SourceAgent, Ref: file}
	p := detect.ProfileDefault
	if scrub.SecretFile(file) {
		p = detect.ProfileSecretHeavy
	}
	var b strings.Builder
	last := 0
	for _, n := range numberedRuns(s) {
		if err := d.searchPart(&b, file, key, s[last:n.start], p, o); err != nil {
			return "", err
		}
		cuts, err := d.eng.RedactShown(file, n.text, [][2]int{{0, len(n.text)}}, p, o)
		if err != nil {
			return "", err
		}
		last = n.start
		for _, c := range cuts {
			at, end := n.at(c.Start), n.at(c.End-1)+1
			d.noteReal(file, c.By, n.text[c.Start:c.End], detect.JSONDocument(n.text))
			b.WriteString(s[last:at] + c.By)
			last = end
		}
		b.WriteString(s[last:n.end])
		last = n.end
	}
	if err := d.searchPart(&b, file, key, s[last:], p, o); err != nil {
		return "", err
	}
	return b.String(), nil
}

// searchPart is search for a part without the numbers of lines.
func (d *direct) searchPart(b *strings.Builder, file, key, s string, p detect.Profile, o store.Origin) error {
	if s == "" {
		return nil
	}
	res, doc := detect.Result{Text: s}, file != "" && detect.JSONDocument(s)
	var err error
	if file != "" {
		res, err = d.eng.RedactFile(file, s, p, o)
	}
	if err == nil && res.Text == s && (file == "" || !strings.Contains(s, "\n")) {
		res, err = d.eng.RedactField(key, s, p, o)
	}
	last := 0
	for _, sp := range res.Spans {
		by := res.Text[sp.Start:sp.End]
		b.WriteString(res.Text[last:sp.Start])
		if last = sp.End; doc && len(standin.FindAll(d.store, by)) == 0 && !detect.IsCut(by) {
			by = sp.Real // no value: the escapes beside one are the file's own
		} else {
			d.noteReal(file, by, sp.Real, doc)
		}
		b.WriteString(by)
	}
	b.WriteString(res.Text[last:])
	return err
}

// noteReal keeps what the store doesn't have of the value that stood as real where by
// stands now. doc: in a JSON document, with its escapes.
func (d *direct) noteReal(file, by, real string, doc bool) {
	value := real
	if doc && json.Unmarshal([]byte(`"`+real+`"`), &value) != nil {
		doc, value = false, real
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if detect.IsCut(by) {
		d.cuts[by] = value
	}
	if usual, err := jsontree.Encode(value); doc && file != "" && err == nil {
		at := file + "\x00" + by
		if was, ok := d.spelled[at]; ok && was != real || !ok && string(usual) != `"`+real+`"` {
			if d.spelled[at] = real; ok {
				d.spelled[at] = ""
			}
		}
	}
}

// numbered is lines in a text that a tool numbered as it read them from a file.
// The numbers are none of the file's: a key of several lines would have them in
// it, and be written back with them.
type numbered struct {
	start, end int    // where they are in the text
	text       string // the lines without their numbers
	lines      [][2]int
}

// at is where text[i] stands in the text with the numbers. lines are where each
// line begins in both.
func (n numbered) at(i int) int {
	k, _ := slices.BinarySearchFunc(n.lines, i+1, func(l [2]int, i int) int { return l[0] - i })
	return n.lines[k-1][1] + i - n.lines[k-1][0]
}

// numberRE is a line's number as Claude Code (→, or a tab), OpenCode (| or :) and
// cat -n have it.
var numberRE = regexp.MustCompile(`^[ \t]*([0-9]{1,7})(?:→|\t|\| ?|: )`)

// numberedRuns returns the runs of two lines or more whose numbers follow each other.
func numberedRuns(s string) (runs []numbered) {
	var n numbered
	var text strings.Builder
	next := -1
	end := func() {
		if len(n.lines) > 1 {
			n.text = text.String()
			runs = append(runs, n)
		}
		n, next = numbered{}, -1
		text.Reset()
	}
	at := 0
	for line := range strings.Lines(s) {
		m := numberRE.FindStringSubmatchIndex(line)
		no := -1
		if m != nil {
			no, _ = strconv.Atoi(line[m[2]:m[3]])
		}
		if no != next {
			end()
		}
		if m != nil {
			if len(n.lines) == 0 {
				n.start = at
			}
			n.lines = append(n.lines, [2]int{text.Len(), at + m[1]})
			text.WriteString(line[m[1]:])
			n.end, next = at+len(line), no+1
		}
		at += len(line)
	}
	end()
	return runs
}

// tell puts a line on the console, once for each what.
func (d *direct) tell(what, kind, detail string) { d.raiseOnce(what, kind, "", "", detail) }

func (d *direct) raiseOnce(what, kind, id, typ, detail string) {
	if d.first(what) {
		d.alarms.Raise(alarm.Event{Severity: alarm.Notice, Face: "vendor", Kind: kind, MarkerID: id, Type: typ, Detail: detail})
	}
}

func (d *direct) first(what string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	was := d.told[what]
	d.told[what] = true
	return !was
}

// tellNew tells of a value that was found in what the agent sent, once, so that
// the user can say that it is no secret. Addresses and names are many, and each has
// a stand-in to name it by.
func (d *direct) tellNew(e store.Entry) {
	if e.Source == store.SourceAgent && e.Type != marker.IP && e.Type != marker.Hostname && e.Type != marker.Email && d.first(e.ID) {
		d.alarms.Raise(alarm.Event{Severity: alarm.Notice, Face: "vendor", Kind: "hidden from the model in what the agent sent", MarkerID: e.ID, Type: string(e.Type)})
	}
}

// request returns the agent's request as it goes to b.
func (d *direct) request(r *http.Request, b *bound, sub string, body []byte) (*http.Request, error) {
	mask := func(s string) string { out, _ := d.eng.MaskKnown(s); return out }
	header := http.Header{}
	for _, k := range ownKeys {
		if v := r.Header.Get(k); v != "" {
			header.Set(k, v)
			if err := d.learnKey(b.v.ID, v); err != nil {
				return nil, err
			}
		}
	}
	query, err := d.query(b.v.ID, r.URL.RawQuery, mask)
	if err != nil {
		return nil, err
	}
	if body, err = d.toModel(body); err != nil {
		return nil, err
	}
	up := *b.upstream
	parts := strings.Split(sub, "/")
	for i, p := range parts {
		if !isTerm(p) {
			parts[i] = mask(p)
		}
	}
	up.Path = strings.TrimRight(up.Path, "/") + "/" + strings.Join(parts, "/")
	up.RawPath, up.RawQuery = "", query
	out, err := http.NewRequestWithContext(r.Context(), r.Method, up.String(), bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("invalid request")
	}
	for k, vs := range r.Header {
		if slices.Contains(ownKeys, k) || slices.Contains(ownNames, k) {
			out.Header[k] = vs
			continue
		}
		for _, v := range vs {
			out.Header.Add(mask(k), mask(v))
		}
	}
	for _, k := range append([]string{"Cookie", "Proxy-Authorization"}, hopHeaders...) {
		out.Header.Del(k)
	}
	out.Header.Set("Accept-Encoding", "gzip") // the answer is read
	return out, nil
}

// ownNames say whose account it is, to the vendor that gave it, and in what form it
// talks: words of the API's.
var ownNames = []string{"Openai-Organization", "Openai-Project", "Openai-Beta", "Anthropic-Version", "Anthropic-Beta", "Accept", "Content-Type"}

var errElsewhere = errors.New("the model's maker sent the request on to another host, and it wasn't followed")

// staysThere is c, but for a redirect to another host: Go would take the key along, and
// the agent's text. One to another path of the same host is followed.
func staysThere(c *http.Client) *http.Client {
	out := *c
	out.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if at := via[0].URL; req.URL.Scheme != at.Scheme || req.URL.Host != at.Host {
			return errElsewhere
		}
		if len(via) >= 10 {
			return errors.New("too many redirects")
		}
		return nil
	}
	return &out
}

// relay passes an answer of vendor id on to the agent, with the values. The agent
// gets it decoded.
func (h *Handler) relay(w http.ResponseWriter, resp *http.Response, id string) {
	d := h.direct
	w.Header().Del("Content-Encoding")
	unreadable := func(why string) {
		w.Header().Del("Content-Length")
		h.refuse(w, http.StatusBadGateway, "the model's answer can't be read: "+why, id)
	}
	if !isStream(resp) {
		body, err := readLimited(resp.Body, resp.Header.Get("Content-Encoding"), h.cfg.MaxBody)
		if err != nil {
			unreadable(err.Error())
			return
		}
		resp.Header.Del("Content-Encoding") // for the observer: it is decoded
		if relaysProvenance(id) {
			obs := newObserver(h.cfg.Store, resp, h.cfg.MaxBody)
			obs.write(body)
			obs.finish()
		}
		out, err := d.answer(body)
		if err != nil {
			if out = body; len(body) > 0 {
				d.tell("answer "+id, "the model's maker answered with something other than JSON: markers in it stay markers", "")
			}
		}
		if len(body) > 0 {
			w.Header().Set("Content-Length", strconv.Itoa(len(out)))
		}
		h.flush()
		w.WriteHeader(resp.StatusCode)
		w.Write(out)
		return
	}
	var src io.Reader = resp.Body
	switch enc := strings.ToLower(resp.Header.Get("Content-Encoding")); enc {
	case "", "identity":
	case "gzip":
		zr, err := gzip.NewReader(resp.Body)
		if err != nil {
			unreadable("unreadable gzip")
			return
		}
		src = zr
		resp.Header.Del("Content-Encoding")
	default:
		unreadable("an encoding that isn't known")
		return
	}
	w.Header().Del("Content-Length")
	h.pump(w, resp, src, &sseFilter{h: h, id: id, max: h.cfg.MaxBody, turn: newTurn(d)}, id)
	h.flush() // with what the agent has now (restored.go)
}

func (h *Handler) flush() {
	if err := h.cfg.Store.Flush(); err != nil {
		h.cfg.Log.Warn("vendor: store flush failed", "err", err)
	}
}
