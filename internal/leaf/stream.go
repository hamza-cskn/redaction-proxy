package leaf

import "redactproxy/internal/standin"

// Stream is one stream of text from the sandbox, as it reaches the user in
// chunks: the tail held back and the text sent so far (for scanning across
// chunks).
type Stream struct{ held, sent string }

// Chunk takes the next chunk of a stream and returns what can be shown
// now, resolved. A tail that could still become a marker is held back and
// goes with a later chunk.
func (t *Translator) Chunk(st *Stream, chunk string) string {
	text := st.held + chunk
	cut := t.holdURL(st.sent, text[:HoldFrom(text)])
	st.held = text[cut:]
	return t.scanStream(st, text[:cut])
}

// scanStream resolves a chunk of streamed text. A known value split across
// chunks is found with the text sent before it as context.
func (t *Translator) scanStream(st *Stream, chunk string) string {
	prev := st.sent
	ctx := prev
	if len(ctx) > 256 {
		ctx = ctx[len(ctx)-256:]
	}
	masked := []byte(ctx + chunk)
	for _, m := range standin.FindAll(t.cfg.Store, ctx+chunk) {
		for i := m.Start; i < m.End; i++ {
			masked[i] = 0
		}
	}
	for _, h := range t.cfg.Engine.KnownHits(string(masked)) {
		if h.End > len(ctx) {
			t.InClear(h.ID, string(h.Type))
		}
	}
	st.sent = prev + chunk
	if sent := st.sent; len(sent) > 4096 {
		kept := sent[len(sent)-512:]
		// A URL that began before what is kept and still goes on stays a
		// URL, toward a host that is no longer known: no value is bound
		// to that one, so its markers stay markers.
		if us := urlSpans(sent); len(us) > 0 && us[len(us)-1].end == len(sent) && us[len(us)-1].start < len(sent)-len(kept) {
			kept = "cut://-/" + kept
		}
		st.sent = kept
	}
	return t.resolveAfter(prev, chunk)
}

// MaxHeldURL is how much of an unfinished URL a stream holds back.
const MaxHeldURL = 4096

// holdURL returns how much of text, which follows before in a stream, can
// be sent now. A marker inside a URL is shown as its value only toward the
// host it is bound to, and in scheme://user:password@host the host comes
// last: while the URL may still go on, its markers are held back. Past
// MaxHeldURL they are sent as they are, markers.
func (t *Translator) holdURL(before, text string) int {
	full := before + text
	urls := urlSpans(full)
	if len(urls) == 0 || urls[len(urls)-1].end != len(full) {
		return len(text)
	}
	for _, m := range standin.FindAll(t.cfg.Store, text) {
		if s := len(before) + m.Start; s >= urls[len(urls)-1].start && len(text)-m.Start <= MaxHeldURL {
			return m.Start
		}
	}
	return len(text)
}

// Held reports whether a tail of the stream is held back.
func (st *Stream) Held() bool { return st.held != "" }

// Rest returns the tail a stream holds back, resolved, and holds it no
// longer: for a protocol that has no message to end a stream with.
func (t *Translator) Rest(st *Stream) string {
	held := st.held
	st.held = ""
	return t.scanStream(st, held)
}
