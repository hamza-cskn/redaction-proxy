package detect

import (
	"encoding/base64"
	"strings"

	"redactproxy/internal/standin"
	"redactproxy/internal/store"
)

// Base64 that holds markers. A file a program reads keeps its encoding when
// it is scrubbed, and so does a value in an answer: a base64 value is
// decoded, redacted inside and encoded again (RedactEncoded). A run that
// holds nothing but registered markers is a marker in another form, so it
// is exempt from detection like the marker itself. A run that holds
// anything else besides is scanned as usual: a marker must not carry a
// value next to it past detection.

// MarkerB64 are the base64 forms of "__redacted_", of the domain of an email
// address's stand-in and of the beginning of a key's, which those hold, at each
// of the three byte offsets modulo 3: only the characters that depend on
// those bytes alone. A run holds one only if it contains one of them.
var MarkerB64 = func() (out []string) {
	for _, part := range []string{"__redacted_", standin.EmailDomain, standin.KeyHead, strings.ToUpper(standin.KeyHead)} {
		for k := range 3 {
			enc := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("\x00", k) + part))
			out = append(out, enc[(8*k+5)/6:8*(k+len(part))/6])
		}
	}
	return out
}()

// MayHoldB64Marker reports whether text may hold base64 of a marker: a
// cheap test before B64Runs.
func MayHoldB64Marker(text string) bool {
	for _, m := range MarkerB64 {
		if strings.Contains(text, m) {
			return true
		}
	}
	return false
}

// registeredB64 returns the spans of base64 runs in text whose decoded text
// is registered markers and nothing else but whitespace.
func (e *Engine) registeredB64(text string) [][2]int {
	if !MayHoldB64Marker(text) {
		return nil
	}
	var spans [][2]int
	for _, r := range B64Runs(text) {
		if e.onlyRegisteredMarkers(string(r.Decoded)) {
			spans = append(spans, [2]int{r.Start, r.End})
		}
	}
	return spans
}

// B64Run is a run of standard base64 in a text, and what it decodes to.
type B64Run struct {
	Start, End int
	Decoded    []byte
}

// B64Runs returns the runs of standard base64 in text that decode, a long
// one only if its start decodes to text.
func B64Runs(text string) []B64Run {
	var out []B64Run
	for _, m := range b64Cand.FindAllStringIndex(text, -1) {
		if dec, ok := decodeB64(text[m[0]:m[1]], base64.RawStdEncoding); ok {
			out = append(out, B64Run{Start: m[0], End: m[1], Decoded: dec})
		}
	}
	return out
}

// basicUserRE is the user name of a Basic credential, user:password, as
// docker's config and npm's _auth keep it in base64.
var basicUserRE = re(`^[A-Za-z0-9._@+\-]{1,64}:`)

// basicRE is a whole Basic credential, user:password on one line, with no
// "/" in it: not a URL.
var basicRE = re(`^[A-Za-z0-9._@\-]{1,64}:[^\s/]+\s*$`)

// onlyRegisteredMarkers reports whether s is one or more registered
// markers, or stand-ins, separated and surrounded by whitespace only. The
// first may follow a user name, as in a Basic credential (deploy:<marker>),
// when the user name is plain words (plainUser) that detection finds
// nothing in; anything else next to a marker is scanned, and the run is
// redacted whole where its position says it is a secret.
func (e *Engine) onlyRegisteredMarkers(s string) bool {
	ms := standin.FindAll(e.store, s)
	if len(ms) == 0 {
		return false
	}
	last := 0
	if u := basicUserRE.FindString(s); u != "" && ms[0].Start == len(u) && plainUser(u[:len(u)-1]) &&
		len(e.Scan(u[:len(u)-1], ProfileSecretHeavy)) == 0 {
		last = len(u)
	}
	for _, m := range ms {
		if strings.TrimSpace(s[last:m.Start]) != "" || !e.store.Registered(m.ID) {
			return false
		}
		last = m.End
	}
	return strings.TrimSpace(s[last:]) == ""
}

// plainUser reports whether u, the user name of a Basic credential, is
// words of letters only (deploy, ci-bot, _json_key, x-access-token), each
// one that reads as a word (wordLike). A digit, a random value or letters
// that read as no word may be a password, so they don't pass: hunter2xyz,
// changeme1, 1234.
func plainUser(u string) bool {
	n := 0
	for _, p := range strings.FieldsFunc(u, func(r rune) bool { return strings.ContainsRune("-_.@", r) }) {
		n++
		if !userPieceRE.MatchString(p) || !wordLike(p) {
			return false
		}
	}
	return n > 0
}

var userPieceRE = re(`^(?:[a-z]+|[A-Z]+|[A-Z][a-z]+)$`)

// basicBeforeRE ends where the credential of a Basic header begins.
var basicBeforeRE = re(`(?i)\bbasic[ \t]+$`)

// defaultBasic reports whether f is the credential of a Basic header and says
// user:password or test:test in base64, which stays in curl -u as well, or a user's name
// and no password (api_key:). A user's name of another kind may be a token itself.
func defaultBasic(text string, f Finding) bool {
	if !basicBeforeRE.MatchString(text[max(0, f.Start-len("basic")-4):f.Start]) {
		return false
	}
	dec, err := base64.StdEncoding.DecodeString(text[f.Start:f.End])
	user, pw, ok := strings.Cut(string(dec), ":")
	return err == nil && ok && plainUser(user) && (pw == "" || defaultPassword(user, pw) || stopwords[strings.ToLower(pw)])
}

// B64Like returns the encoding to write a new value in where run, a base64
// run, stood. A run whose length is a multiple of four is standard padded
// base64, even when it needed no padding; decoders of that form reject an
// unpadded value.
func B64Like(run string) *base64.Encoding {
	if len(run)%4 == 0 {
		return base64.StdEncoding
	}
	return base64.RawStdEncoding
}

// RedactEncoded is Redact that keeps base64 a program decodes: a file a
// program reads, a value in an API's answer (a kubeconfig, a JSON document,
// YAML, an env file in base64). A base64 value whose decoded text is text
// is decoded, redacted as text and encoded again, base64 inside it too, so
// what decodes it reads the text with markers in it, and the store holds
// the real values, not their encoding. Everything else is redacted as by
// Redact, which sees the new run too: one whose text still holds what the
// rules find becomes one marker, as every run did before. So does a run
// that isn't a value of its own (a piece of a JWT or of base64url), one
// that is a known value, one wrapped over lines, and one that decodes to
// anything but text. Findings' spans are relative to the text each was
// found in.
func (e *Engine) RedactEncoded(text string, p Profile, o store.Origin) (Result, error) {
	return e.redactEncoded(text, p, o, 1)
}

func (e *Engine) redactEncoded(text string, p Profile, o store.Origin, depth int) (Result, error) {
	var res Result
	var b strings.Builder
	last, wrapped, budget := 0, 0, maxDecodedBytes
	for _, run := range B64Runs(text) {
		dec := run.Decoded
		// A run wrapped over lines is one value, which Redact reads joined:
		// no line of it is rewritten alone.
		if ends, _ := wrappedB64(text, run.Start, run.End); len(ends) > 0 {
			wrapped = max(wrapped, ends[len(ends)-1].end)
			continue
		}
		// A real Basic credential is one value: not encoded again around
		// its password's marker, but one marker whole below.
		if run.Start < wrapped || budget <= 0 || !wholeValue(text, run.Start, run.End) || !printable(dec) ||
			e.onlyRegisteredMarkers(string(dec)) || e.knownRun(text[run.Start:run.End]) || basicRE.Match(dec) {
			continue
		}
		budget -= len(dec)
		var r Result
		var err error
		if depth < maxDecodeDepth {
			r, err = e.redactEncoded(string(dec), p, o, depth+1)
		} else {
			r, err = e.Redact(string(dec), p, o)
		}
		if err != nil {
			return Result{}, err
		}
		if r.Text == string(dec) {
			continue
		}
		b.WriteString(text[last:run.Start])
		b.WriteString(B64Like(text[run.Start:run.End]).EncodeToString([]byte(r.Text)))
		last = run.End
		res.Findings = append(res.Findings, r.Findings...)
		res.Personal += r.Personal
	}
	b.WriteString(text[last:])
	r, err := e.Redact(b.String(), p, o)
	if err != nil {
		return Result{}, err
	}
	res.Text = r.Text
	res.Findings = append(res.Findings, r.Findings...)
	res.Personal += r.Personal
	return res, nil
}

// knownRun reports whether run, a base64 run, is a known value itself or
// holds one as it stands. A known value in the text it decodes to doesn't
// count: that one is redacted in the text.
func (e *Engine) knownRun(run string) bool {
	for _, f := range e.knownValues().find(run) {
		if f.Rule == "known-value" || f.Rule == "known-value-partial" {
			return true
		}
	}
	return len(e.knownValues().large.find(run, false)) > 0
}

// wholeValue reports whether text[s:e], a base64 run, is a value of its own,
// not a piece of a JWT or of base64url, whose parts are joined by '.', '-'
// or '_', nor of a run with a JSON escape in it (\/).
func wholeValue(text string, s, e int) bool {
	joined := func(i int) bool { return i >= 0 && i < len(text) && strings.IndexByte(".-_\\", text[i]) >= 0 }
	return !joined(s-1) && !joined(e)
}
