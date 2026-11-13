package detect

import (
	"encoding/base64"
	"strings"

	"redactproxy/internal/store"
)

// Base64 that holds markers. A file a program reads keeps its encoding when
// it is scrubbed: a base64 value is decoded, redacted inside and encoded
// again (RedactEncoded). Such a run is a registered marker in another form,
// so it is exempt from detection like the marker itself.

// markerB64 are the base64 forms of "__redacted_" at each of the three byte
// offsets modulo 3: only the characters that depend on those bytes alone.
// A run holds a marker only if it contains one of them.
var markerB64 = func() [3]string {
	const prefix = "__redacted_"
	var out [3]string
	for k := range out {
		enc := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("\x00", k) + prefix))
		out[k] = enc[(8*k+5)/6 : 8*(k+len(prefix))/6]
	}
	return out
}()

// registeredB64 returns the spans of base64 runs in text whose decoded text
// holds a registered marker.
func (e *Engine) registeredB64(text string) [][2]int {
	if !strings.Contains(text, markerB64[0]) && !strings.Contains(text, markerB64[1]) && !strings.Contains(text, markerB64[2]) {
		return nil
	}
	var spans [][2]int
	for _, m := range b64Cand.FindAllStringIndex(text, -1) {
		if dec, ok := decodeB64(text[m[0]:m[1]], base64.RawStdEncoding); ok && e.plainRegisteredMarker(string(dec)) {
			spans = append(spans, [2]int{m[0], m[1]})
		}
	}
	return spans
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

// RedactEncoded is Redact for files that programs read (the pre-session
// scrub). A base64 run that decodes to text holding sensitive values is
// decoded, redacted and encoded again: the file stays readable, and the
// store holds the real value, not its encoding. Everything else is redacted
// as by Redact. Findings' spans are relative to the text each was found in.
func (e *Engine) RedactEncoded(text string, p Profile, o store.Origin) (Result, error) {
	var res Result
	var b strings.Builder
	last := 0
	for _, m := range b64Cand.FindAllStringIndex(text, -1) {
		run := text[m[0]:m[1]]
		dec, ok := decodeB64(run, base64.RawStdEncoding)
		if !ok || !printable(dec) {
			continue
		}
		r, err := e.Redact(string(dec), p, o)
		if err != nil {
			return Result{}, err
		}
		if r.Text == string(dec) {
			continue
		}
		b.WriteString(text[last:m[0]])
		b.WriteString(B64Like(run).EncodeToString([]byte(r.Text)))
		last = m[1]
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
