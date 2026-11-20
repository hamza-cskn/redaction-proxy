package egress

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
)

// Values resolved from base64 markers go back into the response of the
// request that carried them: a server echoes what it stored (an API
// server returns the object, dry runs included). A value too short to be
// a known value would come back in clear, so the response to that request
// is redacted against exactly those values, however short, in clear, as
// JSON or URL text, and in base64 at any byte offset.

// resolvedValue is a value put back for this request, and its marker.
type resolvedValue struct{ value, marker string }

var b64Encodings = []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding}

// scrubResolved replaces the values resolved for this request in text by
// their markers.
func (h *handler) scrubResolved(text string) string {
	for _, r := range h.resolved {
		forms := []string{r.value, url.QueryEscape(r.value)}
		if b, err := json.Marshal(r.value); err == nil {
			forms = append(forms, string(b[1:len(b)-1]))
		}
		for _, f := range forms {
			text = strings.ReplaceAll(text, f, r.marker)
		}
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding} {
			for k := 0; k < 3; k++ {
				full := enc.EncodeToString([]byte(strings.Repeat("\x00", k) + r.value))
				core := full[(8*k+5)/6 : 8*(k+len(r.value))/6]
				if core == "" {
					continue
				}
				text = scrubB64(text, core, r)
			}
		}
	}
	return text
}

// scrubB64 replaces each base64 run of text that holds core, the part of an
// encoding of r's value that doesn't depend on its neighbours: decoded,
// its value replaced by the marker, and encoded again as it was; a run
// that doesn't decode to the value goes whole.
func scrubB64(text, core string, r resolvedValue) string {
	for from := 0; ; {
		i := strings.Index(text[from:], core)
		if i < 0 {
			return text
		}
		i += from
		s, e := i, i+len(core)
		for s > 0 && isB64Byte(text[s-1]) {
			s--
		}
		for e < len(text) && isB64Byte(text[e]) {
			e++
		}
		rep := r.marker
		for _, enc := range b64Encodings {
			if dec, err := enc.DecodeString(text[s:e]); err == nil && strings.Contains(string(dec), r.value) {
				rep = enc.EncodeToString([]byte(strings.ReplaceAll(string(dec), r.value, r.marker)))
				break
			}
		}
		text = text[:s] + rep + text[e:]
		from = s + len(rep)
	}
}

func isB64Byte(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '-' || c == '_' || c == '='
}
