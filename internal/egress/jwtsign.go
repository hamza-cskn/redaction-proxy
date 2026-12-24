package egress

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/url"
	"strings"

	"redactproxy/internal/standin"
	"redactproxy/internal/store"
)

// Assertions. A program proves it holds a key by signing a JWT with it: a
// service account's key signs the assertion it trades for a token
// (grant_type jwt-bearer), a GitHub App's key the JWT it authenticates
// with. The sandbox holds a stand-in key (scrub.Standins.Data), so what it
// signs is worth nothing; the proxy signs it again with the real key. It
// does so only for a JWT the stand-in key did sign, so that no other
// key's signature is made, and only toward a host the key is bound to for
// signing: the launcher binds the key of a service account's file the user
// mounted to the host the file names (SigningKey). Toward any other host,
// and for any other key (a key file of its own, a workspace file's), the
// user is asked. The header and
// the claims go as the sandbox wrote them, but for the markers in them.

// assertionFields are the form fields that carry an assertion (RFC 7521).
var assertionFields = map[string]bool{"assertion": true, "client_assertion": true}

// SigningKey reports whether file, a credential file, holds a key that
// signs assertions, and the hosts it signs for unasked. A service
// account's JSON names its token endpoint (token_uri). A file that is one
// RSA key in PEM and nothing else (a GitHub App's) names no host: its key
// signs only by the user's approval.
func SigningKey(file []byte) (hosts []string, ok bool) {
	var sa struct {
		Type     string `json:"type"`
		Key      string `json:"private_key"`
		TokenURI string `json:"token_uri"`
	}
	if json.Unmarshal(file, &sa) == nil {
		u, err := url.Parse(sa.TokenURI)
		if sa.Type != "service_account" || sa.Key == "" || err != nil || u.Scheme != "https" || u.Hostname() == "" {
			return nil, false
		}
		return []string{strings.ToLower(u.Hostname())}, true
	}
	b, rest := pem.Decode(file)
	return nil, b != nil && strings.TrimSpace(string(rest)) == "" && rsaKey(file) != nil
}

// rsaKey returns the RSA key in p, PEM, unencrypted.
func rsaKey(p []byte) *rsa.PrivateKey {
	b, _ := pem.Decode(p)
	if b == nil {
		return nil
	}
	if k, err := x509.ParsePKCS1PrivateKey(b.Bytes); err == nil {
		return k
	}
	k, _ := x509.ParsePKCS8PrivateKey(b.Bytes)
	key, _ := k.(*rsa.PrivateKey)
	return key
}

// signAssertions signs again, with the real key, each assertion in the
// request that a stand-in key signed: a bearer token, or an assertion
// field of a form body. What it signed holds real values, so a placeholder
// takes its place while the request is checked as the sandbox sent it:
// signAssertions returns the body to go on with and the signed assertion
// of each placeholder, which placeAssertions puts in.
func (h *handler) signAssertions(out *http.Request, body []byte) ([]byte, map[string]string, *blocked) {
	signed := map[string]string{}
	hold := func(tok string) string {
		var nonce [12]byte
		rand.Read(nonce[:])
		ph := "signed-assertion-" + hex.EncodeToString(nonce[:])
		signed[ph] = tok
		return ph
	}
	for _, v := range out.Header.Values("Authorization") {
		if len(v) > 7 && strings.EqualFold(v[:7], "bearer ") {
			tok, blk := h.signAssertion(strings.TrimSpace(v[7:]))
			if blk != nil {
				return nil, nil, blk
			}
			if tok != "" {
				out.Header.Set("Authorization", "Bearer "+hold(tok))
			}
		}
	}
	if !isForm(out.Header) {
		return body, signed, nil
	}
	text := string(body)
	spans := formSpans(text, assertionFields)
	for i := len(spans) - 1; i >= 0; i-- {
		tok, blk := h.signAssertion(text[spans[i][0]:spans[i][1]])
		if blk != nil {
			return nil, nil, blk
		}
		if tok != "" {
			text = text[:spans[i][0]] + hold(tok) + text[spans[i][1]:]
		}
	}
	return []byte(text), signed, nil
}

// placeAssertions puts the signed assertions where their placeholders
// stand, in the request about to leave.
func placeAssertions(out *http.Request, body []byte, signed map[string]string) []byte {
	for ph, tok := range signed {
		if v := out.Header.Get("Authorization"); strings.Contains(v, ph) {
			out.Header.Set("Authorization", strings.Replace(v, ph, tok, 1))
		}
		body = bytes.Replace(body, []byte(ph), []byte(tok), 1)
	}
	return body
}

// signAssertion returns tok signed with the real key, when tok is a JWT
// (RS256) that the stand-in of a key signed and the key may sign toward
// the host; "" when tok is no such JWT.
func (h *handler) signAssertion(tok string) (string, *blocked) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 || !strings.HasPrefix(tok, "eyJ") {
		return "", nil
	}
	var dec [3][]byte
	for i, p := range parts {
		var err error
		if dec[i], err = base64.RawURLEncoding.DecodeString(p); err != nil {
			return "", nil
		}
	}
	var hdr struct {
		Alg string `json:"alg"`
	}
	if json.Unmarshal(dec[0], &hdr) != nil || hdr.Alg != "RS256" {
		return "", nil
	}
	st := h.e.cfg.Store
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	var key store.Entry
	found := false
	for _, sd := range st.AllStandins() {
		if sd.Key == "" {
			continue
		}
		if k := rsaKey([]byte(sd.KeyPEM)); k != nil && rsa.VerifyPKCS1v15(&k.PublicKey, crypto.SHA256, sum[:], dec[2]) == nil {
			if key, found = st.InScope(sd.Key); found {
				break
			}
		}
	}
	if !found {
		return "", nil
	}
	host := h.d.Host
	if !signsFor(st.Bindings(key.ID), host) && !h.rules.approved(key.ID, host, PosSign) {
		const reason = "a key signs an assertion unasked only toward the host its mounted credential file is for"
		h.e.cfg.Log.Warn("assertion: blocked", "marker_id", key.ID, "host_sha256", hashed(host), "reason", reason)
		return "", &blocked{reason: reason, queue: true, id: key.ID, pos: PosSign}
	}
	real := rsaKey(store.PEMValue(key.Value))
	if real == nil {
		return "", &blocked{reason: "the real key can't sign as the assertion's header says (RS256)"}
	}
	// The markers in the header and the claims: the values of the key's own
	// credential file go with it; any other as a marker in base64 does.
	for i := 0; i < 2; i++ {
		text := string(dec[i])
		var b strings.Builder
		last := 0
		for _, m := range standin.FindAll(st, text) {
			if !st.Registered(m.ID) {
				continue
			}
			e, ok := st.InScope(m.ID)
			if !ok || e.Type != m.Type {
				return "", &blocked{reason: "marker not issued in this container"}
			}
			if !signsFor(st.Bindings(e.ID), host) {
				own := e.Source == store.SourceResponse && e.Ref == host || st.BoundHost(e.ID, host)
				v := h.rules.b64(e, host, own)
				h.logDecision("marker in request (assertion)", m.ID, e.Type, PosBody, v)
				if !v.allow {
					id := m.ID
					if own {
						id = ""
					}
					return "", &blocked{reason: v.reason, queue: v.queue, id: id, pos: PosBodyB64}
				}
			}
			val, ok := escape(h.sentAs(e, text, m.Start, m.End, escJSON), escJSON)
			if !ok {
				return "", &blocked{reason: "the value can't be placed in this field safely"}
			}
			h.resolveSwept(e)
			h.sent(e, text, m.Start, m.End)
			b.WriteString(text[last:m.Start])
			b.WriteString(val)
			last = m.End
		}
		if last > 0 {
			b.WriteString(text[last:])
			parts[i] = base64.RawURLEncoding.EncodeToString([]byte(b.String()))
		}
	}
	sum = sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	sig, err := rsa.SignPKCS1v15(rand.Reader, real, crypto.SHA256, sum[:])
	if err != nil {
		return "", &blocked{reason: "the assertion could not be signed"}
	}
	h.e.cfg.Log.Info("assertion signed with the real key", "marker_id", key.ID, "host_sha256", hashed(host))
	return parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}
