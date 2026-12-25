package egress

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"redactproxy/internal/standin"
	"redactproxy/internal/store"
)

// AWS Signature Version 4. A request to AWS carries no secret: it is signed
// with one. The sandbox holds a marker where the secret key would be and
// signs with that, so the signature it sends is worth nothing. The proxy
// knows which key ID the secret belongs to (store.KeyPair), checks that the
// signature was made with that secret's marker — only who holds the marker
// may have a request signed, so no request is signed for a key the sandbox
// was never given — and signs the request again with the real secret, as it
// leaves: after its markers were put back.
//
// Unasked, that happens only for a key from a credential file the user
// mounted, toward the provider's own hosts (sigV4Host), and for a key the
// provider issued in answer to a request such a key signed (a role's
// temporary key): the same identity, one step on. Any other key or
// host asks the user (an approval to sign, PosSigV4: it never lets the
// secret itself go anywhere).
//
// Three forms are signed again: the Authorization header, a presigned URL
// (X-Amz-Signature in the query), and an EKS token, which is a presigned
// STS URL in a bearer token.

const (
	sigV4Alg      = "AWS4-HMAC-SHA256"
	sigV4Unsigned = "UNSIGNED-PAYLOAD"
	// sigV4Trailer is the payload of an upload S3 takes in chunks, unsigned,
	// with a checksum after them (Content-Encoding: aws-chunked).
	sigV4Trailer   = "STREAMING-UNSIGNED-PAYLOAD-TRAILER"
	eksTokenPrefix = "k8s-aws-v1."
	// eksClusterHeader is the header an EKS token's signature covers: the
	// name of the cluster the token is for.
	eksClusterHeader = "x-k8s-aws-id"
)

// sigV4Host reports whether host is AWS's: where a mounted key signs
// unasked.
func sigV4Host(host string) bool {
	for _, re := range providerHosts["aws-sigv4"] {
		if re.MatchString(host) {
			return true
		}
	}
	return false
}

// sigV4Scope is what a signature is good for: a day, a region, a service.
type sigV4Scope struct{ day, region, service string }

func (s sigV4Scope) String() string {
	return s.day + "/" + s.region + "/" + s.service + "/aws4_request"
}

var sigV4ScopeRE = regexp.MustCompile(`^([^/]*)/(\d{8})/([a-z0-9-]{1,40})/([a-z0-9-]{1,40})/aws4_request$`)

// sigV4Credential splits a credential, "key ID/day/region/service/aws4_request".
func sigV4Credential(c string) (keyID string, sc sigV4Scope, ok bool) {
	m := sigV4ScopeRE.FindStringSubmatch(c)
	if m == nil {
		return "", sc, false
	}
	return m[1], sigV4Scope{m[2], m[3], m[4]}, true
}

func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// sigV4Sign signs a canonical request, made at time (an X-Amz-Date), with
// secret.
func sigV4Sign(secret string, sc sigV4Scope, time, canonical string) string {
	k := hmacSHA256([]byte("AWS4"+secret), sc.day)
	k = hmacSHA256(k, sc.region)
	k = hmacSHA256(k, sc.service)
	k = hmacSHA256(k, "aws4_request")
	return hex.EncodeToString(hmacSHA256(k, sigV4Alg+"\n"+time+"\n"+sc.String()+"\n"+sha256Hex([]byte(canonical))))
}

// awsEscape percent-encodes s as SigV4 wants it: every byte but the
// unreserved ones, and "/" where it is kept.
func awsEscape(s string, keepSlash bool) string {
	const hexDigits = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case 'A' <= c && c <= 'Z', 'a' <= c && c <= 'z', '0' <= c && c <= '9', c == '-', c == '_', c == '.', c == '~', c == '/' && keepSlash:
			b.WriteByte(c)
		default:
			b.WriteByte('%')
			b.WriteByte(hexDigits[c>>4])
			b.WriteByte(hexDigits[c&15])
		}
	}
	return b.String()
}

// How a client writes the path it signs. S3 signs the path as it is sent;
// every other service signs it encoded once more. A client is taken at the
// way its signature checks out, and its request is signed again that way.
const (
	pathAsSent  = iota // as on the request line
	pathEncoded        // decoded and encoded once
	pathTwice          // the request line's path, encoded again
)

func sigV4Path(escaped string, mode int) string {
	if escaped == "" {
		escaped = "/"
	}
	switch mode {
	case pathEncoded:
		if p, err := url.PathUnescape(escaped); err == nil {
			return awsEscape(p, true)
		}
	case pathTwice:
		return awsEscape(escaped, true)
	}
	return escaped
}

// sigV4Param is one parameter of a query, as it is written.
type sigV4Param struct{ k, v string }

func sigV4Params(raw string) []sigV4Param {
	var out []sigV4Param
	for _, p := range strings.Split(raw, "&") {
		if p == "" {
			continue
		}
		k, v, _ := strings.Cut(p, "=")
		out = append(out, sigV4Param{k, v})
	}
	return out
}

func sigV4RawQuery(ps []sigV4Param) string {
	parts := make([]string, len(ps))
	for i, p := range ps {
		parts[i] = p.k + "=" + p.v
	}
	return strings.Join(parts, "&")
}

// value returns the decoded value of the parameter named k.
func sigV4Value(ps []sigV4Param, k string) string {
	for _, p := range ps {
		if p.k == k {
			if v, err := url.QueryUnescape(p.v); err == nil {
				return v
			}
		}
	}
	return ""
}

// sigV4Query is the canonical form of a query: each name and value encoded
// the one way, sorted by name, then value. The signature itself is no part
// of it.
func sigV4Query(ps []sigV4Param) string {
	var out []sigV4Param
	for _, p := range ps {
		if p.k == "X-Amz-Signature" {
			continue
		}
		k, v := p.k, p.v
		if d, err := url.PathUnescape(k); err == nil {
			k = d
		}
		if d, err := url.PathUnescape(v); err == nil {
			v = d
		}
		out = append(out, sigV4Param{awsEscape(k, false), awsEscape(v, false)})
	}
	slices.SortFunc(out, func(a, b sigV4Param) int {
		if c := strings.Compare(a.k, b.k); c != 0 {
			return c
		}
		return strings.Compare(a.v, b.v)
	})
	return sigV4RawQuery(out)
}

// sigV4Canonical is the canonical request a signature is made over. header
// gives a signed header's value; false when one is missing.
func sigV4Canonical(method, path string, query []sigV4Param, signed []string, header func(string) (string, bool), payload string) (string, bool) {
	var b strings.Builder
	b.WriteString(method + "\n" + path + "\n" + sigV4Query(query) + "\n")
	for _, name := range signed {
		v, ok := header(name)
		if !ok {
			return "", false
		}
		b.WriteString(name + ":" + strings.Join(strings.Fields(v), " ") + "\n")
	}
	b.WriteString("\n" + strings.Join(signed, ";") + "\n" + payload)
	return b.String(), true
}

// sigV4Headers gives the headers of r as they are signed, with host for
// its Host. The length is the header's, or the body's when the client's
// header didn't come along.
func sigV4Headers(r *http.Request, host string, length int) func(string) (string, bool) {
	return func(name string) (string, bool) {
		vs := r.Header.Values(name)
		switch {
		case name == "host":
			return host, true
		case name == "content-length" && len(vs) == 0:
			return strconv.Itoa(length), true
		case len(vs) == 0:
			return "", false
		}
		trimmed := make([]string, len(vs))
		for i, v := range vs {
			trimmed[i] = strings.TrimSpace(v)
		}
		return strings.Join(trimmed, ","), true
	}
}

// sigV4 is a signed request the proxy signs again once it is ready to
// leave.
type sigV4 struct {
	form   int
	pair   store.KeyPair
	keyID  string // the real key ID
	secret string // the real secret
	token  string // the real session token, where the request carried its marker
	path   int    // pathAsSent, …
	// unsigned: a presigned URL whose signature covers no body.
	unsigned bool
	// An EKS token: the presigned URL in it, and the cluster it is for.
	eksHost  string
	eksQuery []sigV4Param
	cluster  string
}

const (
	sigV4InHeader = iota
	sigV4InQuery
	sigV4InToken
)

// sigV4Key resolves a credential's key ID as the sandbox wrote it (a
// marker; the ID itself where the sandbox has it) to the signing key it
// belongs to, with the secret's entry and the real key ID.
func (h *handler) sigV4Key(written string) (p store.KeyPair, secret store.Entry, keyID string, ok bool) {
	st := h.e.cfg.Store
	id, keyID := written, written
	if ms := standin.FindAll(st, written); len(ms) == 1 && ms[0].Start == 0 && ms[0].End == len(written) {
		e, ok := st.InScope(ms[0].ID)
		if !ok || e.Type != ms[0].Type {
			return p, secret, "", false
		}
		id, keyID = e.ID, e.Value
	} else if hits := h.e.cfg.Engine.KnownHits(written); len(hits) == 1 && hits[0].Start == 0 && hits[0].End == len(written) {
		id = hits[0].ID
	}
	if p, ok = st.KeyPair(id); !ok {
		return p, secret, "", false
	}
	secret, ok = st.InScope(p.Secret)
	return p, secret, keyID, ok
}

// signedWith returns what the sandbox may have signed with where secret belongs: its
// marker, the value itself (at 1) and its stand-in.
func (h *handler) signedWith(secret store.Entry) []string {
	with := []string{secret.Marker(), secret.Value}
	if a, ok := h.e.cfg.Store.Alias(secret.ID); ok {
		with = append(with, a)
	}
	return with
}

// sigV4Token reports whether written is the marker of p's session token,
// and gives the token.
func (h *handler) sigV4Token(p store.KeyPair, written string) (string, bool) {
	ms := standin.FindAll(h.e.cfg.Store, written)
	if p.Token == "" || len(ms) != 1 || ms[0].Start != 0 || ms[0].End != len(written) || ms[0].ID != p.Token {
		return "", false
	}
	e, ok := h.e.cfg.Store.InScope(p.Token)
	return e.Value, ok
}

// PosSigV4 is the position of an approval to sign requests with a key: it
// lets the key sign toward the host, and its secret go nowhere. An approval
// of the secret in a field doesn't count, nor this one for a field.
const PosSigV4 = "sigv4"

// sigV4Allowed decides whether p signs a request to this host: unasked a
// mounted file's key, or one issued under it, toward its provider (the
// caller says whether the host is that); anything else by approval.
func (h *handler) sigV4Allowed(p store.KeyPair, secret store.Entry, provider bool) *blocked {
	e, d := h.e, h.d
	unasked := provider && e.cfg.Store.KeySignsUnasked(p.KeyID)
	if unasked && sigV4Host(d.Host) {
		h.signedBy = p.KeyID
	}
	if unasked || e.cfg.Store.Approved(secret.ID, d.Host, PosSigV4) {
		e.cfg.Log.Info("request signed with its key", "marker_id", secret.ID, "host_sha256", hashed(d.Host))
		return nil
	}
	const reason = "a signing key signs unasked only from a mounted credential file, or issued under such a key, toward its provider's hosts"
	denied := e.cfg.Store.Queue(store.Approval{ID: secret.ID, Host: d.Host, Position: PosSigV4, Reason: reason})
	if err := e.cfg.Store.Flush(); err != nil {
		e.cfg.Log.Error("marker store flush failed", "err", err)
	}
	return &blocked{reason: reason + asked(denied)}
}

var (
	errSigV4Forged  = &blocked{reason: "the request's AWS signature was not made with the marker of its key"}
	errSigV4Chunked = &blocked{reason: "an upload whose chunks are signed one by one can't be signed again"}
	errSigV4Rewrite = &blocked{reason: "the signed request could not be rewritten"}
)

// sigV4Open looks at a request as the sandbox sent it. One signed with the
// marker of a key the proxy knows is checked, and what of the key it
// carries is taken off, so the rules for markers see the rest of it only;
// sigV4Close signs it. Any other request is none of this file's business:
// nil and no block. The body comes back as it is to be checked and sent:
// without S3's chunk framing, where it had one.
func (h *handler) sigV4Open(out *http.Request, body []byte) (*sigV4, []byte, *blocked) {
	auth := out.Header.Values("Authorization")
	ps := sigV4Params(out.URL.RawQuery)
	var s *sigV4
	var blk *blocked
	switch {
	case len(auth) == 1 && strings.HasPrefix(auth[0], sigV4Alg+" "):
		return h.sigV4OpenHeader(out, body, auth[0])
	case len(auth) == 1 && strings.HasPrefix(auth[0], "Bearer "+eksTokenPrefix):
		s, blk = h.sigV4OpenToken(out, auth[0])
	case len(auth) == 0 && sigV4Value(ps, "X-Amz-Algorithm") == sigV4Alg && sigV4Value(ps, "X-Amz-Signature") != "":
		s, blk = h.sigV4OpenQuery(out, body, ps)
	}
	return s, body, blk
}

// awsUnchunk takes S3's framing off a body: chunks of "size in hex, CRLF,
// data, CRLF", the last of size 0, then trailer lines.
func awsUnchunk(b []byte) ([]byte, bool) {
	var out []byte
	for {
		line, rest, ok := bytes.Cut(b, []byte("\r\n"))
		size, _, _ := strings.Cut(string(line), ";")
		n, err := strconv.ParseUint(size, 16, 31)
		switch {
		case !ok || err != nil:
			return nil, false
		case n == 0:
			return out, bytes.HasSuffix(rest, []byte("\r\n")) || len(rest) == 0
		case uint64(len(rest)) < n+2 || string(rest[n:n+2]) != "\r\n":
			return nil, false
		}
		out, b = append(out, rest[:n]...), rest[n+2:]
	}
}

// sigV4Authorization splits an Authorization header's value.
func sigV4Authorization(v string) (credential string, signed []string, sig string, ok bool) {
	for _, f := range strings.Split(strings.TrimPrefix(v, sigV4Alg+" "), ",") {
		k, val, _ := strings.Cut(strings.TrimSpace(f), "=")
		switch k {
		case "Credential":
			credential = val
		case "SignedHeaders":
			signed = strings.Split(val, ";")
		case "Signature":
			sig = val
		}
	}
	return credential, signed, sig, credential != "" && len(signed) > 0 && sig != ""
}

// sigV4Check finds how a signature was made: with which of the secrets,
// over which form of the path and which of the payloads. canonical builds
// the canonical request of a path form and a payload.
func sigV4Check(sig string, sc sigV4Scope, time string, secrets, payloads []string, s3 bool, canonical func(path int, payload string) (string, bool)) (secret, path, payload int, ok bool) {
	paths := []int{pathTwice, pathAsSent, pathEncoded}
	if s3 {
		paths = []int{pathAsSent, pathEncoded, pathTwice}
	}
	for _, path = range paths {
		for payload = range payloads {
			c, ok := canonical(path, payloads[payload])
			if !ok {
				return 0, 0, 0, false
			}
			for secret = range secrets {
				if hmac.Equal([]byte(sigV4Sign(secrets[secret], sc, time, c)), []byte(sig)) {
					return secret, path, payload, true
				}
			}
		}
	}
	return 0, 0, 0, false
}

func (h *handler) sigV4OpenHeader(out *http.Request, body []byte, auth string) (*sigV4, []byte, *blocked) {
	credential, signed, sig, ok := sigV4Authorization(auth)
	written, sc, ok2 := sigV4Credential(credential)
	if !ok || !ok2 {
		return nil, body, nil
	}
	p, secret, keyID, ok := h.sigV4Key(written)
	if !ok {
		return nil, body, nil
	}
	payload := out.Header.Get("X-Amz-Content-Sha256")
	hdr := sigV4Headers(out, out.Host, len(body))
	switch {
	case payload == sigV4Trailer:
		// The frame's own header didn't come along (the body is sent on
		// decoded), and is one the client signed.
		plain := hdr
		hdr = func(name string) (string, bool) {
			if v, ok := plain(name); ok || name != "content-encoding" {
				return v, ok
			}
			return "aws-chunked", true
		}
	case strings.HasPrefix(payload, "STREAMING-"):
		return nil, nil, errSigV4Chunked
	case payload == "":
		payload = sha256Hex(body)
	}
	ps := sigV4Params(out.URL.RawQuery)
	which, path, _, ok := sigV4Check(sig, sc, out.Header.Get("X-Amz-Date"), h.signedWith(secret), []string{payload}, sc.service == "s3",
		func(path int, payload string) (string, bool) {
			return sigV4Canonical(out.Method, sigV4Path(out.URL.EscapedPath(), path), ps, signed, hdr, payload)
		})
	switch {
	case !ok:
		return nil, nil, errSigV4Forged
	case which == 1:
		return nil, body, nil // signed with the secret itself: nothing to sign again
	}
	if blk := h.sigV4Allowed(p, secret, sigV4Host(h.d.Host)); blk != nil {
		return nil, nil, blk
	}
	if payload == sigV4Trailer {
		// The body goes on plain, signed with its hash, and without the
		// checksum that came after it: S3 asks for none.
		if body, ok = awsUnchunk(body); !ok {
			return nil, nil, &blocked{reason: "an upload in chunks that can't be read"}
		}
		out.Header.Set("X-Amz-Content-Sha256", sha256Hex(body))
		for _, k := range []string{"X-Amz-Trailer", "X-Amz-Decoded-Content-Length", "X-Amz-Sdk-Checksum-Algorithm"} {
			out.Header.Del(k)
		}
	}
	s := &sigV4{form: sigV4InHeader, pair: p, keyID: keyID, secret: secret.Value, path: path}
	// The key ID's marker and the token's go off; the rest stays for the
	// rules to see, and is signed as they leave it.
	out.Header.Set("Authorization", strings.Replace(auth, "Credential="+written+"/", "Credential=/", 1))
	if t, ok := h.sigV4Token(p, out.Header.Get("X-Amz-Security-Token")); ok {
		s.token = t
		out.Header.Del("X-Amz-Security-Token")
	}
	return s, body, nil
}

func (h *handler) sigV4OpenQuery(out *http.Request, body []byte, ps []sigV4Param) (*sigV4, *blocked) {
	written, sc, ok := sigV4Credential(sigV4Value(ps, "X-Amz-Credential"))
	if !ok {
		return nil, nil
	}
	p, secret, keyID, ok := h.sigV4Key(written)
	if !ok {
		return nil, nil
	}
	payloads := []string{sha256Hex(body), sigV4Unsigned}
	if v := out.Header.Get("X-Amz-Content-Sha256"); v != "" {
		payloads = []string{v}
	}
	hdr := sigV4Headers(out, out.Host, len(body))
	signed := strings.Split(sigV4Value(ps, "X-Amz-SignedHeaders"), ";")
	which, path, payload, ok := sigV4Check(sigV4Value(ps, "X-Amz-Signature"), sc, sigV4Value(ps, "X-Amz-Date"),
		h.signedWith(secret), payloads, sc.service == "s3",
		func(path int, payload string) (string, bool) {
			return sigV4Canonical(out.Method, sigV4Path(out.URL.EscapedPath(), path), ps, signed, hdr, payload)
		})
	switch {
	case !ok:
		return nil, errSigV4Forged
	case which == 1:
		return nil, nil
	}
	if blk := h.sigV4Allowed(p, secret, sigV4Host(h.d.Host)); blk != nil {
		return nil, blk
	}
	s := &sigV4{form: sigV4InQuery, pair: p, keyID: keyID, secret: secret.Value, path: path, unsigned: payloads[payload] == sigV4Unsigned}
	var rest []sigV4Param
	for _, q := range ps {
		switch q.k {
		case "X-Amz-Signature":
			continue
		case "X-Amz-Credential":
			q.v = awsEscape("/"+sc.String(), false)
		case "X-Amz-Security-Token":
			if t, ok := h.sigV4Token(p, sigV4Value(ps, q.k)); ok {
				s.token = t
				continue
			}
		}
		rest = append(rest, q)
	}
	out.URL.RawQuery = sigV4RawQuery(rest)
	return s, nil
}

// An EKS token's URL: STS's GetCallerIdentity, presigned, and nothing
// else. What of it the proxy sends on is only what these let through.
var (
	eksParamREs = map[string]*regexp.Regexp{
		"Action":               regexp.MustCompile(`^GetCallerIdentity$`),
		"Version":              regexp.MustCompile(`^2011-06-15$`),
		"X-Amz-Algorithm":      regexp.MustCompile(`^` + sigV4Alg + `$`),
		"X-Amz-Credential":     regexp.MustCompile(`^[^/]+/\d{8}/[a-z0-9-]{1,40}/sts/aws4_request$`),
		"X-Amz-Date":           regexp.MustCompile(`^\d{8}T\d{6}Z$`),
		"X-Amz-Expires":        regexp.MustCompile(`^\d{1,6}$`),
		"X-Amz-SignedHeaders":  regexp.MustCompile(`^host;` + eksClusterHeader + `$`),
		"X-Amz-Security-Token": regexp.MustCompile(`^\S+$`),
		"X-Amz-Signature":      regexp.MustCompile(`^[0-9a-f]{64}$`),
	}
	eksHostRE = regexp.MustCompile(`^sts(?:\.[a-z0-9-]+)?\.amazonaws\.com(?:\.cn)?$`)
)

func (h *handler) sigV4OpenToken(out *http.Request, auth string) (*sigV4, *blocked) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(strings.TrimPrefix(auth, "Bearer "+eksTokenPrefix), "="))
	if err != nil {
		return nil, nil
	}
	u, err := url.Parse(string(raw))
	if err != nil {
		return nil, nil
	}
	ps := sigV4Params(u.RawQuery)
	written, sc, ok := sigV4Credential(sigV4Value(ps, "X-Amz-Credential"))
	if !ok {
		return nil, nil
	}
	p, secret, keyID, ok := h.sigV4Key(written)
	if !ok {
		return nil, nil
	}
	if u.Scheme != "https" || !eksHostRE.MatchString(u.Host) || !sigV4Host(u.Host) || u.Path != "/" && u.Path != "" {
		return nil, &blocked{reason: "an EKS token that is no presigned STS request"}
	}
	seen := map[string]bool{}
	for _, q := range ps {
		re := eksParamREs[q.k]
		if re == nil || seen[q.k] || !re.MatchString(sigV4Value(ps, q.k)) {
			return nil, &blocked{reason: "an EKS token that is no presigned STS request"}
		}
		seen[q.k] = true
	}
	cluster, ok := h.e.cfg.Store.SignedName(h.d.Host)
	if !ok {
		return nil, &blocked{reason: "an EKS token goes only to a cluster a mounted kubeconfig names with its server"}
	}
	hdr := func(name string) (string, bool) {
		if name == eksClusterHeader {
			return cluster, true
		}
		return u.Host, name == "host"
	}
	payloads := []string{sha256Hex(nil), sigV4Unsigned}
	which, _, payload, ok := sigV4Check(sigV4Value(ps, "X-Amz-Signature"), sc, sigV4Value(ps, "X-Amz-Date"),
		h.signedWith(secret), payloads, true,
		func(_ int, payload string) (string, bool) {
			return sigV4Canonical(http.MethodGet, "/", ps, []string{"host", eksClusterHeader}, hdr, payload)
		})
	switch {
	case !ok:
		return nil, &blocked{reason: "the EKS token was not signed with the marker of its key, or not for this cluster"}
	case which == 1:
		return nil, nil
	}
	// The cluster is the one a mounted kubeconfig names, and the token's
	// STS is AWS's: a mounted key signs for it unasked.
	if blk := h.sigV4Allowed(p, secret, true); blk != nil {
		return nil, blk
	}
	s := &sigV4{form: sigV4InToken, pair: p, keyID: keyID, secret: secret.Value, unsigned: payloads[payload] == sigV4Unsigned,
		eksHost: u.Host, cluster: cluster}
	for _, q := range ps {
		switch q.k {
		case "X-Amz-Signature":
			continue
		case "X-Amz-Credential":
			q.v = awsEscape(keyID+"/"+sc.String(), false)
		case "X-Amz-Security-Token":
			t, ok := h.sigV4Token(p, sigV4Value(ps, q.k))
			if !ok {
				return nil, &blocked{reason: "an EKS token with a session token that isn't its key's"}
			}
			q.v = awsEscape(t, false)
		}
		s.eksQuery = append(s.eksQuery, q)
	}
	out.Header.Del("Authorization")
	return s, nil
}

// upstreamHost is the Host the request goes on with.
func (h *handler) upstreamHost() string {
	if (h.scheme == "https" && h.d.Port == 443) || (h.scheme == "http" && h.d.Port == 80) {
		return h.d.Host
	}
	return net.JoinHostPort(h.d.Host, strconv.Itoa(int(h.d.Port)))
}

var sha256HexRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// sigV4Close signs the request as it leaves, body included, with the real
// key. A header the proxy doesn't send on as it came is signed no more.
func (h *handler) sigV4Close(out *http.Request, body []byte, s *sigV4) *blocked {
	if s.form == sigV4InToken {
		sc := sigV4Scope{}
		_, sc, _ = sigV4Credential(sigV4Value(s.eksQuery, "X-Amz-Credential"))
		hdr := func(name string) (string, bool) {
			if name == eksClusterHeader {
				return s.cluster, true
			}
			return s.eksHost, name == "host"
		}
		payload := sha256Hex(nil)
		if s.unsigned {
			payload = sigV4Unsigned
		}
		c, _ := sigV4Canonical(http.MethodGet, "/", s.eksQuery, []string{"host", eksClusterHeader}, hdr, payload)
		sig := sigV4Sign(s.secret, sc, sigV4Value(s.eksQuery, "X-Amz-Date"), c)
		u := "https://" + s.eksHost + "/?" + sigV4RawQuery(s.eksQuery) + "&X-Amz-Signature=" + sig
		out.Header.Set("Authorization", "Bearer "+eksTokenPrefix+base64.RawURLEncoding.EncodeToString([]byte(u)))
		return nil
	}
	if s.token != "" && s.form == sigV4InHeader {
		out.Header.Set("X-Amz-Security-Token", s.token)
	}
	payload := sha256Hex(body)
	if v := out.Header.Get("X-Amz-Content-Sha256"); sha256HexRE.MatchString(v) {
		out.Header.Set("X-Amz-Content-Sha256", payload)
	} else if v != "" {
		payload = v
	} else if s.unsigned {
		payload = sigV4Unsigned
	}
	// The proxy sends the body on with its own length, and asks for an
	// encoding of its own.
	out.Header.Del("Content-Length")
	hdr := sigV4Headers(out, h.upstreamHost(), len(body))
	sent := func(signed []string) []string {
		return slices.DeleteFunc(signed, func(name string) bool {
			_, ok := hdr(name)
			return !ok || name == "accept-encoding"
		})
	}
	path := sigV4Path(out.URL.EscapedPath(), s.path)
	if s.form == sigV4InQuery {
		ps := sigV4Params(out.URL.RawQuery)
		_, sc, ok := sigV4Credential(sigV4Value(ps, "X-Amz-Credential"))
		if !ok {
			return errSigV4Rewrite
		}
		for i := range ps {
			if ps[i].k == "X-Amz-Credential" {
				ps[i].v = awsEscape(s.keyID+"/"+sc.String(), false)
			}
		}
		if s.token != "" {
			ps = append(ps, sigV4Param{"X-Amz-Security-Token", awsEscape(s.token, false)})
		}
		c, ok := sigV4Canonical(out.Method, path, ps, sent(strings.Split(sigV4Value(ps, "X-Amz-SignedHeaders"), ";")), hdr, payload)
		if !ok {
			return errSigV4Rewrite
		}
		ps = append(ps, sigV4Param{"X-Amz-Signature", sigV4Sign(s.secret, sc, sigV4Value(ps, "X-Amz-Date"), c)})
		out.URL.RawQuery = sigV4RawQuery(ps)
		return nil
	}
	credential, signed, _, ok := sigV4Authorization(out.Header.Get("Authorization"))
	_, sc, ok2 := sigV4Credential(credential)
	if !ok || !ok2 {
		return errSigV4Rewrite
	}
	signed = sent(signed)
	c, ok := sigV4Canonical(out.Method, path, sigV4Params(out.URL.RawQuery), signed, hdr, payload)
	if !ok {
		return errSigV4Rewrite
	}
	out.Header.Set("Authorization", sigV4Alg+" Credential="+s.keyID+"/"+sc.String()+", SignedHeaders="+strings.Join(signed, ";")+
		", Signature="+sigV4Sign(s.secret, sc, out.Header.Get("X-Amz-Date"), c))
	return nil
}

// A signing key in a response: STS's Credentials, SSO's roleCredentials,
// an instance's or a container's own, as JSON or XML.
var (
	issuedKeyIDRE  = regexp.MustCompile(`(?i)(?:"AccessKeyId"\s*:\s*"|<AccessKeyId>)([^"<\\\s]+)`)
	issuedSecretRE = regexp.MustCompile(`(?i)(?:"Secret(?:Access)?Key"\s*:\s*"|<SecretAccessKey>)([^"<\\\s]+)`)
	issuedTokenRE  = regexp.MustCompile(`(?i)(?:"(?:Session)?Token"\s*:\s*"|<SessionToken>)([^"<\\\s]+)`)
)

// learnKeyPairs pairs the parts of the signing keys a response issued
// (text, before it was redacted), so that a request the sandbox signs with
// one's marker can be signed with the key. A key AWS issued in answer to a
// request a mounted file's key signed is issued under that key and signs
// as it does; any other signs once the user approved it.
func (h *handler) learnKeyPairs(text string) {
	if !strings.Contains(strings.ToLower(text), "accesskeyid") {
		return
	}
	ids, secrets, tokens := issuedKeyIDRE.FindAllStringSubmatch(text, -1), issuedSecretRE.FindAllStringSubmatch(text, -1), issuedTokenRE.FindAllStringSubmatch(text, -1)
	if len(ids) == 0 || len(ids) != len(secrets) || len(tokens) != 0 && len(tokens) != len(ids) {
		return // which part goes with which can't be told
	}
	known := func(v string) (string, bool) {
		for _, hit := range h.e.cfg.Engine.KnownHits(v) {
			if hit.Start == 0 && hit.End == len(v) && !hit.Large {
				return hit.ID, true
			}
		}
		return "", false
	}
	for i := range ids {
		p := store.KeyPair{KeyID: ids[i][1], Ref: h.d.Host, Under: h.signedBy}
		var ok bool
		if p.Secret, ok = known(secrets[i][1]); !ok {
			continue
		}
		if id, ok := known(p.KeyID); ok {
			p.KeyID = id
		}
		if len(tokens) > 0 {
			p.Token, _ = known(tokens[i][1])
		}
		h.e.cfg.Store.AddKeyPair(p)
	}
}
