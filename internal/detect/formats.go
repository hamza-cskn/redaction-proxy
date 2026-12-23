package detect

import (
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"strings"

	"redactproxy/internal/marker"
)

// Formats from the §10.2 table without a generic shape: credential file
// formats, age keys, JWK members and DER structures in base64.

func formatRules() []rule {
	return []rule{
		// Providers' keys that gitleaks has no rule for, or only under the
		// provider's name. Mapbox's pk.… is public: a page has it.
		{name: "notion-token", typ: marker.Token, prio: 90, check: tokenOK, keywords: []string{"secret_", "ntn_"},
			re: re(`secret_[A-Za-z0-9]{43}|ntn_[A-Za-z0-9]{40,}`)},
		{name: "supabase-key", typ: marker.APIKey, prio: 90, check: tokenOK, keywords: []string{"sb_secret_", "sbp_"},
			re: re(`sb_secret_[A-Za-z0-9_\-]{20,}|sbp_[0-9a-f]{40}`)},
		{name: "braintree-token", typ: marker.Token, prio: 90, check: tokenOK, keywords: []string{"access_token$"},
			re: re(`access_token\$(?:production|sandbox)\$[0-9a-z]{16}\$[0-9a-f]{32}`)},
		{name: "mapbox-token", typ: marker.Token, prio: 90, check: tokenOK, keywords: []string{"k.eyj"},
			re: re(`[st]k\.eyJ[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}`)},
		{name: "doppler-token", typ: marker.Token, prio: 90, check: tokenOK, keywords: []string{"dp."},
			re: re(`dp\.(?:pt|ct|sa|scim|audit|st(?:\.[a-z0-9_\-]{2,35})?)\.[A-Za-z0-9]{40,44}`)},
		// Azure: a personal access token of DevOps says so near its end, and
		// a storage account's or a database's key stands in a connection
		// string. The signature of a shared URL opens what the URL names.
		{name: "azure-devops-token", typ: marker.Token, prio: 90, check: tokenOK, keywords: []string{"azdo"},
			re: re(`[A-Za-z0-9]{76}AZDO[A-Za-z0-9]{4}`)},
		{name: "azure-account-key", typ: marker.APIKey, prio: 90, keywords: []string{"key="}, group: 1,
			check: func(text string, s, e int) bool { return !isPlaceholder(text[s:e]) },
			re:    re(`(?i)\b(?:Account|SharedAccess|Primary|Secondary)Key=([A-Za-z0-9+/]{86}==|[A-Za-z0-9+/]{43}=)`)},
		{name: "azure-signature", typ: marker.APIKey, prio: 90, keywords: []string{"sig="}, group: 1,
			re: re(`[?&;]sig=((?:[A-Za-z0-9_\-+/]|%2[BbFf]){40,}(?:%3[Dd]|=)?)`)},
		{name: "fernet-key", typ: marker.APIKey, prio: 90, keywords: []string{"fernet("}, group: 1,
			re: re(`\bFernet\(\s*(?:key\s*=\s*)?b?["']([A-Za-z0-9_\-]{43}=)["']`)},

		// .pgpass: host:port:database:user:password, one entry per line. The
		// host must hold a letter or a dot, so times like 12:30:45 don't match.
		{name: "pgpass", typ: marker.Password, prio: 72, keywords: []string{":"}, group: 1, check: notWildcard,
			re: re(`(?m)^(?:\*|[A-Za-z0-9_\-]*[A-Za-z.][A-Za-z0-9_.\-]*):(?:\*|\d{1,5}):(?:\*|[^:\s\\]+):(?:\*|[^:\s\\]+):((?:\\.|[^:\s\\])+)[ \t]*\r?$`)},
		// PgBouncer's list of users: "user" "password" on each line, and what
		// else follows. In other text two quoted words are anything, so only
		// in a secret file (scrub.SecretFile, and what auth_file names: fsproj).
		// No other of those has such a line: a comma or a colon stands between.
		{name: "pgbouncer-userlist", prio: 72, profiles: []Profile{ProfileSecretHeavy}, keywords: []string{`"`}, match: matchUserList,
			re: re(`(?m)^[ \t]*(?:[;#]+[ \t]*)?"((?:[^"\r\n]|"")*)"[ \t]*"((?:[^"\r\n]|"")+)"`)},
		// htpasswd and LDAP userPassword schemes.
		{name: "scheme-hash", typ: marker.PasswordHash, prio: 70, keywords: []string{"{"},
			re: re(`\{(?:S?SHA(?:256|384|512)?|S?MD5|CRYPT|PBKDF2(?:-SHA\d+)?)\}[A-Za-z0-9+/.$]{20,}={0,2}`)},
		// /etc/shadow with a traditional DES crypt hash (13 characters). Hashes
		// with a $id$ prefix are found by password-hash.
		{name: "shadow-des", typ: marker.PasswordHash, prio: 70, keywords: []string{":"}, group: 1,
			re: re(`(?m)^[a-z_][a-z0-9_.\-]*\$?:([./A-Za-z0-9]{13})(?::\d*){7}[ \t]*\r?$`)},
		// age identities and recipients (bech32).
		{name: "age-identity", typ: marker.PrivateKey, prio: 100, keywords: []string{"age-secret-key-1", "age-plugin-"},
			re: re(`AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}|AGE-PLUGIN-[A-Z0-9]+-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{20,}`)},
		{name: "age-recipient", typ: marker.PublicKey, prio: 95, keywords: []string{"age1"},
			re: re(`\bage1(?:[a-z0-9]+1)?[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{50,}\b`)},
		// DER in base64 (certificates, keys, PKCS#12), single-line or wrapped at
		// 64 or 76 columns. DER starts with a SEQUENCE (0x30), so its base64
		// starts with "M"; the candidate counts only if it parses.
		{name: "der-base64", prio: 100, match: matchDER,
			re: re(`\bM[A-Za-z0-9+/]{30,}={0,2}`)},
	}
}

func notWildcard(text string, s, e int) bool { return text[s:e] != "*" }

// userHashRE is a password as PostgreSQL stores it. It is as secret as the
// password: a client logs in with the MD5 one, and guesses can be tried
// against a SCRAM one.
var userHashRE = re(`^(?:md5[0-9a-f]{32}|SCRAM-SHA-256\$.+)$`)

// matchUserList takes the password of one of PgBouncer's users, also of one
// that is commented out.
func matchUserList(text string, m []int) (int, int, marker.Type, bool) {
	user, v := text[m[2]:m[3]], text[m[4]:m[5]]
	if defaultPassword(user, v) {
		return 0, 0, "", false
	}
	if userHashRE.MatchString(v) {
		return m[4], m[5], marker.PasswordHash, true
	}
	return m[4], m[5], marker.Password, true
}

// matchDER extends a base64 candidate across wrapped lines and keeps it
// only if the bytes are a certificate, key or PKCS#12 bundle.
func matchDER(text string, m []int) (int, int, marker.Type, bool) {
	s, e := m[0], m[1]
	for w := e - s; (w == 64 || w == 76) && e < len(text); {
		next := e
		if text[next] == '\r' {
			next++
		}
		if next >= len(text) || text[next] != '\n' {
			break
		}
		next++
		end := next
		for end < len(text) && isStdB64(text[end]) {
			end++
		}
		for end < len(text) && text[end] == '=' {
			end++
		}
		if end == next {
			break
		}
		w, e = end-next, end
	}
	t, ok := derType(decodeWrapped(text[s:e]))
	return s, e, t, ok
}

func isStdB64(c byte) bool { return isAlnum(c) || c == '+' || c == '/' }

func decodeWrapped(s string) []byte {
	s = strings.NewReplacer("\r", "", "\n", "").Replace(s)
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		b, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "="))
	}
	if err != nil {
		return nil
	}
	return b
}

// derType reports what a DER structure holds. Only complete, well-formed
// structures count.
func derType(b []byte) (marker.Type, bool) {
	if len(b) < 24 || b[0] != 0x30 {
		return "", false
	}
	if _, err := x509.ParseCertificate(b); err == nil {
		return marker.Certificate, true
	}
	if _, err := x509.ParseCertificateRequest(b); err == nil {
		return marker.Certificate, true
	}
	if _, err := x509.ParsePKCS8PrivateKey(b); err == nil || isPKCS8(b) {
		return marker.PrivateKey, true
	}
	if _, err := x509.ParsePKCS1PrivateKey(b); err == nil {
		return marker.PrivateKey, true
	}
	if _, err := x509.ParseECPrivateKey(b); err == nil {
		return marker.PrivateKey, true
	}
	if _, err := x509.ParsePKIXPublicKey(b); err == nil {
		return marker.PublicKey, true
	}
	if _, err := x509.ParsePKCS1PublicKey(b); err == nil {
		return marker.PublicKey, true
	}
	if isPFX(b) {
		return marker.Certificate, true
	}
	return "", false
}

type algorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

// isPKCS8 recognizes a PKCS#8 PrivateKeyInfo whose algorithm Go can't parse.
func isPKCS8(b []byte) bool {
	var k struct {
		Version    int
		Algorithm  algorithmIdentifier
		PrivateKey []byte
	}
	rest, err := asn1.Unmarshal(b, &k)
	return err == nil && len(rest) == 0 && k.Version <= 1 && len(k.Algorithm.Algorithm) > 0 && len(k.PrivateKey) > 0
}

var (
	oidPKCS7Data       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidPKCS7SignedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
)

// isPFX recognizes a PKCS#12 PFX: version 3 and an authSafe of type data or
// signedData.
func isPFX(b []byte) bool {
	var p struct {
		Version  int
		AuthSafe struct {
			ContentType asn1.ObjectIdentifier
			Content     asn1.RawValue `asn1:"tag:0,explicit,optional"`
		}
		MacData asn1.RawValue `asn1:"optional"`
	}
	rest, err := asn1.Unmarshal(b, &p)
	return err == nil && len(rest) == 0 && p.Version == 3 &&
		(p.AuthSafe.ContentType.Equal(oidPKCS7Data) || p.AuthSafe.ContentType.Equal(oidPKCS7SignedData))
}

// JWK (RFC 7517): within an object with "kty", the private members are
// private key material and n, x, y are the public key (D-02). Objects are
// flat, so a brace-free match finds them.
var (
	jwkObjectRE = re(`\{[^{}]*"kty"\s*:\s*"(?:RSA|EC|OKP|oct)"[^{}]*\}`)
	jwkMemberRE = re(`"(d|p|q|dp|dq|qi|k|n|x|y)"\s*:\s*"([A-Za-z0-9_\-]{16,}={0,2})"`)
)

func jwkMembers(text string) []Finding {
	if !strings.Contains(text, `"kty"`) {
		return nil
	}
	var out []Finding
	for _, o := range jwkObjectRE.FindAllStringIndex(text, -1) {
		obj := text[o[0]:o[1]]
		for _, m := range jwkMemberRE.FindAllStringSubmatchIndex(obj, -1) {
			t := marker.PrivateKey
			switch obj[m[2]:m[3]] {
			case "n", "x", "y":
				t = marker.PublicKey
			}
			out = append(out, Finding{Start: o[0] + m[4], End: o[0] + m[5], Type: t, Rule: "jwk", prio: 100})
		}
	}
	return out
}

// A JSON object can say that it holds a secret, under a key that names
// none ("value"): Terraform marks an output with "sensitive": true and a
// resource's attributes with sensitive_attributes, a parameter store gives
// its "type" as a secret one, and a vault's secret bundle (Azure Key Vault)
// carries the secret's "id", a URL under /secrets/. A "value" key alone
// says nothing. AWS Secrets Manager names the key itself: "SecretString"
// is the secret, unless it holds a JSON document, whose own keys then say
// what in it is one.
var (
	secretTypes = map[string]bool{"secret": true, "securestring": true}
	secretIDRE  = re(`(?i)^(?:https://[^/\s?#]+)?(?:/[^/\s?#]+)*/secrets/[^/\s?#]+(?:/[^/\s?#]+)*/?$`)
)

// jsonString is a string of a parsed JSON document, with the offset of
// the end of its literal in the text. jsonMember is an object's member.
type (
	jsonString struct {
		s   string
		end int
	}
	jsonMember struct {
		key string
		val any
	}
)

// declaredSecrets returns the strings of the JSON document text that their
// object declares a secret, by the offset where the string's literal ends.
func declaredSecrets(text string) map[int]bool {
	lower := strings.ToLower(text)
	if !containsAny(lower, []string{`"sensitive`, `"secret"`, `"securestring"`, "/secrets/", `"secretstring"`}) {
		return nil
	}
	root, err := jsonOffsets(json.NewDecoder(strings.NewReader(text)))
	if err != nil {
		return nil
	}
	out := map[int]bool{}
	markDeclared(root, out)
	return out
}

// jsonOffsets reads one JSON value: an object as []jsonMember, an array as
// []any, a string as a jsonString.
func jsonOffsets(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch v := tok.(type) {
	case string:
		return jsonString{v, int(dec.InputOffset())}, nil
	case json.Delim:
		var obj []jsonMember
		var arr []any
		for dec.More() {
			key := ""
			if v == '{' {
				k, err := dec.Token()
				if err != nil {
					return nil, err
				}
				key, _ = k.(string)
			}
			val, err := jsonOffsets(dec)
			if err != nil {
				return nil, err
			}
			if v == '{' {
				obj = append(obj, jsonMember{key, val})
			} else {
				arr = append(arr, val)
			}
		}
		if _, err := dec.Token(); err != nil { // the closing bracket
			return nil, err
		}
		if v == '{' {
			return obj, nil
		}
		return arr, nil
	}
	return tok, nil
}

func markDeclared(v any, out map[int]bool) {
	switch v := v.(type) {
	case []any:
		for _, x := range v {
			markDeclared(x, out)
		}
	case []jsonMember:
		var value, attrs, paths any
		declared, bundle := false, false
		for _, m := range v {
			s, _ := m.val.(jsonString)
			switch strings.ToLower(m.key) {
			case "value":
				value = m.val
			case "sensitive":
				b, _ := m.val.(bool)
				declared = declared || b
			case "type":
				declared = declared || secretTypes[strings.ToLower(s.s)]
			case "id":
				bundle = bundle || secretIDRE.MatchString(s.s)
			case "secretstring":
				if t := strings.TrimSpace(s.s); !(strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[")) || !json.Valid([]byte(t)) {
					markStrings(m.val, out)
				}
			case "attributes":
				attrs = m.val
			case "sensitive_attributes":
				paths = m.val
			}
			markDeclared(m.val, out)
		}
		if _, isString := value.(jsonString); declared || bundle && isString {
			markStrings(value, out)
		}
		// Terraform state: each path starts at an attribute's name,
		// [{"type": "get_attr", "value": "result"}, …].
		as, _ := attrs.([]jsonMember)
		ps, _ := paths.([]any)
		for _, p := range ps {
			steps, _ := p.([]any)
			if len(steps) == 0 {
				continue
			}
			step, _ := steps[0].([]jsonMember)
			for _, m := range step {
				name, _ := m.val.(jsonString)
				if m.key != "value" {
					continue
				}
				for _, a := range as {
					if a.key == name.s {
						markStrings(a.val, out)
					}
				}
			}
		}
	}
}

// markStrings marks every string in v, an object's keys aside.
func markStrings(v any, out map[int]bool) {
	switch v := v.(type) {
	case jsonString:
		out[v.end] = true
	case []any:
		for _, x := range v {
			markStrings(x, out)
		}
	case []jsonMember:
		for _, m := range v {
			markStrings(m.val, out)
		}
	}
}

// discordTokens finds Discord's tokens of a bot: its number in base64, a time in
// six characters and a signature. No rule, as there is no word to look for first.
func discordTokens(text string) (out []Finding) {
	inToken := func(c byte) bool { return isAlnum(c) || c == '_' || c == '-' }
	for i := 0; i < len(text); i++ {
		n := strings.IndexByte(text[i:], '.')
		if n < 0 {
			break
		}
		if i += n; byteAt(text, i+7) != '.' {
			continue
		}
		s, e := i, i+8
		for s > 0 && i-s <= 28 && inToken(text[s-1]) {
			s--
		}
		for e < len(text) && inToken(text[e]) {
			e++
		}
		id, err := base64.RawStdEncoding.DecodeString(text[s:i])
		if err == nil && len(id) >= 17 && strings.Trim(string(id), "0123456789") == "" && e-i >= 8+27 && strings.IndexFunc(text[i+1:i+7], func(r rune) bool { return !inToken(byte(r)) }) < 0 {
			out = append(out, Finding{Start: s, End: e, Type: marker.Token, Rule: "discord-token", prio: 90})
		}
	}
	return out
}
