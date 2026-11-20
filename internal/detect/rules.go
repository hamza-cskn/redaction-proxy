package detect

import (
	"encoding/base64"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"redactproxy/internal/marker"
)

// rule is one regex detector (design §10.2). Patterns use Go's regexp, which
// runs in linear time (N5).
type rule struct {
	name     string
	typ      marker.Type
	prio     int
	re       *regexp.Regexp
	group    int       // capture group holding the value; 0 = whole match
	keywords []string  // lowercase; the rule only runs when one appears
	profiles []Profile // nil = every profile
	check    func(text string, s, e int) bool
	// match replaces group, typ and check for rules that need the whole match.
	match func(text string, m []int) (s, e int, t marker.Type, ok bool)
}

func (r *rule) apply(text, lower string, p Profile, out []Finding) []Finding {
	if r.profiles != nil && !slices.Contains(r.profiles, p) {
		return out
	}
	if len(r.keywords) > 0 && !containsAny(lower, r.keywords) {
		return out
	}
	for _, m := range r.re.FindAllStringSubmatchIndex(text, -1) {
		var s, e int
		t := r.typ
		if r.match != nil {
			var ok bool
			if s, e, t, ok = r.match(text, m); !ok {
				continue
			}
		} else {
			s, e = m[2*r.group], m[2*r.group+1]
			if s < 0 || s == e {
				continue
			}
			if r.check != nil && !r.check(text, s, e) {
				continue
			}
		}
		out = append(out, Finding{Start: s, End: e, Type: t, Rule: r.name, prio: r.prio})
	}
	return out
}

func containsAny(s string, subs []string) bool {
	for _, x := range subs {
		if strings.Contains(s, x) {
			return true
		}
	}
	return false
}

func re(s string) *regexp.Regexp { return regexp.MustCompile(s) }

func builtinRules() []rule {
	return []rule{
		// Private keys are found by privateKeys (keys.go), URL passwords by
		// urlPasswords (url.go). Public keys and certificates are secrets too
		// (D-02); an unterminated block runs to the end of the text.
		{name: "certificate", typ: marker.Certificate, prio: 100, keywords: []string{"certificate"},
			re: re(`-----BEGIN (?:TRUSTED |X509 |NEW )?CERTIFICATE(?: REQUEST)?-----[\s\S]*?(?:-----END (?:TRUSTED |X509 |NEW )?CERTIFICATE(?: REQUEST)?-----|\z)`)},
		{name: "public-key", typ: marker.PublicKey, prio: 100, keywords: []string{"public key"},
			re: re(`-----BEGIN (?:RSA |EC |DSA |PGP )?PUBLIC KEY(?: BLOCK)?-----[\s\S]*?(?:-----END (?:RSA |EC |DSA |PGP )?PUBLIC KEY(?: BLOCK)?-----|\z)`)},
		{name: "ssh-public-key", typ: marker.PublicKey, prio: 95, keywords: []string{"ssh-", "ecdsa-"},
			re: re(`\b(?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-nistp(?:256|384|521)|sk-(?:ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com) AAAA[0-9A-Za-z+/]{20,}={0,3}`)},

		// Provider credentials, aligned with the legacy proxy's formats. A
		// token may follow a separator (MY_npm_...) but not a letter or digit.
		{name: "github-token", typ: marker.Token, prio: 90, check: tokenOK, keywords: []string{"github_pat_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_"},
			re: re(`github_pat_[A-Za-z0-9_\-]{20,}|gh[pousr]_[A-Za-z0-9_\-]{20,}`)},
		{name: "gitlab-token", typ: marker.Token, prio: 90, check: tokenOK, keywords: []string{"gl"},
			re: re(`gl(?:pat|oas|dt|rt|rtr|cbt|ptt|ft|imt|agent|wt|soat|ffct)-[A-Za-z0-9_\-]{8,}`)},
		{name: "slack-token", typ: marker.Token, prio: 90, check: tokenOK, keywords: []string{"xox", "xapp-"},
			re: re(`xox[abposr]-[A-Za-z0-9_\-]{10,}|xapp-[A-Za-z0-9_\-]{10,}`)},
		{name: "slack-webhook", typ: marker.Token, prio: 90, keywords: []string{"hooks.slack.com"},
			re: re(`https://hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9/_\-]+`)},
		{name: "stripe-key", typ: marker.APIKey, prio: 90, check: tokenOK, keywords: []string{"_live_", "_test_", "whsec_"},
			re: re(`(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9_\-]{8,}|whsec_[A-Za-z0-9_\-]{8,}`)},
		{name: "anthropic-key", typ: marker.APIKey, prio: 91, check: tokenOK, keywords: []string{"sk-ant-"},
			re: re(`sk-ant-[A-Za-z0-9_\-]{10,}`)},
		{name: "openai-key", typ: marker.APIKey, prio: 90, check: tokenOK, keywords: []string{"sk-"},
			re: re(`sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}`)},
		{name: "google-api-key", typ: marker.APIKey, prio: 90, check: tokenOK, keywords: []string{"aiza"},
			re: re(`AIza[0-9A-Za-z_\-]{20,}`)},
		{name: "google-oauth-token", typ: marker.Token, prio: 90, check: tokenOK, keywords: []string{"ya29."},
			re: re(`ya29\.[A-Za-z0-9_\-]{20,}`)},
		{name: "google-oauth-secret", typ: marker.APIKey, prio: 90, check: tokenOK, keywords: []string{"gocspx-"},
			re: re(`GOCSPX-[A-Za-z0-9_\-]{20,}`)},
		{name: "huggingface-token", typ: marker.Token, prio: 90, check: tokenOK, keywords: []string{"hf_"},
			re: re(`hf_[A-Za-z0-9_\-]{20,}`)},
		{name: "aws-access-key-id", typ: marker.APIKey, prio: 90, check: tokenOK, keywords: []string{"akia", "asia", "abia", "acca", "a3t"},
			re: re(`(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16,}`)},
		{name: "npm-token", typ: marker.Token, prio: 90, check: tokenOK, keywords: []string{"npm_"},
			re: re(`npm_[A-Za-z0-9]{36}[A-Za-z0-9_\-]*`)},
		{name: "pypi-token", typ: marker.Token, prio: 90, check: tokenOK, keywords: []string{"pypi-"},
			re: re(`pypi-[A-Za-z0-9_\-]{85,}`)},
		{name: "sendgrid-key", typ: marker.APIKey, prio: 90, check: tokenOK, keywords: []string{"sg."},
			re: re(`SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}`)},
		// JWT and JWE: dotted base64url whose header decodes to JSON with "alg".
		{name: "jwt", typ: marker.JWT, prio: 85, keywords: []string{"."}, check: jwtOK,
			re: re(`[A-Za-z0-9_\-]+={0,2}(?:\.[A-Za-z0-9_\-]*={0,2}){2,}`)},

		// Credentials in HTTP headers and config syntax (D-59).
		{name: "authorization-header", typ: marker.Token, prio: 80, keywords: []string{"authorization"}, group: 1, check: notPlaceholder,
			re: re(`(?i)\b(?:proxy-)?authorization["']?\s*[:=]\s*["']?(?:bearer|basic|token|digest|negotiate|ntlm|aws4-hmac-sha256)\s+([^\s"']{8,})`)},
		{name: "api-key-header", typ: marker.APIKey, prio: 80, keywords: []string{"api-key", "auth-token", "access-token", "private-token"}, group: 1, check: notPlaceholder,
			re: re(`(?i)\b(?:x-api-key|api-key|x-auth-token|x-access-token|private-token|x-goog-api-key)["']?\s*:\s*["']?([^\s"',;]{8,})`)},
		{name: "cookie-header", typ: marker.Token, prio: 75, keywords: []string{"cookie"}, group: 1,
			re: re(`(?i)\b(?:set-)?cookie\s*:\s*([^\s=;,"']+=[^\r\n"']*)`)},
		{name: "password-hash", typ: marker.PasswordHash, prio: 70, keywords: []string{"$2", "$argon2", "$5$", "$6$", "$1$", "$apr1$", "$y$"},
			re: re(`\$2[abxy]?\$\d{2}\$[./A-Za-z0-9]{53}|\$argon2(?:id|i|d)\$v=\d+\$m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+|\$[56]\$(?:rounds=\d+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{43,86}|\$(?:1|apr1)\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}|\$y\$[./A-Za-z0-9]+\$[./A-Za-z0-9]{1,86}\$[./A-Za-z0-9]{43}`)},
		{name: "sql-identified-by", typ: marker.Password, prio: 72, keywords: []string{"identified"}, group: 1,
			re: re(`(?i)\bidentified\s+(?:with\s+\S+\s+)?by\s+(?:password\s+)?'([^'\r\n]+)'`)},
		{name: "redis-password", typ: marker.Password, prio: 72, keywords: []string{"requirepass", "masterauth"}, group: 1, check: notPlaceholder,
			re: re(`(?i)\b(?:requirepass|masterauth)\s+"?([^\s"]+)`)},
		{name: "netrc-password", typ: marker.Password, prio: 72, keywords: []string{"machine"}, group: 1,
			re: re(`(?i)\bmachine\s+\S+\s+login\s+\S+\s+password\s+(\S+)`)},
		{name: "mysql-password-flag", typ: marker.Password, prio: 72, keywords: []string{"mysql", "mariadb"}, group: 1, check: notPlaceholder,
			re: re(`\b(?:mysql(?:dump|admin)?|mariadb)\b[^\n|;&]*?\s(?:-p|--password=)([^\s\-][^\s]*)`)},
		{name: "sshpass-password", typ: marker.Password, prio: 72, keywords: []string{"sshpass"}, group: 1, check: notPlaceholder,
			re: re(`\bsshpass\b[^\n|;&]*?\s-p\s*(\S+)`)},
		{name: "assignment", prio: 60, match: matchAssignment,
			keywords: []string{"pass", "pwd", "secret", "token", "key", "credential", "auth", "session"},
			re:       assignRE},

		// Personal data (D-05).
		{name: "email", typ: marker.Email, prio: 50, keywords: []string{"@"}, check: emailOK,
			re: re(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?)*\.[A-Za-z]{2,24}\b`)},
		{name: "phone", typ: marker.Phone, prio: 30, keywords: []string{"+"}, check: phoneOK,
			re: re(`\+[1-9]\d{0,2}(?:[ .\-]?\(?\d{1,4}\)?)(?:[ .\-]?\d{2,4}){2,4}\b`)},
		{name: "card", typ: marker.Card, prio: 30, check: cardOK,
			re: re(`\b\d(?:[ \-]?\d){12,18}\b`)},
		{name: "iban", typ: marker.IBAN, prio: 30, check: ibanOK,
			re: re(`\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b`)},
		{name: "us-ssn", typ: marker.NationalID, prio: 30, keywords: []string{"-"}, check: ssnOK,
			re: re(`\b\d{3}-\d{2}-\d{4}\b`)},

		// Network identifiers (D-03).
		{name: "ipv4", typ: marker.IP, prio: 40, keywords: []string{"."}, match: matchIPv4,
			re: re(`(?:\d{1,3}\.){3}\d{1,3}`)},
		{name: "aws-hostname-ipv4", typ: marker.IP, prio: 40, keywords: []string{"ip-"}, group: 1, check: notFollowedByDigit,
			re: re(`(?i)\bip-((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:-(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})`)},
		{name: "ipv6", typ: marker.IP, prio: 41, keywords: []string{":"}, check: ipv6OK,
			re: re(`(?i)(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?:%[0-9a-z]+)?(?:/\d{1,3})?`)},
	}
}

var builtinSuffixes = []string{`svc\.cluster\.local`, `home\.arpa`, `internal`, `local`, `lan`, `corp`}

const hostLabel = `(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)`

// hostnameRules detects internal hostnames and names under declared domains (D-04).
func hostnameRules(declared []string) []rule {
	rs := []rule{{
		name: "internal-hostname", typ: marker.Hostname, prio: 40, check: hostOK,
		keywords: []string{".internal", ".local", ".lan", ".corp", ".home.arpa"},
		re:       re(`(?i)\b` + hostLabel + `+(?:` + strings.Join(builtinSuffixes, "|") + `)\b`),
	}}
	var alts, kws []string
	for _, d := range declared {
		d = strings.Trim(strings.ToLower(strings.TrimSpace(d)), ".")
		if d == "" {
			continue
		}
		alts = append(alts, regexp.QuoteMeta(d))
		kws = append(kws, d)
	}
	if len(alts) > 0 {
		rs = append(rs, rule{
			name: "declared-domain", typ: marker.Hostname, prio: 45, check: hostOK, keywords: kws,
			re: re(`(?i)\b` + hostLabel + `*(?:` + strings.Join(alts, "|") + `)\b`),
		})
	}
	return rs
}

// assignRE finds key/value pairs whose key ends in a secret-like word.
// Group 1 is the key; groups 2, 3 and 4 hold a double-quoted, single-quoted
// or bare value.
var assignRE = re(`(?i)([A-Za-z0-9_.\-]*(?:password|passwd|passphrase|pwd|pass|secret|token|apikey|api_key|api-key|key|credentials?|auth|sessionid|session_id|session-id))["']?[ \t]*(?:=>|:=|=|:)[ \t]*(?:"([^"\r\n]{1,512})"|'([^'\r\n]{1,512})'|([^\s"'#;,&]{1,512}))`)

var (
	dottedIdent = re(`^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$`)
)

func matchAssignment(text string, m []int) (int, int, marker.Type, bool) {
	t, ok := keyType(text[m[2]:m[3]])
	if !ok {
		return 0, 0, "", false
	}
	var s, e int
	quoted := true
	switch {
	case m[4] >= 0:
		s, e = m[4], m[5]
	case m[6] >= 0:
		s, e = m[6], m[7]
	default:
		s, e = m[8], m[9]
		quoted = false
	}
	if !keyedValueOK(text[m[2]:m[3]], unmasked(text[s:e]), quoted, t) {
		return 0, 0, "", false
	}
	return s, e, t, true
}

// keyedValueOK reports whether value, stored under key, is a secret.
func keyedValueOK(key, value string, quoted bool, t marker.Type) bool {
	if strings.EqualFold(key, "pwd") && isPathLike(value) {
		return false // PWD=/home/alice/project is the shell's working directory
	}
	return plausibleValue(value, quoted, t)
}

// plausibleValue filters out placeholders and code that sit where a secret
// would, such as `password = getPassword()`.
func plausibleValue(v string, quoted bool, t marker.Type) bool {
	if len(v) < 4 || isPlaceholder(v) {
		return false
	}
	lv := strings.ToLower(v)
	for _, w := range []string{"password", "passwd", "secret", "token", "apikey", "api_key", "api-key"} {
		if strings.Contains(lv, w) {
			return false
		}
	}
	if !quoted {
		if strings.ContainsAny(v, "()[]{}<>$%") || dottedIdent.MatchString(v) || camelIdentifier(v) {
			return false
		}
	}
	if t != marker.Password {
		// Keys, tokens and secrets are random: entropy, but only together
		// with the key-name context (D-41).
		if isPathLike(v) || len(v) < 8 || entropy(v) < 3.0 {
			return false
		}
	}
	return true
}

// camelIdentifier reports whether v reads as a camelCase identifier in
// code (authTokenValue, getHTTPResponse, opaqueValue123): it names a secret,
// it isn't one. Every chunk is a word or an acronym of two letters or more
// (a version such as V2 aside), and digits come only at the end. Random strings almost never pass: they
// have one-letter chunks, or digits in the middle.
func camelIdentifier(v string) bool {
	letters := strings.TrimRight(v, "0123456789")
	if len(letters) < 4 || letters[0] < 'a' || letters[0] > 'z' {
		return false
	}
	upper := func(c byte) bool { return c >= 'A' && c <= 'Z' }
	lower := func(c byte) bool { return c >= 'a' && c <= 'z' }
	words := 0
	for i := 0; i < len(letters); {
		j := i
		switch {
		case lower(letters[i]): // the first word
			for j < len(letters) && lower(letters[j]) {
				j++
			}
		case upper(letters[i]) && i+1 < len(letters) && lower(letters[i+1]): // a capitalized word
			for j++; j < len(letters) && lower(letters[j]); j++ {
			}
		case upper(letters[i]): // an acronym, up to the capital that starts the next word
			for j < len(letters) && upper(letters[j]) && !(j+1 < len(letters) && lower(letters[j+1])) {
				j++
			}
		default:
			return false // a digit in the middle, or another character
		}
		// A one-letter chunk only as a version: apiKeyV2.
		if j-i < 2 && !(j == len(letters) && len(letters) < len(v) && upper(letters[i])) {
			return false
		}
		words++
		i = j
	}
	return words >= 2
}

// keyType decides from a key name whether its value is a secret, and which type.
func keyType(key string) (marker.Type, bool) {
	toks := splitIdent(key)
	n := len(toks)
	if n == 0 {
		return "", false
	}
	last, prev := toks[n-1], ""
	if n > 1 {
		prev = toks[n-2]
	}
	switch {
	case hasSuffixAny(last, "password", "passwd", "passphrase") || last == "pass":
		return marker.Password, true
	case last == "pwd":
		return marker.Password, true // a lone PWD holding a path is the shell's directory: see keyedValueOK
	case strings.HasSuffix(last, "token") || last == "auth" || last == "sessionid":
		return marker.Token, true
	case strings.HasSuffix(last, "privatekey"):
		return marker.PrivateKey, true
	case strings.HasSuffix(last, "publickey"):
		return marker.PublicKey, true // public keys are secrets too (D-02)
	case strings.HasSuffix(last, "secret") || hasSuffixAny(last, "apikey", "accesskey", "secretkey") ||
		last == "credential" || last == "credentials":
		return marker.APIKey, true
	case last == "key":
		switch prev {
		case "api", "access", "secret", "auth", "signing", "encryption", "master", "license":
			return marker.APIKey, true
		case "private", "preshared":
			return marker.PrivateKey, true
		case "public":
			return marker.PublicKey, true
		}
	case last == "id" && prev == "session":
		return marker.Token, true
	}
	return "", false
}

var (
	// KEY=value, also INI style (key = value) and YAML style (key: value).
	envLineRE  = re(`(?m)^[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_.\-]*)(?:[ \t]*=[ \t]*|:[ \t]+)([^\r\n]*)`)
	yamlDataRE = re(`(?m)^[ \t]+[A-Za-z0-9_.\-]+:[ \t]+([A-Za-z0-9+/]{8,}={0,2})[ \t]*$`)
	secretish  = re(`(?i)key|secret|token|pass|pwd|auth|credential|private|dsn|conn|signing|salt|cert|cookie|session|webhook`)
)

var benignEnv = map[string]bool{
	"PATH": true, "HOME": true, "SHELL": true, "TERM": true, "USER": true, "LOGNAME": true,
	"LANG": true, "LC_ALL": true, "LANGUAGE": true, "PWD": true, "OLDPWD": true, "HOSTNAME": true,
	"SHLVL": true, "_": true, "TZ": true, "EDITOR": true, "PAGER": true, "LS_COLORS": true,
	"COLORTERM": true, "TERM_PROGRAM": true, "TMPDIR": true, "XDG_RUNTIME_DIR": true,
}

// secretHeavy is the stricter rule set for output of secret-heavy sources
// (D-72): env-style lines with a secret-like key or a random-looking value,
// and base64 values in YAML (kubectl get secret -o yaml).
func secretHeavy(text string) []Finding {
	var out []Finding
	for _, m := range envLineRE.FindAllStringSubmatchIndex(text, -1) {
		key := text[m[2]:m[3]]
		s, e := trimQuotes(text, m[4], m[5])
		v := text[s:e]
		// A registered marker is masked with NUL bytes: the value is
		// judged without it, and the finding is cut around it.
		bare := unmasked(v)
		if len(bare) < 4 || isPlaceholder(bare) || benignEnv[strings.ToUpper(key)] {
			continue
		}
		t, ok := keyType(key)
		// A connection string (Server=…;Password=…) keeps where to
		// connect and its options (connKeep); every other value in it is
		// redacted.
		if spans, broken, conn := connSecrets(v); !ok && conn {
			if broken {
				out = append(out, Finding{Start: s, End: e, Type: marker.Token, Rule: "secret-heavy-conn", prio: 65})
				continue
			}
			for _, sp := range spans {
				out = append(out, Finding{Start: s + sp.start, End: s + sp.end, Type: sp.typ, Rule: "secret-heavy-conn", prio: 65, unmatched: sp.plain})
			}
			continue
		}
		// A URL is high-entropy by its shape. Its hosts stay usable as an
		// address (§3.4), and so do its scheme and ports; a random-looking
		// part that can carry a secret is redacted on its own, and the
		// url-password rule takes a credential in it. This holds for what
		// net/url can't parse too (jdbc:mysql://…, unix:///…, several
		// hosts): the parts are split by hand.
		if !ok && !secretish.MatchString(key) && urlValueRE.MatchString(v) {
			out = append(out, randomURLParts(v, s)...)
			continue
		}
		if !ok && (secretish.MatchString(key) || randomValue(bare)) {
			t, ok = marker.Token, true
		}
		if ok {
			out = append(out, Finding{Start: s, End: e, Type: t, Rule: "secret-heavy-env", prio: 65})
		}
	}
	for _, m := range yamlDataRE.FindAllStringSubmatchIndex(text, -1) {
		if secretHeavyB64(text[m[2]:m[3]]) {
			out = append(out, Finding{Start: m[2], End: m[3], Type: marker.Token, Rule: "secret-heavy-yaml", prio: 65})
		}
	}
	return out
}

// unmasked returns v without the NUL bytes that mask registered markers
// in scanned text (maskRegistered).
func unmasked(v string) string {
	if strings.IndexByte(v, 0) < 0 {
		return v
	}
	return strings.ReplaceAll(v, "\x00", "")
}

// randomValue reports whether v, a whole value, looks random: long, one
// word, high entropy.
func randomValue(v string) bool {
	return len(v) >= 16 && !strings.ContainsAny(v, " \t") && entropy(v) >= 3.5
}

// connNameRE is the name of a pair at the start of a connection string.
var connNameRE = re(`^\s*([A-Za-z][A-Za-z0-9 _]*?)\s*=`)

// connPairRE finds the names of a connection string's pairs, loosely: it
// only decides whether a value is meant as a connection string.
var connPairRE = re(`(?:^|;)\s*([A-Za-z][A-Za-z0-9 _]*?)\s*=`)

type connSpan struct {
	start, end int
	typ        marker.Type
	plain      bool // a plain word under a name that isn't a secret's: hidden, not matched (plainConnWord)
}

// connPair is one name=value of a connection string. The value is
// v[vs:ve], without the quotes or braces around it.
type connPair struct {
	name   string // lower case, without spaces and underscores
	vs, ve int
}

func connName(s string) string {
	return strings.ToLower(strings.NewReplacer(" ", "", "_", "").Replace(s))
}

// connSignal reports whether name, as connName returns it, marks its
// value as a connection string: a name that says where to connect, or a
// secret's.
func connSignal(name string) bool {
	switch name {
	case "server", "host", "hostname", "datasource", "address", "addr", "networkaddress",
		"database", "initialcatalog", "dbname", "accountname", "driver", "provider":
		return true
	}
	return strings.HasSuffix(name, "endpoint") || connSecretName(name)
}

// connSecrets returns the spans of the values of v to redact when v is a
// connection string: its first part is a name=value pair and one of its
// names says where to connect or is a secret's. Only the values connKeep
// accepts stay; every other value is redacted, however short or plain.
// broken reports a connection string that doesn't parse cleanly (an
// unbalanced quote or brace, a part that isn't a pair): it is a secret as
// a whole. When v isn't a connection string, ok is false and v is judged
// as a whole value.
func connSecrets(v string) (spans []connSpan, broken, ok bool) {
	if !strings.Contains(v, ";") || strings.Contains(v, "\n") || !connNameRE.MatchString(v) {
		return nil, false, false
	}
	signal := false
	for _, m := range connPairRE.FindAllStringSubmatch(v, -1) {
		signal = signal || connSignal(connName(m[1]))
	}
	if !signal {
		return nil, false, false
	}
	pairs, clean := parseConn(v)
	if !clean {
		return nil, true, true
	}
	for _, p := range pairs {
		if p.ve == p.vs || connKeep(p.name, v[p.vs:p.ve]) {
			continue
		}
		t, plain := marker.Token, false
		switch {
		case connPasswordName(p.name):
			t = marker.Password
		case connSecretName(p.name):
			t = marker.APIKey
		default:
			plain = plainConnWord(v[p.vs:p.ve])
		}
		spans = append(spans, connSpan{p.vs, p.ve, t, plain})
	}
	return spans, false, true
}

// connWordRE is one piece of a plain word: letters only, in one case or
// as capitalized words (ReadWrite, myDatabase).
var connWordRE = re(`^(?:[a-z]+|[A-Z]+|(?:[A-Z][a-z]{2,})+|[a-z]{2,}(?:[A-Z][a-z]{2,})+)$`)

// plainConnWord reports whether v, a value redacted in a connection string
// under a name that isn't a secret's, is a plain word or name (postgres,
// public, ReadWrite, app_user): letters only, pieces that read as words
// (wordLike), not a passphrase, 32 characters at most. Such a value is
// hidden where it stands but not matched elsewhere, where it is an
// ordinary word. A digit, a symbol or anything random keeps it matched.
func plainConnWord(v string) bool {
	if v == "" || len(v) > 32 || passphrase(v) {
		return false
	}
	for _, p := range strings.FieldsFunc(v, func(r rune) bool { return r == '-' || r == '_' || r == '.' }) {
		if !connWordRE.MatchString(p) || !wordLike(p) {
			return false
		}
	}
	return !strings.ContainsAny(v[:1]+v[len(v)-1:], "-_.")
}

// parseConn splits v into its name=value pairs. A value is bare up to the
// next ";", or quoted ('…' or "…", a doubled quote standing for one), or
// in braces ({…}, ODBC; "}}" stands for "}"). clean is false on anything
// else: a part without "=", a name that isn't words (plainWords), a quote
// or brace inside a bare value, an unclosed quote or brace, or text after
// a closing one.
func parseConn(v string) (pairs []connPair, clean bool) {
	space := func(i int) int {
		for i < len(v) && (v[i] == ' ' || v[i] == '\t') {
			i++
		}
		return i
	}
	for i := 0; ; {
		i = space(i)
		if i == len(v) {
			return pairs, true
		}
		if v[i] == ';' {
			i++
			continue
		}
		m := connNameRE.FindStringSubmatchIndex(v[i:])
		if m == nil {
			return nil, false
		}
		raw := v[i+m[2] : i+m[3]]
		if len(raw) > 40 || len(raw) > 2 && !plainWords(raw) {
			return nil, false // a name that reads as no words may be a secret itself
		}
		p := connPair{name: connName(raw)}
		i = space(i + m[1])
		switch c := byte(0); {
		case i < len(v) && (v[i] == '\'' || v[i] == '"' || v[i] == '{'):
			c = v[i]
			if c == '{' {
				c = '}'
			}
			j := i + 1
			for {
				k := strings.IndexByte(v[j:], c)
				if k < 0 {
					return nil, false
				}
				j += k
				if j+1 < len(v) && v[j+1] == c {
					j += 2 // a doubled quote or brace stands for one
					continue
				}
				break
			}
			p.vs, p.ve = i+1, j
			i = space(j + 1)
			if i < len(v) && v[i] != ';' {
				return nil, false
			}
		default:
			j := i + strings.IndexByte(v[i:]+";", ';')
			p.vs, p.ve = i, j
			for p.ve > p.vs && (v[p.ve-1] == ' ' || v[p.ve-1] == '\t') {
				p.ve--
			}
			if strings.ContainsAny(v[p.vs:p.ve], `'"{}`) {
				return nil, false
			}
			i = j
		}
		pairs = append(pairs, p)
	}
}

// connKeep reports whether value, under name in a connection string, is
// one that stays: the names below say where to connect or set an option,
// and their value reads strictly as that. The list is short on purpose; a
// value under any other name (a user name too) is redacted.
func connKeep(name, value string) bool {
	switch name {
	case "server", "host", "hostname", "datasource", "address", "addr", "networkaddress":
		return connHost(value)
	case "database", "initialcatalog", "dbname", "accountname":
		return len(value) <= 64 && plainName(value, "-_.") && !passphrase(value)
	case "port":
		return digits(value, 5)
	case "sslmode":
		return oneOf(value, "disable", "allow", "prefer", "require", "verify-ca", "verify-full")
	case "encrypt":
		return oneOf(value, "true", "false", "yes", "no", "mandatory", "optional", "strict")
	case "trustservercertificate", "pooling", "multipleactiveresultsets", "integratedsecurity", "persistsecurityinfo":
		return oneOf(value, "true", "false", "yes", "no", "sspi")
	case "driver":
		return len(value) <= 64 && plainWords(value) && driverWordRE.MatchString(value)
	case "provider", "applicationname", "appname":
		return len(value) <= 64 && plainName(value, " -_.") && !passphrase(value)
	case "defaultendpointsprotocol":
		return oneOf(value, "http", "https")
	case "endpointsuffix":
		return hostname(value)
	}
	switch {
	case strings.HasSuffix(name, "timeout"):
		return digits(value, 6)
	case strings.HasSuffix(name, "endpoint"):
		return endpointURL(value)
	}
	return false
}

func oneOf(v string, words ...string) bool {
	for _, w := range words {
		if strings.EqualFold(v, w) {
			return true
		}
	}
	return false
}

func digits(v string, n int) bool {
	if v == "" || len(v) > n {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < '0' || v[i] > '9' {
			return false
		}
	}
	return true
}

// namePieceRE is one piece of a name: a word in lower or upper case, or
// capitalized words (AdventureWorks, myDatabase), maybe with a short
// number after it, or a short number. Digits never come between letters.
var namePieceRE = re(`^(?:[a-z]+|[A-Z]+|(?:[A-Z][a-z]{2,})+|[a-z]{2,}(?:[A-Z][a-z]{2,})+)[0-9]{0,5}$|^[0-9]{1,5}$`)

// plainName reports whether v reads as a name made of words (app_db,
// db-prod-01, SQLEXPRESS, AdventureWorks2019), split at any of seps: each
// piece a word as namePieceRE says, letters that read as a word (wordLike),
// and at most one piece with letters and digits both. A random value has
// digits between letters, short capitalized chunks or a piece that reads
// as no word.
func plainName(v, seps string) bool {
	mixed := 0
	n := 0
	for _, p := range strings.FieldsFunc(v, func(r rune) bool { return strings.ContainsRune(seps, r) }) {
		n++
		if !namePieceRE.MatchString(p) || !wordLike(strings.TrimRight(p, "0123456789")) {
			return false
		}
		if l := strings.TrimRight(p, "0123456789"); l != "" && l != p {
			mixed++
		}
	}
	return n > 0 && mixed <= 1 && !strings.ContainsAny(v[:1]+v[len(v)-1:], seps)
}

// wordLike reports whether letters, the letters of a piece of a name, can
// be words: no run of six consonants, and a vowel in any run of six letters
// or more of one case. "aaaabbbbccccdddd" and "kfjqwpdl" are no words.
func wordLike(letters string) bool {
	run := 0
	for i := 0; i < len(letters); i++ {
		if strings.IndexByte("aeiouyAEIOUY", letters[i]) >= 0 {
			run = 0
			continue
		}
		if run++; run >= 6 {
			return false
		}
	}
	return true
}

// driverWordRE is a word every ODBC driver's name has.
var driverWordRE = re(`(?i)driver|odbc|sql|oledb|client|server|unicode|ansi`)

// plainWords reports whether v, a driver's or a pair's name, is words and
// version numbers: split at spaces, dots, "-" and "_", and between words
// in camel case ({ODBC Driver 18 for SQL Server}, ODBCDriver18forSQLServer,
// SharedAccessKeyName). Every word has two letters or more and reads as
// one (wordLike); a number has up to four digits.
func plainWords(v string) bool {
	if v == "" {
		return false
	}
	for i := 0; i < len(v); {
		c := v[i]
		j := i + 1
		switch {
		case c == ' ' || c == '.' || c == '-' || c == '_':
			i = j
			continue
		case c >= '0' && c <= '9':
			for j < len(v) && v[j] >= '0' && v[j] <= '9' {
				j++
			}
			if j-i > 4 {
				return false
			}
		case c >= 'a' && c <= 'z':
			for j < len(v) && v[j] >= 'a' && v[j] <= 'z' {
				j++
			}
		case c >= 'A' && c <= 'Z':
			for j < len(v) && v[j] >= 'A' && v[j] <= 'Z' {
				j++
			}
			if j < len(v) && v[j] >= 'a' && v[j] <= 'z' {
				if j-i > 1 {
					j-- // the last capital starts the next word: SQLServer
				} else {
					for j < len(v) && v[j] >= 'a' && v[j] <= 'z' {
						j++
					}
				}
			}
		default:
			return false
		}
		if w := v[i:j]; (len(w) < 2 && !(w[0] >= '0' && w[0] <= '9')) || !wordLike(w) {
			return false
		}
		i = j
	}
	return true
}

// hostname reports whether h is an IP address or a host name whose labels
// read as names (plainName): db.example.com, ip-10-0-0-1.ec2.internal.
func hostname(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	if a, err := netip.ParseAddr(h); err == nil {
		return a.Zone() == "" // a zone can be any text
	}
	mixed := 0
	for _, l := range strings.Split(h, ".") {
		if l == "" || len(l) > 63 || !plainName(l, "-") || strings.Trim(l, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-") != "" {
			return false
		}
		if passphrase(l) {
			return false
		}
		if strings.ContainsAny(l, "0123456789") && strings.ContainsAny(l, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") {
			mixed++
		}
	}
	return mixed <= 1
}

// passphrase reports whether v holds four words or more joined by "-"
// (correct-horse-battery-staple): it reads as a passphrase more than as a
// host or database name.
func passphrase(v string) bool {
	words := 0
	for _, p := range strings.Split(v, "-") {
		if strings.Trim(p, "0123456789") != "" {
			words++
		}
	}
	return words >= 4
}

// connHost reports whether v, where a connection string connects, reads
// as a host: tcp:db.example.com,1433, db.example.com:1521/ORCL,
// db-01\SQLEXPRESS, "." or (local). An instance or service name is a short
// name (plainName).
func connHost(v string) bool {
	if len(v) > 4 && strings.EqualFold(v[:4], "tcp:") {
		v = v[4:]
	}
	v = strings.TrimPrefix(v, "//")
	if i := strings.IndexByte(v, '\\'); i >= 0 {
		if inst := v[i+1:]; len(inst) > 16 || !plainName(inst, "-_$") {
			return false
		}
		v = v[:i]
	}
	if i := strings.IndexByte(v, '/'); i >= 0 {
		if svc := v[i+1:]; len(svc) > 30 || !plainName(svc, "-_.") {
			return false
		}
		v = v[:i]
	}
	if i := strings.LastIndexAny(v, ",:"); i >= 0 && digits(v[i+1:], 5) {
		v = v[:i]
	}
	switch strings.ToLower(v) {
	case ".", "(local)", "(localdb)":
		return true
	}
	return hostname(v)
}

// endpointURL reports whether v, a connection string's endpoint, is a URL
// that says only where to connect: a scheme, a host (hostname), maybe a
// port and a path whose segments are names (plainName) and not random,
// slugs included; no user, query or fragment.
func endpointURL(v string) bool {
	i := strings.Index(v, "://")
	if i <= 0 || strings.ContainsAny(v, "?#@") || strings.Trim(strings.ToLower(v[:i]), "abcdefghijklmnopqrstuvwxyz+.-") != "" {
		return false
	}
	rest := v[i+3:]
	path := ""
	if j := strings.IndexByte(rest, '/'); j >= 0 {
		rest, path = rest[:j], rest[j+1:]
	}
	if j := strings.LastIndexByte(rest, ':'); j >= 0 && digits(rest[j+1:], 5) {
		rest = rest[:j]
	}
	if !hostname(rest) {
		return false
	}
	for _, seg := range strings.Split(strings.TrimSuffix(path, "/"), "/") {
		if seg == "" && path == "" {
			continue
		}
		if !plainName(seg, "-_.") || (len(seg) >= 16 && entropy(seg) >= 3.5) {
			return false
		}
	}
	return true
}

func connPasswordName(name string) bool {
	return strings.HasSuffix(name, "password") || name == "pwd" || name == "pass"
}

// connSecretName reports whether name, lower case without spaces, is a
// password's or key's.
func connSecretName(name string) bool {
	name = connName(name)
	return connPasswordName(name) || strings.HasSuffix(name, "key") || strings.HasSuffix(name, "secret") ||
		strings.HasSuffix(name, "token") || strings.HasSuffix(name, "signature")
}

var b64ValueRE = re(`^[A-Za-z0-9+/]{8,}={0,2}$`)

// envPairRE is an environment entry as a name/value pair on two lines, as
// in a Kubernetes container spec: "- name: DB_PASSWORD" then "value: ...".
var envPairRE = re(`(?m)^[ \t]*-?[ \t]*name:[ \t]*["']?([A-Za-z_][A-Za-z0-9_.\-]*)["']?[ \t]*\r?\n[ \t]*value:[ \t]*([^\r\n]*)`)

// envPairs finds the value of a name/value pair whose name is a secret's:
// the name is the value's key context, as a key is in "NAME=value".
func envPairs(text string) []Finding {
	if !strings.Contains(text, "value:") {
		return nil
	}
	var out []Finding
	for _, m := range envPairRE.FindAllStringSubmatchIndex(text, -1) {
		name := text[m[2]:m[3]]
		s, e := trimQuotes(text, m[4], m[5])
		t, ok := keyType(name)
		if ok && keyedValueOK(name, unmasked(text[s:e]), s > m[4], t) {
			out = append(out, Finding{Start: s, End: e, Type: t, Rule: "env-pair", prio: 70})
		}
	}
	return out
}

// secretHeavyB64 reports whether v, a whole value from a secret-heavy source,
// is base64 that looks like data: padded, random-looking, or standard base64
// of text, however plain the text (a password). The data of a Kubernetes
// secret, in YAML or JSON. A plain word of base64 letters decodes to
// binary, so it isn't taken.
func secretHeavyB64(v string) bool {
	if !b64ValueRE.MatchString(v) {
		return false
	}
	if strings.HasSuffix(v, "=") || entropy(v) >= 3.5 {
		return true
	}
	dec, err := base64.StdEncoding.DecodeString(v)
	return err == nil && printable(dec)
}

// urlValueRE matches a value that starts as a URL with an authority:
// a scheme, or schemes as in jdbc:mysql://, then "//".
var urlValueRE = re(`^[A-Za-z][A-Za-z0-9+.\-]*:(?:[A-Za-z][A-Za-z0-9+.\-]*:)*//`)

// randomURLParts returns findings, offset by off, for the random-looking
// parts of the URL v, and for its password. The url-password rule finds a
// password too, but not in a mongodb URL with several hosts.
func randomURLParts(v string, off int) []Finding {
	var out []Finding
	if i := strings.Index(v, "://"); i >= 0 {
		auth := v[i+3:]
		if j := strings.IndexAny(auth, "/?#"); j >= 0 {
			auth = auth[:j]
		}
		if at := strings.LastIndexByte(auth, '@'); at >= 0 {
			if c := strings.IndexByte(auth[:at], ':'); c >= 0 && c+1 < at {
				out = append(out, Finding{Start: off + i + 3 + c + 1, End: off + i + 3 + at, Type: marker.Password, Rule: "secret-heavy-url", prio: 65})
			}
		}
	}
	for _, sp := range urlParts(v) {
		if part := v[sp[0]:sp[1]]; len(part) >= 16 && entropy(part) >= 3.5 && !slug(part) {
			out = append(out, Finding{Start: off + sp[0], End: off + sp[1], Type: marker.Token, Rule: "secret-heavy-url", prio: 65})
		}
	}
	return out
}

var (
	slugSep  = re(`[-_.]+`)
	slugWord = re(`^(?:(?:[a-z]+|[A-Z][a-z]+|[A-Z]{1,5})[0-9]{0,4}|[0-9]{1,4})$`)
)

// slug reports whether part, a piece of a URL, is words joined by "-", "_"
// or ".", as a page's slug or a file name is (getting-started-with-go,
// app-bundle.min.js, backup-2024.tar.gz): each a word in lower case,
// capitalized or a short acronym, maybe with a short number after it, or a
// short number. A word of four letters or more has a vowel. A random value
// with separators in it (base64url, a UUID) has a piece that is none of
// these.
func slug(part string) bool {
	words := slugSep.Split(strings.Trim(part, "-_."), -1)
	if len(words) < 2 {
		return false
	}
	for _, w := range words {
		if !slugWord.MatchString(w) {
			return false
		}
		if l := strings.TrimRight(w, "0123456789"); len(l) >= 4 && !strings.ContainsAny(strings.ToLower(l), "aeiouy") {
			return false
		}
	}
	return true
}

// urlParts returns the spans, relative to v, of the parts of the URL v that
// can carry a value: the user name, each path segment, each query value (or
// parameter without one) and the fragment. The scheme, host and port are
// none of them.
func urlParts(v string) [][2]int {
	i := strings.Index(v, "://")
	if i < 0 {
		return nil
	}
	start := i + 3
	authEnd := len(v)
	if j := strings.IndexAny(v[start:], "/?#"); j >= 0 {
		authEnd = start + j
	}
	var parts [][2]int
	if at := strings.LastIndexByte(v[start:authEnd], '@'); at >= 0 {
		user := v[start : start+at]
		if c := strings.IndexByte(user, ':'); c >= 0 {
			user = user[:c]
		}
		parts = append(parts, [2]int{start, start + len(user)})
	}
	// pieces adds the non-empty pieces of v[from:to] split at sep.
	pieces := func(from, to int, sep byte, value bool) {
		for from < to {
			end := to
			if j := strings.IndexByte(v[from:to], sep); j >= 0 {
				end = from + j
			}
			ps := from
			if eq := strings.IndexByte(v[from:end], '='); value && eq >= 0 {
				ps = from + eq + 1
			}
			if ps < end {
				parts = append(parts, [2]int{ps, end})
			}
			from = end + 1
		}
	}
	pathEnd := len(v)
	if j := strings.IndexAny(v[authEnd:], "?#"); j >= 0 {
		pathEnd = authEnd + j
	}
	pieces(authEnd, pathEnd, '/', false)
	fragment := len(v)
	if j := strings.IndexByte(v[pathEnd:], '#'); j >= 0 {
		fragment = pathEnd + j
	}
	if pathEnd < fragment && v[pathEnd] == '?' {
		pieces(pathEnd+1, fragment, '&', true)
	}
	if fragment+1 < len(v) {
		parts = append(parts, [2]int{fragment + 1, len(v)})
	}
	return parts
}

func trimQuotes(text string, s, e int) (int, int) {
	for e > s && (text[e-1] == '\r' || text[e-1] == ' ' || text[e-1] == '\t') {
		e--
	}
	if e-s >= 2 && (text[s] == '"' && text[e-1] == '"' || text[s] == '\'' && text[e-1] == '\'') {
		return s + 1, e - 1
	}
	return s, e
}
