package detect

import (
	"encoding/base64"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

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
	reach    int       // or 0: each match of re has a keyword in it, and at most so many bytes (around)
	profiles []Profile // nil = every profile
	check    func(text string, s, e int) bool
	// weak reports whether text[s:e], what a match at i takes for a
	// password, is a word of the text's more often than not (Finding.weak).
	weak func(text string, i, s, e int) bool
	// find stands in for re: it returns the matches that start in text[from:to].
	find func(text string, from, to int) [][]int
	// commands holds words of which every match of re has one. It is tried
	// only in the commands that have one (inCommands).
	commands []string
	// match replaces group, typ and check for rules that need the whole match.
	match func(text string, m []int) (s, e int, t marker.Type, ok bool)
}

func (r *rule) apply(text, lower string, p Profile, src *source, out []Finding) []Finding {
	if r.profiles != nil && !slices.Contains(r.profiles, p) {
		return out
	}
	if len(r.keywords) > 0 && !containsAny(lower, r.keywords) {
		return out
	}
	return r.take(text, r.matches(text), src, maxNames, out)
}

// maxNames is how many names may stand behind each other before a value, as
// in auth={login:{password:"…"}}: each of them costs a look at all behind it.
const maxNames = 8

// take appends what ms, matches of r in text, find. A name right behind another one is taken
// for its value: where a match of a rule with a search of its own finds nothing, what it ran
// over is searched again, names deep. No name is as long as what is cut at maxNamed characters.
func (r *rule) take(text string, ms [][]int, src *source, names int, out []Finding) []Finding {
	for _, m := range ms {
		s, e, t, ok := r.value(text, m, src)
		if !ok && r.find != nil && names > 1 && (m[8] < 0 || m[9]-m[8] < maxNamed) {
			from, to := max(m[4], m[6], m[8]), max(m[5], m[7], m[9])
			out = r.take(text, slices.DeleteFunc(r.find(text, from, to), func(n []int) bool {
				return m[8] < 0 && n[3] == to // x ? "a password":"the password":"y"
			}), src, names-1, out)
		}
		if !ok {
			continue
		}
		weak := r.weak != nil && t == marker.Password && !src.starts(s) && r.weak(text, m[0], s, e)
		out = append(out, Finding{Start: s, End: e, Type: t, Rule: r.name, prio: r.prio, weak: weak})
	}
	return out
}

// value returns the secret in m, a match of r in text, and its type.
func (r *rule) value(text string, m []int, src *source) (s, e int, t marker.Type, ok bool) {
	if src != nil && r.name == "assignment" {
		// t = "New password: ", u = "x": the quote after the key ends a literal, and the match
		// ran over code.
		if s := max(m[4], m[6]); s >= 0 && !src.inLiteral(s) {
			return 0, 0, "", false
		}
	}
	if r.match != nil {
		s, e, t, ok = r.match(text, m)
		if ok && src != nil && r.name == "assignment" && t != marker.Password {
			if codesName(text, m, s, e, src) {
				return 0, 0, "", false
			}
		}
		if src != nil && r.name == "api-key-header" && valuePatternRE.MatchString(text[s:e]) {
			return 0, 0, "", false
		}
		return s, e, t, ok
	}
	s, e = m[2*r.group], m[2*r.group+1]
	return s, e, r.typ, s >= 0 && s < e && (r.check == nil || r.check(text, s, e)) && !masked(text[s:e])
}

// masked reports whether v is the form of a token with nothing in it: one character over and
// over behind a prefix (ghp_xxxxxxxx…).
func masked(v string) bool {
	if len(v) < minMask || strings.IndexByte("xX0*", v[len(v)-1]) < 0 {
		return false
	}
	body, sign := strings.TrimRight(v, v[len(v)-1:]+"-_"), v[len(v)-1:]
	return strings.Count(v[len(body):], sign) >= minMask && len(body) <= len(v)/2
}

// minMask is how often a mask has its character: no random key has one so often in a row.
const minMask = 12

// matches returns the matches of r in text, each the offsets of its groups.
func (r *rule) matches(text string) [][]int {
	if r.find != nil {
		return r.find(text, 0, len(text))
	}
	if r.commands != nil {
		return inCommands(text, r.re, r.commands)
	}
	if r.reach > 0 {
		return r.around(text)
	}
	return r.re.FindAllStringSubmatchIndex(text, -1)
}

// listGapRE is what stands between the words of a command that is a list of
// strings: ["CMD", "redis-cli", "-a", "…"], spawn('redis-cli', ['-a', '…']).
var listGapRE = re(`"[ \t]*,[ \t\[]*"|'[ \t]*,[ \t\[]*'`)

// spaced returns a command with blanks between its words, each word in its place.
func spaced(command string) string {
	return listGapRE.ReplaceAllStringFunc(command, func(gap string) string { return strings.Repeat(" ", len(gap)) })
}

// inCommands returns the matches of x in the commands of text that have one of
// words. A command is a line, or more with a "\" at their end.
func inCommands(text string, x *regexp.Regexp, words []string) (out [][]int) {
	next := make([]int, len(words)) // where each word stands next
	for i := 0; ; {
		at := len(text)
		for k, w := range words {
			if next[k] < i || i == 0 {
				next[k] = len(text)
				if n := strings.Index(text[i:], w); n >= 0 {
					next[k] = i + n
				}
			}
			at = min(at, next[k])
		}
		if at == len(text) {
			return out
		}
		s := max(i, startOfLine(text, at))
		for s > i && s > 1 && text[s-2] == '\\' {
			s = max(i, startOfLine(text, s-1))
		}
		for i = at; i < len(text) && (text[i] != '\n' || text[i-1] == '\\'); {
			i++
		}
		if !strings.ContainsAny(text[s:i], " \t\r\n\f\"'") {
			continue // a single word, such as a picture in base64
		}
		for _, m := range x.FindAllStringSubmatchIndex(spaced(text[s:i]), -1) {
			out = append(out, shifted(m, s))
		}
	}
}

// shifted returns m, the groups of a match in text[s:], as offsets of text.
func shifted(m []int, s int) []int {
	for k := range m {
		if m[k] >= 0 {
			m[k] += s
		}
	}
	return m
}

// sentenceRE is what stands before a directive of redis.conf that the text only speaks of: a
// word, the end of a sentence, the beginning of a comment in C.
var sentenceRE = re(`(?i)(?:(?:^|[\s("'*/])([a-z]+)|[.,!?]|/\*+|//|^[ \t]*\*)[ \t]+$`)

// inSentence reports whether the directive at i is only spoken of, and the value a plain word:
// not at the beginning of a line, as an option or a value, nor behind a command that sets it.
func inSentence(text string, i, s, e int) bool {
	m := sentenceRE.FindStringSubmatch(lineBefore(text, i, formWindow))
	return m != nil && !writers[strings.ToLower(m[1])] && wordOnly(strings.TrimRight(text[s:e], ".,;:!?)"))
}

var writers = words("set echo printf print")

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
		// Private keys, public keys and certificates in their armor are found by
		// keyBlocks (keys.go), URL passwords by urlPasswords (url.go).
		{name: "ssh-public-key", typ: marker.PublicKey, prio: 95, keywords: []string{"ssh-", "ecdsa-"},
			re: re(`\b(?:webauthn-)?(?:sk-)?(?:ssh-(?:rsa|dss|ed25519|xmss)|ecdsa-sha2-nistp(?:256|384|521))(?:-cert-v0[01])?(?:@openssh\.com)? AAAA[0-9A-Za-z+/]{20,}={0,3}`)},

		// Provider credentials, aligned with the legacy proxy's formats. A
		// token may follow a separator (MY_npm_...) but not a letter or digit.
		{name: "github-token", typ: marker.Token, prio: 90, check: tokenOK, keywords: []string{"github_pat_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_"},
			re: re(`github_pat_[A-Za-z0-9_\-]{20,}|gh[pousr]_[A-Za-z0-9_\-]{20,}`)},
		{name: "gitlab-token", typ: marker.Token, prio: 90, check: gitlabOK, keywords: []string{"gl"},
			re: re(`gl(?:pat|oas|dt|rt|rtr|cbt|ptt|ft|imt|agent|wt|soat|ffct)-[A-Za-z0-9_\-]{8,}`)},
		{name: "slack-token", typ: marker.Token, prio: 90, check: tokenOK, keywords: []string{"xox", "xapp-"},
			re: re(`xox[abposr]-[A-Za-z0-9_\-]{10,}|xapp-[A-Za-z0-9_\-]{10,}`)},
		// A webhook's secret is the end of its path; the rest stays, so it is still a URL. A
		// much shorter end is a word of an example, and would be hidden wherever the code has
		// it.
		{name: "slack-webhook", typ: marker.Token, prio: 90, keywords: []string{"hooks.slack.com"}, group: 1, check: notBeforeMarker,
			re: re(`https://hooks\.slack\.com/(?:services|workflows|triggers)/(?:[A-Za-z0-9_\-]+/)*([A-Za-z0-9_\-]{20,})`)},
		{name: "teams-webhook", typ: marker.Token, prio: 90, keywords: []string{"webhook.office.com"}, group: 1,
			re: re(`https://[A-Za-z0-9\-]+\.webhook\.office\.com/webhookb2/[0-9A-Za-z\-]+@[0-9A-Za-z\-]+/IncomingWebhook/([A-Za-z0-9_\-]{20,}[A-Za-z0-9/_\-]*)`)},
		{name: "discord-webhook", typ: marker.Token, prio: 90, keywords: []string{"/webhooks/"}, group: 1,
			re: re(`https://(?:[a-z]+\.)?discord(?:app)?\.com/api/(?:v\d+/)?webhooks/\d+/([A-Za-z0-9_\-]{20,})`)},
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
		// Laravel's application key, under any name (APP_KEY in .env, 'key' in a cached config)
		// and with none (php artisan key:generate --show).
		{name: "laravel-key", typ: marker.APIKey, prio: 90, check: laravelKeyOK, keywords: []string{"base64:"},
			re: re(`base64:(?:[A-Za-z0-9+/]{43}=|[A-Za-z0-9+/]{22}==)`)},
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
		{name: "authorization-header", prio: 80, keywords: []string{"authorization"}, match: matchAuthorization,
			re: re(`(?i)\b(?:proxy-)?authorization["']?\s*[:=]\s*["']?(?:bearer|basic|token|digest|negotiate|ntlm|aws4-hmac-sha256)\s+([^\s"']{8,})`)},
		{name: "api-key-header", prio: 80, keywords: []string{"api-key", "auth-token", "access-token", "private-token"}, match: matchAPIKeyHeader,
			re: re(`(?i)\b(?:x-api-key|api-key|x-auth-token|x-access-token|private-token|x-goog-api-key)["']?\s*:\s*["']?([^\s"',;]{8,})`)},
		{name: "cookie-header", prio: 75, keywords: []string{"cookie"}, match: matchCookie,
			re: re(`(?i)\b(?:set-)?cookie\s*:\s*([^\s=;,"']+=[^\r\n"']*)`)},
		{name: "password-hash", typ: marker.PasswordHash, prio: 70, keywords: []string{"$2", "$argon2", "$5$", "$6$", "$1$", "$apr1$", "$y$", "$gy$", "$7$", "$scrypt$", "$pbkdf2", "pbkdf2_sha", "pbkdf2:sha", "scrypt$", "scrypt:"},
			re: re(`\$(?:pbkdf2(?:-sha\d+)?\$\d+|scrypt\$ln=\d+,r=\d+,p=\d+)\$[./A-Za-z0-9+]*\$[./A-Za-z0-9+]{27,}|` + // passlib, Authelia
				`\b(?:pbkdf2_sha\d+\$\d+\$[^\s$"']+|scrypt\$\d+\$[^\s$"']+\$\d+\$\d+)\$[A-Za-z0-9+/]{27,}={0,2}|` + // Django
				`\b(?:pbkdf2:sha\d+(?::\d+)?|scrypt:\d+:\d+:\d+)\$[A-Za-z0-9]+\$[0-9a-f]{40,}|` + // Werkzeug
				`\$7\$[./A-Za-z0-9]{11,97}(?:\$[./A-Za-z0-9]{1,97})?\$[./A-Za-z0-9]{43}|` +
				`\$2[abxy]?\$\d{2}\$[./A-Za-z0-9]{53}|\$argon2(?:id|i|d)\$v=\d+\$m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+|\$[56]\$(?:rounds=\d+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{43,86}|\$(?:1|apr1)\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}|\$g?y\$[./A-Za-z0-9]+\$[./A-Za-z0-9]{1,86}\$[./A-Za-z0-9]{43}`)},
		{name: "sql-identified-by", typ: marker.Password, prio: 72, keywords: []string{"identified"}, group: 1,
			re: re(`(?i)\bidentified\s+(?:with\s+\S+\s+)?by\s+(?:password\s+)?'([^'\r\n]+)'`)},
		{name: "sql-password", prio: 72, keywords: []string{"password"}, match: matchNamed("password"),
			re: re(`(?i)\b(?:password[ \t]+|set[ \t]+password[ \t]+(?:for[ \t]+\S+[ \t]*)?=[ \t]*(?:password\()?)'([^'\r\n]+)'`)},
		{name: "redis-password", prio: 72, keywords: []string{"requirepass", "masterauth"}, match: bareMatch(marker.Password, "", 1), weak: inSentence,
			re: re(`(?i)\b(?:requirepass|masterauth)[ \t]+"?([^\s"]+)`)},
		{name: "netrc-password", prio: 72, keywords: []string{"machine"},
			match: func(text string, m []int) (int, int, marker.Type, bool) {
				s, e := bareValue(text, m[2], m[3], "")
				return s, e, marker.Password, s < e
			},
			re: re(`(?i)\bmachine\s+\S+\s+login\s+\S+\s+password\s+(\S+)`)},
		{name: "mysql-password-flag", prio: 72, commands: []string{"mysql", "mariadb"}, match: matchFlag,
			re: re(`\b(?:mysql(?:dump|admin)?|mariadb)\b[^|;&]*?\s["']?(?:-p|--password=)(\S+)`)},
		{name: "sshpass-password", prio: 72, commands: []string{"sshpass"}, match: matchFlag,
			re: re(`\bsshpass\b[^|;&]*?\s-p\s*(\S+)`)},
		{name: "login-password-flag", prio: 72, match: matchFlag,
			commands: []string{"login", "mongo", "twine", "redis-cli", "sqlcmd", "bcp", "ldap"},
			re: re(`\b(?:(?:(?:docker|podman|nerdctl|buildah|skopeo|oc|registry) +login|mongo(?:sh|dump|restore|export|import)?|twine +upload)\b[^|;&]*?\s-p[ \t]+` +
				`|redis-cli\b[^|;&]*?\s-a[ \t]+|(?:sqlcmd|bcp)\b[^|;&]*?\s-P[ \t]*|ldap(?:search|add|modify|delete|passwd|whoami|compare)\b[^|;&]*?\s-w[ \t]+)(\S+)`)},
		{name: "option-pair", prio: 70, commands: []string{"--value", "--body", "--plaintext", "--secret-value", " set "}, match: matchOptionPair,
			re: re(optionName + restOfCommand + optionValued + `|` + optionValued + restOfCommand + optionName)},
		// A statement that sets a variable without "=": Dockerfile's old ENV,
		// csh, fish, cmd, and "aws configure set".
		{name: "env-statement", prio: 70, commands: []string{"ENV", "setenv", "setx", "set -", "config set", "configure set"}, match: matchStatement,
			re: re(`(?:(?:^[+\-]?|[;&])[ \t]*(?:[$#>%][ \t]+)?(?:ENV|setenv|setx|set -[a-zA-Z]+)|\b\w+ config(?:ure)? set)[ \t]+(?:[^\s="']*[:/])?([\w.\-]+)[ \t]+([^\s=]\S*)`)},
		{name: "assignment", prio: 60, match: matchAssignment, weak: spokenOf,
			keywords: secretStems,
			find:     assignments},
		{name: "xml-element", prio: 60, match: matchXMLElement, keywords: []string{"</"},
			re: xmlElementRE},
		{name: "xml-element", prio: 60, match: matchNamedElement, keywords: []string{"</"},
			re: namedElementRE},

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
			re: re(`(?i)(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?:%[0-9a-z]+)?(?:/\d{1,3}\b)?`)},
	}
}

// notBeforeMarker: a path segment isn't the secret when a registered marker (masked as NUL
// bytes) is the segment after it.
func notBeforeMarker(text string, s, e int) bool {
	return !(e+1 < len(text) && text[e] == '/' && text[e+1] == 0)
}

var builtinSuffixes = []string{`svc\.cluster\.local`, `home\.arpa`, `internal`, `local`, `lan`, `corp`}

const hostLabel = `(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)`

// hostnameRules detects internal hostnames and names under declared domains (D-04).
func hostnameRules(declared []string) []rule {
	x := re(`(?i)\b` + hostLabel + `+(?:` + strings.Join(builtinSuffixes, "|") + `)\b`)
	host := hostIn(x)
	rs := []rule{{
		name: "internal-hostname", prio: 40, re: x,
		match: func(text string, m []int) (int, int, marker.Type, bool) {
			s, e, t, ok := host(text, m)
			return s, e, t, ok && !called(text, s, e)
		},
		keywords: []string{".internal", ".local", ".lan", ".corp", ".home.arpa"},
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
		x := re(`(?i)\b` + hostLabel + `*(?:` + strings.Join(alts, "|") + `)\b`)
		rs = append(rs, rule{name: "declared-domain", prio: 45, re: x, match: hostIn(x), keywords: kws})
	}
	return rs
}

// hostIn finds the host in a match of x, a rule for hosts. A label with the field of a format
// is none of it: "%s.db.internal" needs it, and "%s.internal" names no machine.
func hostIn(x *regexp.Regexp) func(text string, m []int) (s, e int, t marker.Type, ok bool) {
	return func(text string, m []int) (int, int, marker.Type, bool) {
		s, e := m[0], m[1]
		ok := hostOK(text, s, e)
		if n := strings.IndexByte(text[s:e], '.'); ok && n > 0 && fieldIn(text, s, s+n) >= 0 {
			s += n + 1
			rest := x.FindString(text[s:e])
			ok = len(rest) == e-s && hostOK(text[s:], 0, e-s)
		}
		return s, e, marker.Hostname, ok
	}
}

// called reports whether text[s:e], which ends like a host's name, is a function's where it is
// called: res.local(key, val). A host with such a bracket has its address there, or a digit or
// a dash in its name.
func called(text string, s, e int) bool {
	return callRE.MatchString(text[s:min(len(text), e+1)]) && !bracketedIPRE.MatchString(text[e:min(len(text), e+48)])
}

// beforeOption reports whether text[s:e], behind the key at k in an error's path of keys, is a
// word about a key below it: "session: redis: password: option 'sentinel_password' is
// required".
func beforeOption(text string, k, s, e int) bool {
	return strings.Trim(text[s:e], "abcdefghijklmnopqrstuvwxyz") == "" && keyAboveRE.MatchString(text[max(0, k-64):k]) &&
		optionNameRE.MatchString(text[e:min(len(text), e+64)])
}

var (
	keyAboveRE   = re(`(?:^|[^A-Za-z0-9_])[a-z][a-z0-9_]*: $`)
	optionNameRE = re("^ ['\"`][A-Za-z0-9_.%\\-]+['\"`](?: [a-z'\"`]|$)")
)

var (
	callRE        = re(`^[A-Za-z]+(?:\.[A-Za-z]+)+\($`)
	bracketedIPRE = re(`^\([ \[]*(?:[0-9]{1,3}(?:\.[0-9]{1,3}){3}|[0-9A-Fa-f]{0,4}:[0-9A-Fa-f:]*:)`)
)

// spokenOf reports whether the text names v = text[s:e] and sets nothing: a colon follows it,
// or a mark-up's quotes for code are around it (Pass: `aria-pressed` buttons), or around the
// setting and v is a name in code (`password=form.pwd`), or it starts the reason for a verdict.
// A random value is no name, nor is a strong password that doesn't read as one.
func spokenOf(text string, _, s, e int) bool {
	v := text[s:e]
	if (randomValue(v) || strongPassword(v)) && !textLike(v) {
		return false
	}
	return strings.HasPrefix(text[e:], ":") || spokenAsCode(text, s) || verdict(text, s, e) ||
		strings.HasPrefix(text[e:], "`") && textLike(v) && (dottedIdent.MatchString(v) || camelIdentifier(v))
}

// secretKeyWord is the secret-like word a key name ends in.
var secretKeyWord = `(?:` + strings.Join(secretKeyWords, "|") + `)`

// matchNamed is a rule's match for group 1 as the value of the setting name.
func matchNamed(name string) func(string, []int) (int, int, marker.Type, bool) {
	return func(text string, m []int) (int, int, marker.Type, bool) {
		t, _ := keyType(name)
		v := unmasked(text[m[2]:m[3]])
		if userHashRE.MatchString(v) {
			return m[2], m[3], marker.PasswordHash, !strings.Contains(v, "$<") // SCRAM-SHA-256$<iterations>:…
		}
		return m[2], m[3], t, keyedValueOK(name, v, true, t)
	}
}

// matchStatement takes the value, group 2, that a statement gives the
// variable in group 1.
func matchStatement(text string, m []int) (int, int, marker.Type, bool) {
	name := text[m[2]:m[3]]
	if !secretKey(name) {
		return 0, 0, "", false
	}
	run := 0
	s, e, quoted, ok := commandWord(text, m[4], &run)
	if (!quoted || !ok) && strings.HasSuffix(strings.TrimRight(text[m[0]:m[2]], " \t"), "ENV") {
		// Of Docker's all of the word is the value, any sign in it too.
		if end := settingEnd(text, m[4], 0); signIn(unmasked(text[m[4]:end]), false) {
			s, e, quoted, ok = m[4], end, true, true
		}
	}
	if !ok || !quoted && optionRE.MatchString(text[s:e]) {
		return 0, 0, "", false
	}
	v := unmasked(text[s:e])
	t, ok := typeOf(name, v) // of STRIPE_KEY and SSH_KEY no more is known than that they are keys
	return s, e, t, ok && keyedValueOK(name, v, quoted, t)
}

// matchFlag takes the word at group 1, which a command's flag has for its
// password.
func matchFlag(text string, m []int) (int, int, marker.Type, bool) {
	if endsString(text, m[2]) {
		return 0, 0, "", false
	}
	run := 0
	s, e := escapedString(text, m[2]) // sh -c "mysql -p\"…\""
	if s >= e {
		var group int
		if group, s, e = assigned(text, m[2], &run); group != 2 && group != 3 {
			s, e = bareValue(text, m[2], m[3], ";")
		} else if endsString(text, s) { // 'mysql -p"' + pw + '"'
			return 0, 0, "", false
		}
	}
	return s, e, marker.Password, s < e && (text[m[2]] != '-' || !optionRE.MatchString(text[s:e])) && !portsRE.MatchString(text[s:e]) && !isPlaceholder(text[s:e]) && !variable(text[s:e], "")
}

// portsRE is what docker's -p publishes: docker run --name mongo -p 27017:27017.
var portsRE = re(`^(?:[0-9.]+:)?[0-9]+(?:-[0-9]+)?:[0-9]+(?:-[0-9]+)?(?:/[a-z]+)?$`)

// xmlElementRE finds an XML element whose name (group 1, again in 3) ends in a secret-like
// word, and its text (group 2), maybe in a CDATA section.
var xmlElementRE = re(`(?i)<([A-Za-z0-9_.:\-]*` + secretKeyWord + `)(?:\s[^<>]*)?>\s*(?:<!\[CDATA\[)?([^<>\r\n]+?)(?:\]\]>)?\s*</([A-Za-z0-9_.:\-]+)\s*>`)

func matchXMLElement(text string, m []int) (int, int, marker.Type, bool) {
	name := text[m[2]:m[3]]
	if text[m[6]:m[7]] != name {
		return 0, 0, "", false
	}
	s, e := m[4], m[5]
	for s < e && isSpace(text[s]) {
		s++
	}
	for e > s && isSpace(text[e-1]) {
		e--
	}
	v := unmasked(text[s:e])
	t, ok := typeOf(name, v)
	if !ok || longText(text[s:e]) || !keyedValueOK(name, v, true, t) {
		return 0, 0, "", false
	}
	return s, e, t, true
}

// namedElementRE finds the text of an element that has its name in an attribute, <entry
// key="db.password">…</entry>, or in the element before, Hadoop's
// <name>…</name><value>…</value>.
var namedElementRE = re(`(?i)(?:<[\w:.\-]+\s(?:[^<>]*?\s)?(?:name|key|id)\s*=\s*["']([\w.:\-]*` + secretKeyWord + `)["'][^<>]*>\s*(?:<value(?:\s[^<>]*)?>\s*)?` +
	`|<(?:name|key)>\s*([\w.:\-]*` + secretKeyWord + `)\s*</(?:name|key)>\s*<(?:value|string)>\s*)(?:<!\[CDATA\[)?([^<>\s]+)(?:\]\]>)?\s*</`)

// matchNamedElement takes that text. Most of it is a label or says what a
// parameter is, one word too: <data name="Password"><value>Passwort</value>.
func matchNamedElement(text string, m []int) (int, int, marker.Type, bool) {
	name := text[max(m[2], m[4]):max(m[3], m[5])]
	v := text[m[6]:m[7]]
	t, ok := formValue(name, v)
	return m[6], m[7], t, ok && strings.ContainsAny(v, "0123456789!@#$%^&*_-+=")
}

var (
	dottedIdent  = re(`^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$`)
	rubySymbolRE = re(`^:[A-Za-z_][A-Za-z0-9_]*[?!]?$`)
	// namespacedRE is a class's name with its namespace, as PHP writes it and as JSON escapes
	// it, or a package's with its owner (@nestjs/authentication).
	namespacedRE = re(`^\\{0,2}[A-Za-z_][A-Za-z0-9_]*(?:\\{1,2}[A-Za-z_][A-Za-z0-9_]*)+(?:::class)?$|^@[a-z0-9\-]+/[a-z\-]+$`)
	// escapedRE is one to three characters as code writes them: "\ufffd".
	escapedRE = re(`^(?:\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2}){1,3}$`)
)

func matchAssignment(text string, m []int) (int, int, marker.Type, bool) {
	if strings.HasSuffix(text[:m[3]], "--- PASS") { // go test's verdict: --- PASS: TestParse (0.00s)
		return 0, 0, "", false
	}
	named := m[3] < len(text) && strings.IndexByte("\"'\\", text[m[3]]) >= 0 // the key ends a name in quotes
	if named && m[2] >= 2 && text[m[2]-1] == '/' && isAlnum(text[m[2]-2]) {
		return 0, 0, "", false // a package's: "illuminate/auth": "self.version"
	}
	var s, e int
	bare, quoted := false, true // without quotes of a language, and to be judged as a value in quotes
	switch {
	case m[4] >= 0:
		s, e = m[4], m[5]
	case m[6] >= 0:
		s, e = m[6], m[7]
	default:
		s, e = m[8], beforeLineBreak(text, m[8], m[9])
		bare = true
		if text[s] == '!' && taggedRE.MatchString(text[s:min(len(text), s+maxValueLine)]) && colonBefore(text, s) {
			return 0, 0, "", false // what YAML makes of the rest: password: !Ref DBPassword
		}
		if text[s] == ':' && (text[s-1] == ':' || rubySymbolRE.MatchString(text[s:e])) {
			// A scope, no assignment (RequirePassword::class), or a
			// Ruby symbol (task check_user_auth: :environment).
			return 0, 0, "", false
		}
		if named && text[s-1] == ':' && isSpace(text[s-2]) && text[e-1] == '=' && byteAt(text, e) == '"' {
			return 0, 0, "", false // Vue's next attribute: name="password" :value="form.password"
		}
		// A bare value that ends a YAML flow mapping or sequence
		// ({user: {token: X}}]) stops before the brackets that close it.
		for e > s && (text[e-1] == '}' || text[e-1] == ']') {
			e--
		}
		// Nor is the colon of the sentence around it (invalid password:
		// json: cannot unmarshal), nor what Markdown adds.
		s, e, quoted = codeSpan(text, s, e)
		if i := closeTagRE.FindStringIndex(text[s:e]); i != nil { // <code>API_KEY=V</code>
			e = s + i[0]
		}
		for e > s && text[e-1] == ':' {
			e--
		}
		e = beforeHost(text, m[2], s, e)
	}
	// Judged as it stands: a bracket at its end is a sign of code.
	name, v := text[m[2]:m[3]], unmasked(text[s:e])
	t, ok := typeOf(name, v)
	if !ok || !keyedValueOK(name, v, quoted, t) {
		return 0, 0, "", false
	}
	if t == marker.Password && bare {
		if line, _, _ := strings.Cut(text[s:], "\n"); saysAgain(name, strings.TrimSuffix(line, "\r")) {
			return 0, 0, "", false // a form's label: password_confirmation: Confirm password
		}
	}
	if t != marker.Password && spokenAsCode(text, s) && strings.Contains(v, " ") {
		return 0, 0, "", false // no passphrase: PEMBlockTypePrivateKey = `RSA PRIVATE KEY`
	}
	if bare && t == marker.Password && beforeOption(text, m[2], s, e) {
		return 0, 0, "", false
	}
	if bare {
		s, e = bareValue(text, s, e, "")
		if e > s && m[2] > 0 && text[e-1] == text[m[2]-1] && strings.IndexByte("|/@!~", text[e-1]) >= 0 {
			e-- // sed's sign: s|^DB_PASSWORD=.*|DB_PASSWORD=null|
		}
		if v := strings.ToLower(text[s:e]); v == "" || allSame(v) || stopwords[v] {
			return 0, 0, "", false // `null`, ****\n
		}
	}
	if named && strings.HasSuffix(text[:m[2]], "/:") && plainWords(text[s:e], `-_./\:#@`, 2, 4) {
		return 0, 0, "", false // a route's parameter: "/hooks/:secret" => "hooks#handle"
	}
	if t == marker.Password && userNamed(text, m[2], m[3], unmasked(text[s:e])) {
		return 0, 0, "", false
	}
	return s, e, t, true
}

// taggedRE is a value with a tag of YAML before it: CloudFormation's !Ref and !Sub, !secret
// of Home Assistant, !vault of Ansible.
var taggedRE = re(`^!{1,2}[A-Za-z][A-Za-z0-9_:.\-]*[ \t]+[^\s#]`)

// maxSpanLine bounds how far before a value codeSpan reads its line: a
// minified file is one line with thousands of values.
const maxSpanLine = 4096

// codeSpan returns the bare value text[s:e] without the backquotes of a code span in Markdown
// and what stands behind it: password: `admin`. In a template literal those of its text have a
// backslash. The backquotes are quotes: the value of `KEY=value` is judged as one in quotes,
// unless it has a sign of code. One that has them for itself is read by wrapped.
func codeSpan(text string, s, e int) (_, _ int, quoted bool) {
	var quotes [2][][2]int // where each begins and ends: those with a backslash, plain ones
	for i := s; i < e; i++ {
		if text[i] != '`' {
			continue
		}
		b, kind := i, 1
		for b > s && text[b-1] == '\\' {
			b, kind = b-1, 0
		}
		quotes[kind] = append(quotes[kind], [2]int{b, i + 1})
	}
	if quotes[0] == nil && quotes[1] == nil {
		return s, e, false
	}
	from := max(0, s-maxSpanLine)
	nl := strings.LastIndexByte(text[from:s], '\n')
	line, known := text[from+nl+1:s], nl >= 0 || from == 0
	escaped := strings.Count(line, "\\`")
	for kind, before := range [2]int{escaped, strings.Count(line, "`") - escaped} {
		q := quotes[kind]
		if q == nil {
			continue
		}
		first, last := q[0], q[len(q)-1]
		opens := first[0] == s
		closes := opens && len(q) > 1 || known && before%2 == 1
		switch {
		case closes && last[1] < e && isAlnum(text[last[1]]): // the value goes on
			return s, e, false
		case opens && len(q) > 1:
			return first[1], last[0], false
		case closes:
			return s, last[0], !strings.ContainsAny(text[s:last[0]], signsOfCode)
		case opens: // `it is a sentence`
			return first[1], e, false
		}
	}
	return s, e, false
}

// laravelKeyOK accepts a random key that stands alone: a longer base64 value goes on after it,
// and a placeholder is one character over and over.
func laravelKeyOK(text string, s, e int) bool {
	if e < len(text) && (isAlnum(text[e]) || strings.IndexByte("+/=", text[e]) >= 0) {
		return false
	}
	return tokenOK(text, s, e) && entropy(text[s+len("base64:"):e]) >= 3.5
}

// beforeHost returns where the bare value text[s:e] ends when its key, at ks, is the user of a
// URL (https://x-access-token:…@github.com/org): at the last "@" of the authority. Without one
// it ends where it did.
func beforeHost(text string, ks, s, e int) int {
	if !strings.HasSuffix(text[:ks], "://") {
		return e
	}
	if at, _ := hostPart(text[s:e]); at > 0 {
		return s + at
	}
	return e
}

// keyedValueOK reports whether value, stored under key, is a secret.
func keyedValueOK(key, value string, quoted bool, t marker.Type) bool {
	if strings.EqualFold(key, "pwd") && isPathLike(value) {
		return false // PWD=/home/alice/project is the shell's working directory
	}
	if chosen(key, value) {
		return false
	}
	if t == marker.Password && namedInKey(key, value) {
		return false
	}
	if strings.EqualFold(key, "credentials") && fetchModes[value] {
		return false
	}
	if publicTokenRE.MatchString(key+"="+value) || handlerRE.MatchString(value) {
		return false
	}
	if t == marker.Password && quoted && saysAgain(key, value) {
		return false
	}
	if t != marker.Password && sameWords(key, value) {
		return false // what it is called where it is asked for: BASIC_AUTH = "basic-auth"
	}
	if t != marker.Password && otherScript(value) {
		return false // a description: :param signing_key: 签名密钥
	}
	if t != marker.Password && doneToRE.MatchString(key) && oneOfRE.MatchString(value) && plainWords(value, "_-", 0, 0) {
		return false // whether that may be done: deleteCredential: 'require_approval'
	}
	if t == marker.PrivateKey || t == marker.PublicKey {
		if vt, ok := keyType(value); ok && vt == t && nameRE.MatchString(value) || keyFileRE.MatchString(value) {
			return false // what the key is called where it is kept: PRIVATE_KEY = 'oauth_private_key', 'ca.pem'
		}
	}
	return plausibleValue(key, value, quoted, t)
}

// publicTokenRE is what .NET names a library's publisher by, eight bytes of a hash of its
// public key. Only that name in one word, and only that length: PUBLIC_KEY_TOKEN may be
// anybody's.
var publicTokenRE = re(`(?i)^(?:.*[.:])?publickeytoken=[0-9a-f]{16}$`)

// handlerRE is code in a page's attribute, which has the name of an event:
// @change-password="(user) => open(user)", @toggle-token="shown = !shown".
var handlerRE = re(`^\s*(?:\([\w\s,:?{}]*\)\s*=>\s|[\w.]+\s*=\s*![\w.]+\s*$)`)

// keyFileRE is the name of a file that holds a key or a certificate.
var keyFileRE = re(`(?i)^[A-Za-z0-9_.\-]+\.(?:pem|key|crt|cer|der|p12|pfx|pub|asc)$`)

// fetchModes say whose cookies a browser's fetch sends, under "credentials".
var fetchModes = words("omit same-origin include")

var (
	// doneToRE is the start of a name that says what is done to a key or a token:
	// createCredential, rotate_api_key, DELETE_TOKEN.
	doneToRE = re(`^(?:(?:ask|create|add|read|view|list|get|edit|update|rotate|revoke|delete|remove|share|manage|use|allow|require|enable|disable)(?:[_\-]|[A-Z])|` +
		`(?:ASK|CREATE|ADD|READ|VIEW|LIST|GET|EDIT|UPDATE|ROTATE|REVOKE|DELETE|REMOVE|SHARE|MANAGE|USE|ALLOW|REQUIRE|ENABLE|DISABLE)_)`)
	// oneOfRE is one of the values that a program knows: two words or more.
	oneOfRE = re(`^[a-z]+(?:[_\-][a-z]+)+$`)
)

// otherScript reports whether value is words in letters that aren't Latin, and nothing
// else. People choose a password so; no program makes a key or a token of them.
func otherScript(value string) bool {
	return strings.IndexFunc(value, func(r rune) bool { return unicode.Is(unicode.Latin, r) || unicode.IsDigit(r) }) < 0 && spokenText(value)
}

// valuePatternRE is the rest of a regular expression that finds a header, up to a quote or a comma in it:
// /\b(api-key:\s+)[^\s"']+/i. It has classes of characters and how many there may be, and no
// character of a key, so it is no guess: with a marker in it the program doesn't parse.
var valuePatternRE = re(`^\\s(?:\\[sSwWdDbB]|\[\^?(?:\\.|\w-\w|[^A-Za-z0-9\]\\])*(?:\]|$)|[()|?*+^$.]|\{[0-9]+,?[0-9]*(?:\}|$))*$`)

// codesName reports whether text[s:e], which the assignment m gives to a key's or a token's name
// in a source file, is what the code calls something: mcpApiKey: 'mcp-server-api'.
func codesName(text string, m []int, s, e int, src *source) bool {
	key, v := text[m[2]:m[3]], text[s:e]
	if longerName(key, v) || loginKind(key, v) || saysCredential(v) || endsName(key, v) {
		return true
	}
	return src.starts(s) && programsName(v) && (typeDeclared(text, m[2]) || otherBranch(text, m[2]) || ofNamedType(text, m[2]))
}

// longerName reports whether value is words, and among them all that key has before its last
// one, at least two that stand for no secret: ASK_EMBEDDING_CREDENTIAL:
// 'agent_builder_ask_embedding_credential'.
func longerName(key, value string) bool {
	if !oneOfRE.MatchString(value) && !camelIdentifier(value) || !plainWords(value, "_-", 0, 0) || keyPart(key, value) {
		return false
	}
	toks, words, shared := splitIdent(key), splitIdent(value), 0
	for i, w := range toks {
		if slices.ContainsFunc(words, func(v string) bool { return strings.EqualFold(v, w) }) {
			if !secretWordRE.MatchString(w) {
				shared++
			}
		} else if i < len(toks)-1 {
			return false
		}
	}
	return shared > 1
}

// saysCredential reports whether value is words and one of them is "credential": credentials:
// 'credential', 'credentials_entity', 'agents.issue.missingCredential'. That a value says
// password, token or secret makes it none anywhere (plausibleValue); this word does in code only.
func saysCredential(value string) bool {
	return strings.Contains(strings.ToLower(value), "credential") && plainWords(value, "_-.:, ", 0, 0)
}

// ofNamedType reports whether the key at ks is in a list whose type says that the values are
// names: an enum's members, and a table to a type of the program's own.
//
//	const ICONS: Record<ResourceType, IconName> = { folder: 'folder', credential: 'key-round' }
//
// A type that is called after a secret says nothing: Record<Stage, ApiKey>.
func ofNamedType(text string, ks int) bool {
	from := max(0, ks-maxTable)
	open := from + strings.LastIndexAny(text[from:ks], "{}")
	if open < from || text[open] != '{' {
		return false
	}
	m := namedTypeRE.FindStringSubmatch(text[max(from, open-maxTypeName):open])
	return m != nil && !saysSecret(strings.ToLower(m[1]+m[2]))
}

const (
	maxTable    = 4096 // how far before a key its list's beginning is looked for
	maxTypeName = 256
)

var namedTypeRE = re(`(?:\benum\s+(\w+)|\bRecord<[^=;{}]*,\s*([A-Z]\w*)(?:\s*\|\s*(?:undefined|null))?\s*>[>\s]*=)\s*$`)

// typeDeclared reports whether the name at ks is a type's: what stands behind it is what its
// values can be, and no value: export type RenamedColorToken = 'rgb-category-icon'.
func typeDeclared(text string, ks int) bool {
	return typeRE.MatchString(text[max(0, ks-64):ks])
}

var typeRE = re(`(?:^|[\n;])[ \t]*(?:(?:export|declare)[ \t]+)*type[ \t]+$`)

// otherBranch reports whether what was read as a key, at ks, is one of the two strings that a
// condition chooses from, and so names nothing: ok ? 'status_needs_auth' : 'status_off'.
func otherBranch(text string, ks int) bool {
	return ks > 0 && strings.IndexByte(`"'`, text[ks-1]) >= 0 && strings.HasSuffix(strings.TrimRight(text[max(0, ks-64):ks-1], " \t\r\n"), "?")
}

// programsName reports whether value is words joined as a program joins them, without a digit:
// missing_authorization_header, key-round, agents.webhook.jwtAuth, azureOpenAiApi.
func programsName(value string) bool {
	return programsNameRE.MatchString(value) && textLike(value) && plainWords(strings.Join(splitIdent(value), "_"), "_", 0, 0)
}

var programsNameRE = re(`^[A-Za-z_][A-Za-z_.:\-]*$`)

// endsName reports whether value is the last words of key, two at least:
// httpMultipleHeadersAuth: 'multipleHeadersAuth'.
func endsName(key, value string) bool {
	toks, ends := splitIdent(key), splitIdent(value)
	return len(ends) > 1 && len(ends) < len(toks) && slices.Equal(toks[len(toks)-len(ends):], ends)
}

// noPassword is what stands in code where there is no "password" or no "pass": the
// type of a field that shows it, and a test's verdict.
//
//	type={hidden ? 'password' : 'text'}
//	outcome: score.pass ? 'pass' : 'fail'
var noPassword = words("text fail failed")

// loginKind reports whether value is words that say how somebody logs in, under a name
// that ends in "auth": SERVICE_PRINCIPAL_AUTH : 'microsoftOAuth2Api'.
func loginKind(key, value string) bool {
	m := oauthRE.FindStringIndex(value)
	return m != nil && strings.HasSuffix(strings.ToLower(key), "auth") && plainWords(value[:m[0]]+"Login"+value[m[1]:], "_-", 0, 0)
}

// OAuth's digit is none of a word's, and its O no word.
var oauthRE = re(`[oO][aA]uth[12]?`)

// credentialWords are the words of a key that say what its value is, not
// whose it is.
var credentialWords = map[string]bool{
	"password": true, "passwd": true, "passphrase": true, "pass": true, "pwd": true, "secret": true,
	"token": true, "key": true, "auth": true, "credential": true, "credentials": true,
}

// namedInKey reports whether value, a password, is a whole word of its key before the last one
// (POSTGRES_PASSWORD=postgres): a default credential. As a known value the word would be hidden
// in every image name, user name and URL scheme.
func namedInKey(key, value string) bool {
	toks := splitIdent(key)
	for _, w := range toks[:max(len(toks)-1, 0)] {
		if !credentialWords[w] && strings.EqualFold(w, value) {
			return true
		}
	}
	return false
}

var (
	// userKeyRE is a user name's key and value: group 1 is the key before
	// "user" or "username", group 2 the value.
	userKeyRE    = re(`(?i)([A-Za-z0-9_.\-]*?)user(?:name)?["']?[ \t]*(?:=>|:=|:-|=|:)[ \t]*["']?([^\s"'#;,&$][^\s"'#;,&]{0,511})`)
	passwordWord = re(`(?i)(?:password|passwd|passphrase|pwd|pass)$`)
)

// defaultName reports whether v, the same as user and password, reads as a name (postgres,
// admin2) or is too short for a secret: a default credential. Some services take one API token
// as both, and that is a secret.
func defaultName(v string) bool { return len(v) < 4 || len(v) < 16 && nameRE.MatchString(v) }

var nameRE = re(`^[A-Za-z]+(?:[-_.][A-Za-z]+)*[0-9]{0,4}$`)

// userWindow is how far from a password's key its user name is looked for.
const userWindow = 1024

// userNamed reports whether value, the password under the key text[ks:ke], is the user name
// given for the same service in the lines around it (DB_USER: billing for DB_PASSWORD:
// billing): a default credential. Lines cut by the window are left out.
func userNamed(text string, ks, ke int, value string) bool {
	if !defaultName(value) {
		return false
	}
	key := text[ks:ke]
	prefix := key[:len(key)-len(passwordWord.FindString(key))]
	from, to := max(ks-userWindow, 0), min(ke+userWindow, len(text))
	if from > 0 {
		if i := strings.IndexByte(text[from:ks], '\n'); i >= 0 {
			from += i + 1
		} else {
			from = ks
		}
	}
	if to < len(text) {
		to = ke + max(strings.LastIndexByte(text[ke:to], '\n'), 0)
	}
	for _, m := range userKeyRE.FindAllStringSubmatch(text[from:to], -1) {
		// In ${POSTGRES_USER:-app} the bracket is no part of the name.
		if strings.EqualFold(m[1], prefix) && strings.EqualFold(strings.TrimRight(m[2], "}"), value) {
			return true
		}
	}
	return false
}

// signsOfCode are none of a value's that stands without quotes, but of code around
// one or in its place.
const signsOfCode = "()[]{}<>$%"

// saysSecret reports whether lv, in lower case, holds a word for a secret, as names
// do: user_password, refreshToken.
func saysSecret(lv string) bool {
	return slices.ContainsFunc(secretWords, func(w string) bool { return strings.Contains(lv, w) })
}

var secretWords = strings.Fields("password passwd secret token apikey api_key api-key")

// plausibleValue filters out placeholders and code that sit where a secret
// would, behind name, such as `password = getPassword()`.
func plausibleValue(name, v string, quoted bool, t marker.Type) bool {
	if len(v) < 4 || isPlaceholder(v) || escapedRE.MatchString(v) {
		return false
	}
	if saysSecret(strings.ToLower(v)) && !opaque(v) && !keyPart(name, v) { // in a long random value it is there by chance
		return false
	}
	if !quoted {
		if strings.ContainsAny(v, signsOfCode) || (dottedIdent.MatchString(v) || camelIdentifier(v)) && !keyPart(name, v) {
			return false
		}
	}
	if t != marker.Password {
		// Keys, tokens and secrets are random, but entropy says so only together with the key's
		// name (D-41). A class's name with its namespace is none.
		if isPathLike(v) && !opaque(v) && !slashKey(v) || len(v) < 8 || entropy(v) < 3.0 || namespacedRE.MatchString(v) {
			return false
		}
	}
	return true
}

// camelIdentifier reports whether v reads as a camelCase identifier in code (getHTTPResponse):
// it names a secret, it isn't one. Every chunk is a word or an acronym of two letters or more
// (a version such as V2 aside), and digits come only at the end.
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

// typeOf is keyType for a name whose value is known. Some names say enough only before a value
// of the right form: a key of 32 or 64 bytes under one that ends in "key", a personal access
// token under PAT, a wallet's seed phrase under "mnemonic".
func typeOf(key, value string) (marker.Type, bool) {
	if t, ok := keyType(key); ok {
		return t, true
	}
	if seedNamed(key, value) {
		return marker.PrivateKey, true
	}
	toks := splitIdent(key)
	if len(toks) == 0 {
		return "", false
	}
	switch last := toks[len(toks)-1]; {
	case last == "key" && wholeKeyRE.MatchString(value) && randomValue(value):
		return marker.APIKey, true
	case last == "pat" && patRE.MatchString(value) && randomValue(value) && !textLike(value):
		return marker.Token, true
	case connectionNamed(toks) && opaqueToken(value):
		return marker.Token, true
	}
	return "", false
}

var (
	wholeKeyRE = re(`^(?:[A-Za-z0-9+/]{43}=|[A-Za-z0-9_\-]{43}=|[A-Za-z0-9+/]{86}==|[A-Za-z0-9_\-]{86}==)$`)
	patRE      = re(`^[A-Za-z0-9_\-]{20,}$`)
)

// keyType decides from a key name whether its value is a secret, and which type.
func keyType(key string) (marker.Type, bool) {
	if strings.Contains(key, "/") || strings.HasSuffix(key, `\`) {
		// A package's name or a path, not a setting's: composer's "illuminate/auth":
		// "self.version". Or a PHP namespace, with the directory of its classes.
		return "", false
	}
	toks := splitIdent(once(key))
	n := len(toks)
	if n == 0 {
		return "", false
	}
	last, prev := toks[n-1], ""
	if n > 1 {
		prev = toks[n-2]
	}
	switch {
	case last == "auth" && prev == "jobserver":
		return "", false // the pipe or the semaphore of GNU make: --jobserver-auth=fifo:/tmp/GMfifo7
	case hasSuffixAny(last, "password", "passwd", "passphrase", "storepass", "keypass", "requirepass") || last == "pass":
		return marker.Password, true
	case last == "pwd":
		return marker.Password, true // a lone PWD holding a path is the shell's directory: see keyedValueOK
	case strings.HasSuffix(last, "token") || last == "auth" || last == "sessionid":
		return marker.Token, true
	case last == "devicecode" || last == "code" && prev == "device":
		return marker.Token, true // OAuth's device code (RFC 8628): whoever polls with it gets the tokens
	case strings.HasSuffix(last, "privatekey"):
		return marker.PrivateKey, true
	case strings.HasSuffix(last, "publickey"):
		return marker.PublicKey, true // public keys are secrets too (D-02)
	case strings.HasSuffix(last, "secret") || hasSuffixAny(last, "apikey", "accesskey", "secretkey") ||
		last == "credential" || last == "credentials":
		return marker.APIKey, true
	case last == "string" && prev == "secret": // what AWS keeps: secret_string, SecretString
		return marker.APIKey, true
	case last == "key":
		switch prev {
		case "api", "access", "secret", "auth", "signing", "encryption", "master", "license", "app", "creds":
			return marker.APIKey, true
		case "private", "preshared":
			return marker.PrivateKey, true
		case "public":
			return marker.PublicKey, true
		}
	case last == "iv" && prev == "creds":
		return marker.APIKey, true // set beside CREDS_KEY
	case last == "base" && prev == "key":
		return marker.APIKey, true // Rails' and Phoenix's secret_key_base
	case last == "id" && prev == "session":
		return marker.Token, true
	}
	return "", false
}

var (
	// KEY=value, also INI style (key = value) and YAML style (key: value).
	envLineRE  = re(`(?m)^[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_.\-]*)(?:[ \t]*=[ \t]*|:[ \t]+)([^\r\n]*)`)
	yamlDataRE = re(`(?m)^[ \t]+[A-Za-z0-9_.\-]+:[ \t]+([A-Za-z0-9+/]{8,}={0,2})[ \t]*$`)
	loneKeyRE  = re(`^\s*([0-9a-f]{32})\s*$`)
	// secretish is in a name that has to do with secrets.
	secretish = re(`(?i)key|secret|token|pass|pwd|auth|credential|private|dsn|conn|signing|salt|cert|cookie|session|webhook`)
)

var benignEnv = map[string]bool{
	"PATH": true, "HOME": true, "SHELL": true, "TERM": true, "USER": true, "LOGNAME": true,
	"LANG": true, "LC_ALL": true, "LANGUAGE": true, "PWD": true, "OLDPWD": true, "HOSTNAME": true,
	"SHLVL": true, "_": true, "TZ": true, "EDITOR": true, "PAGER": true, "LS_COLORS": true,
	"COLORTERM": true, "TERM_PROGRAM": true, "TMPDIR": true, "XDG_RUNTIME_DIR": true,
}

// kubeAPIVersionRE is a Kubernetes API version, "group/version": what a
// kubeconfig's exec plugin is named with, which kubectl must read.
var kubeAPIVersionRE = re(`^[a-z0-9]+(?:[.-][a-z0-9]+)*/v[0-9]+(?:(?:alpha|beta)[0-9]+)?$`)

// kubeSecretTypes are the built-in types of a Kubernetes Secret: public
// names under the key "type", which kubectl must read.
var kubeSecretTypes = map[string]bool{
	"kubernetes.io/service-account-token": true, "kubernetes.io/dockercfg": true, "kubernetes.io/dockerconfigjson": true,
	"kubernetes.io/basic-auth": true, "kubernetes.io/ssh-auth": true, "kubernetes.io/tls": true,
	"bootstrap.kubernetes.io/token": true,
}

// secretHeavy is the stricter rule set for output of secret-heavy sources (D-72): env-style
// lines with a secret-like key or a random-looking value, and base64 values in YAML.
func secretHeavy(text string) []Finding {
	var out []Finding
	lines, end := newLineReader(text, nil), 0 // of the last secret over several lines
	for _, m := range envLineRE.FindAllStringSubmatchIndex(text, -1) {
		if m[5] <= end {
			continue
		}
		key := text[m[2]:m[3]]
		if ls, _ := lines.read(m[2], m[4], text[skipHSpace(text, m[3])] == ':', true); ls != nil {
			if fs := lines.heavy(key, ls); fs != nil {
				out, end = append(out, fs...), ls[len(ls)-1].e
			}
			continue
		}
		s, e := settingSpan(text, m[4], m[5])
		v := text[s:e]
		// A registered marker is masked with NUL bytes: the value is
		// judged without it, and the finding is cut around it.
		bare := unmasked(v)
		if len(bare) < 4 || isPlaceholder(bare) || benignEnv[strings.ToUpper(key)] || key == "apiVersion" && kubeAPIVersionRE.MatchString(v) ||
			key == "type" && kubeSecretTypes[v] || chosen(key, bare) {
			continue
		}
		t, ok := typeOf(key, bare)
		if ok && t == marker.Password && (namedInKey(key, bare) || userNamed(text, m[2], m[3], bare)) {
			continue // a default credential: see namedInKey
		}
		// Go's MySQL driver connects with what the value says, under
		// whatever name: its password alone is a secret.
		if ps, pe, dsn := WholeDSN(v); !ok && dsn {
			if ps < pe {
				out = append(out, Finding{Start: s + ps, End: s + pe, Type: marker.Password, Rule: "secret-heavy-url", prio: 65})
			}
			continue
		}
		// A URL is high-entropy by its shape. Its hosts, scheme and ports stay usable (§3.4); a
		// random-looking part that can carry a secret is redacted on its own, and the
		// url-password rule takes a credential in it, also in what net/url can't parse. Under a
		// secret-like name with no such part, all of the value is a secret, unless nothing in
		// it can be one (plainURL).
		if fs, url := urlSecrets(key, v, s); !ok && url {
			out = append(out, fs...)
			continue
		}
		if ok && t != marker.Password && fileForm(bare) {
			continue // where the key is: TLS_PRIVATE_KEY=/etc/ssl/tls.key
		}
		// A connection string keeps where to connect; only its passwords and keys are redacted.
		// One scanned without its name (an environment variable's) has its first key read here
		// as the name.
		fs, conn := connSecrets(v, s)
		if !conn {
			fs, conn = connSecrets(text[m[2]:e], m[2])
		}
		if !ok && conn {
			out = append(out, fs...)
			continue
		}
		// A name that only reads like a secret's is weak evidence, and
		// so is a value that only looks random.
		weak := !ok
		if !ok && settingSecret(key, bare) {
			t, ok = marker.Token, true
			if keyName(key) {
				t = marker.APIKey
			}
		}
		if ok {
			out = append(out, Finding{Start: s, End: e, Type: t, Rule: "secret-heavy-env", prio: 65, weak: weak && wordOnly(bare)})
		}
	}
	// A key of 32 hex characters and nothing else is Rails' master key: no name stands before
	// it, the file is the key. A commit's or a file's hash is longer.
	if m := loneKeyRE.FindStringSubmatchIndex(text); m != nil && entropy(text[m[2]:m[3]]) >= 3.0 {
		out = append(out, Finding{Start: m[2], End: m[3], Type: marker.APIKey, Rule: "secret-heavy-lone-key", prio: 65})
	}
	for _, m := range yamlDataRE.FindAllStringSubmatchIndex(text, -1) {
		if secretHeavyB64(text[m[2]:m[3]]) {
			out = append(out, Finding{Start: m[2], End: m[3], Type: marker.Token, Rule: "secret-heavy-yaml", prio: 65})
		}
	}
	return out
}

// settingWords are the last words of a name that say its value is a setting, whatever else the
// name holds (SESSION_DRIVER=file). Hidden, "file" was a known value, and a marker in every
// name that holds it.
var settingWords = words(
	"driver engine connection channel level env environment host hostname port mode type",
	"lifetime timeout ttl name domain store backend adapter provider method",
)

// settingKey reports whether key ends in one of settingWords. Its value is a secret only when
// it looks random.
func settingKey(key string) bool {
	toks := splitIdent(key)
	return len(toks) > 0 && settingWords[toks[len(toks)-1]]
}

// opaqueToken reports whether v is random and nothing that a program could connect to: no
// host, path or name, and nothing with names in it.
func opaqueToken(v string) bool {
	return tokenRE.MatchString(v) && (Random(v) || hexRE.MatchString(v) && entropy(v) >= 3) && opaquePieces(v) && !pathForm(v, true) && !plainWords(v, "-_/+", 4, 8)
}

// tokenRE is one run of what base64, hex or a password has.
var tokenRE = re(`^[A-Za-z0-9+/_\-!@#%^&*?~]+={0,2}$`)

// hexRE is a key in hex. With 16 signs it is less random than others.
var hexRE = re(`^[0-9a-fA-F]{32,}$`)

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

// Random reports whether v, a whole value, looks random and is no slug:
// what makes a value a secret where its name alone does not.
func Random(v string) bool { return randomValue(v) && !slug(v) }

// wordLike reports whether letters, the letters of a piece of a name, can be words: no run of
// six consonants, and a vowel in any run of six letters or more of one case. A letter beyond
// ASCII ends a run as a vowel does: 密码 is a word.
func wordLike(letters string) bool {
	run := 0
	for i := 0; i < len(letters); i++ {
		if strings.IndexByte("aeiouyAEIOUY", letters[i]) >= 0 || letters[i] >= utf8.RuneSelf {
			run = 0
			continue
		}
		if run++; run >= 6 {
			return false
		}
	}
	return true
}

var b64ValueRE = re(`^[A-Za-z0-9+/]{8,}={0,2}$`)

// slashKey reports whether v, which reads as a path, is a key in base64 that
// starts with a slash, as one of 64 of AWS's does.
func slashKey(v string) bool { return b64ValueRE.MatchString(v) && Random(v) && !pathForm(v, false) }

// secretHeavyB64 reports whether v, a whole value from a secret-heavy source, is base64 that
// looks like data, as a Kubernetes secret has it: padded, random-looking, or of text, however
// plain the text (a password). A plain word of base64 letters decodes to binary, so it isn't
// taken.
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

// randomURLParts returns findings, offset by off, for the random-looking parts of the URL v,
// and for its password: the url-password rule finds none in a mongodb URL with several hosts.
func randomURLParts(v string, off int) []Finding {
	var out []Finding
	if i := strings.Index(v, "://"); i >= 0 {
		auth := v[i+3:]
		if at, _ := hostPart(auth); at >= 0 {
			if c := strings.IndexByte(auth[:at], ':'); c >= 0 && c+1 < at &&
				!defaultPassword(auth[:c], auth[c+1:at]) && !variable(auth[c+1:at], v[:i+3+c]+v[i+3+at:]) {
				out = append(out, Finding{Start: off + i + 3 + c + 1, End: off + i + 3 + at, Type: marker.Password, Rule: "secret-heavy-url", prio: 65})
			}
		}
	}
	for _, sp := range urlParts(v) {
		if part := v[sp[0]:sp[1]]; Random(part) && !plainPart(v, sp, 4, 8) {
			out = append(out, Finding{Start: off + sp[0], End: off + sp[1], Type: marker.Token, Rule: "secret-heavy-url", prio: 65})
		} else if ok, named := spelledPart(v, sp); ok {
			out = append(out, Finding{Start: off + sp[0], End: off + sp[1], Type: marker.Token, Rule: "secret-heavy-url", prio: 65, weak: !named})
		}
	}
	return out
}

var (
	slugSep  = re(`[-_.]+`)
	slugWord = re(`^(?:(?:[a-z]+|[A-Z][a-z]+|[A-Z]{1,5})[0-9]{0,4}|[0-9]{1,4})$`)
)

// slug reports whether part, a piece of a URL, is words joined by "-", "_" or ".", as a page's
// slug or a file name is (app-bundle.min.js, backup-2024.tar.gz): each a word in lower case,
// capitalized or a short acronym, maybe with a short number after it, or a short number. A
// random value with separators in it has a piece that is none of these.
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

// urlParts returns the spans, relative to v, of the parts of the URL v that can carry a value:
// the user name, each path segment, each query value (or parameter without one) and the
// fragment.
func urlParts(v string) [][2]int {
	i := strings.Index(v, "://")
	if i < 0 {
		return nil
	}
	start := i + 3
	at, authEnd := hostPart(v[start:])
	authEnd += start
	var parts [][2]int
	if at >= 0 {
		user, _, _ := strings.Cut(v[start:start+at], ":")
		parts = append(parts, [2]int{start, start + len(user)})
	}
	// pieces adds the non-empty pieces of v[from:to] split at sep.
	pieces := func(from, to int, sep byte, value bool) {
		for from < to {
			end := from + nextIn(v[from:to], string(sep))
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
	pathEnd := authEnd + nextIn(v[authEnd:], "?#")
	pieces(authEnd, pathEnd, '/', false)
	fragment := pathEnd + nextIn(v[pathEnd:], "#")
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
