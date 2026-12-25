package detect

import (
	_ "embed"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"sync"

	"redactproxy/internal/marker"
)

// gitleaks' rules, imported as data by tools/gitleaks/update.sh (MIT; see
// gitleaks/LICENSE). They add the provider formats the built-in rules lack.
// Where both match, the built-in rule names the finding: its priority is
// higher, and egress binds secrets to hosts by built-in rule names (D-53).
//
//go:embed gitleaks/rules.json
var gitleaksJSON []byte

const gitleaksPrio = 80

// gitleaksExcluded are the rules not imported, with the reason.
var gitleaksExcluded = map[string]string{
	"generic-api-key": "generic key=value secrets are the assignment and key-context rules' job, with their own tuning",
	"private-key":     "PEM private keys are found block by block by keyBlocks; this pattern runs across short adjacent blocks and swallows the text between them",
	// Bound to .tf and .hcl files in gitleaks. On other text it takes code
	// such as Password = "password" for a secret, and a registered value is
	// then redacted everywhere; the assignment rule covers real ones.
	"hashicorp-tf-password": "bound to Terraform files; on other text it takes code constants for passwords",
	// The built-in webhook rules take the secret end of the path, so the
	// URL keeps its scheme and host; these take the URL, or a piece of a
	// GUID in it.
	"slack-webhook-url":       "the slack-webhook rule takes the secret part of the URL",
	"microsoft-teams-webhook": "the teams-webhook rule takes the secret part of the URL",
}

// gitleaksOpen are the rules that know a token by its provider's own prefix,
// and whose longest one is only the longest that was seen: Vault's batch
// tokens grow with the policies in them. The end of the token has to follow,
// so a longer one was none at all. They are compiled without that bound.
var gitleaksOpen = words(
	"aws-amazon-bedrock-api-key-long-lived authress-service-client-access-key gitlab-pat-routable",
	"gitlab-runner-authentication-token-routable grafana-api-key grafana-cloud-api-token hashicorp-tf-api-token",
	"planetscale-api-token planetscale-oauth-token planetscale-password pypi-upload-token sentry-org-token",
	"stripe-access-token vault-batch-token vault-service-token",
)

// upperBoundRE matches a repetition with a smallest and a largest number.
var upperBoundRE = regexp.MustCompile(`\{([0-9]+),[0-9]+\}`)

type glAllowlist struct {
	Condition string   `json:"condition"`
	Target    string   `json:"target"`
	Regexes   []string `json:"regexes"`
	Stopwords []string `json:"stopwords"`
	Paths     []string `json:"paths"`
	Commits   []string `json:"commits"`
}

type glRule struct {
	ID          string        `json:"id"`
	Regex       string        `json:"regex"`
	SecretGroup int           `json:"secretGroup"`
	Entropy     float64       `json:"entropy"`
	Keywords    []string      `json:"keywords"`
	Path        string        `json:"path"`
	Allowlists  []glAllowlist `json:"allowlists"`
}

type glRuleset struct {
	Version   string        `json:"version"`
	Allowlist []glAllowlist `json:"allowlist"`
	Rules     []glRule      `json:"rules"`
}

// allowlist is a compiled gitleaks allowlist. Scanned text has no file
// path and no commit, so allowlists of paths or commits never match: under
// AND they make the whole allowlist fail, under OR they are left out. Both
// redact more, never less.
type allowlist struct {
	and       bool
	target    string // "match", "line" or "" (the secret)
	regexes   []*regexp.Regexp
	stopwords []string // lowercase
	pathOnly  bool     // under AND: a path or commit is required
}

func compileAllowlists(ls []glAllowlist) []allowlist {
	var out []allowlist
	for _, l := range ls {
		a := allowlist{and: l.Condition == "AND", target: l.Target}
		for _, r := range l.Regexes {
			a.regexes = append(a.regexes, regexp.MustCompile(r))
		}
		for _, w := range l.Stopwords {
			a.stopwords = append(a.stopwords, strings.ToLower(w))
		}
		a.pathOnly = a.and && (len(l.Paths) > 0 || len(l.Commits) > 0)
		if len(a.regexes) == 0 && len(a.stopwords) == 0 {
			continue // paths or commits only: never matches text
		}
		out = append(out, a)
	}
	return out
}

// allows mirrors gitleaks' checkFindingAllowed for text without a path.
func (a *allowlist) allows(secret, match, line string) bool {
	if a.pathOnly {
		return false
	}
	target := secret
	switch a.target {
	case "match":
		target = match
	case "line":
		target = line
	}
	re := false
	if target != "" {
		for _, r := range a.regexes {
			if r.MatchString(target) {
				re = true
				break
			}
		}
	}
	sw := secret != "" && containsAny(strings.ToLower(secret), a.stopwords)
	if a.and {
		return (len(a.regexes) == 0 || re) && (len(a.stopwords) == 0 || sw)
	}
	return re || sw
}

var gitleaksRules = sync.OnceValue(func() []rule { return compileGitleaks(gitleaksJSON) })

// serviceRE is the regular expression of a rule that knows a secret by a
// service's name in front of it and by its length alone: "dropbox", an equals
// sign and 15 letters or digits. One that has a form of its own (sl.…) is none.
var serviceRE = regexp.MustCompile(`^\(\?i\)\[\\w\.-\]\{0,50\}\?\(\?:.*\{0,5\}\((?:\[[^\]]+\]\{[0-9,]+\})+\)\(\?:\[\\x60`)

// serviceRules are the names of these rules.
var serviceRules = sync.OnceValue(func() map[string]bool {
	m := map[string]bool{}
	for _, r := range gitleaksRules() {
		if serviceRE.MatchString(r.re.String()) {
			m[r.name] = true
		}
	}
	return m
})

// Two of three rules end in listedEnd, the signs that a token may stand before.
// tokenEnd adds those that end one just as well: the comma of a list or a CSV
// file, a bracket, a tag, the next part of an address, the quote in a string
// (\"), a full stop. In the files of 226 projects the comma, the bracket and the
// quote brought a few tokens and nothing else. A serviceRE rule keeps its end:
// it takes any word of its length, and before a comma stand words.
const (
	listedEnd = `(?:[\x60'"\s;]|\\[nr]|$)`
	tokenEnd  = `(?:[\x60'"\s;,)\]}<>&|*\\]|[.:!?](?:\s|$)|$)`
)

// compileGitleaks turns a gitleaks ruleset into rules. The data is
// embedded, so an error is a broken import: it panics, and the tests load it.
func compileGitleaks(data []byte) []rule {
	var set glRuleset
	if err := json.Unmarshal(data, &set); err != nil {
		panic("detect: gitleaks rules: " + err.Error())
	}
	global := compileAllowlists(set.Allowlist)
	var out []rule
	for _, g := range set.Rules {
		if g.Regex == "" || gitleaksExcluded[g.ID] != "" {
			continue // a path-only rule: text has no path
		}
		if gitleaksOpen[g.ID] {
			g.Regex = upperBoundRE.ReplaceAllString(g.Regex, "{$1,}")
		}
		if strings.HasPrefix(g.ID, "curl-auth-") {
			// They read five lines. A command has as many as end with a "\", or
			// with what Windows has for it.
			g.Regex = strings.Replace(g.Regex, `{1,5})`, `{1,5}|(?:.*[\\^\x60]\r?\n)+.*)`, 1)
		}
		if !serviceRE.MatchString(g.Regex) {
			g.Regex = strings.ReplaceAll(g.Regex, listedEnd, tokenEnd)
		}
		r := rule{name: "gitleaks:" + g.ID, typ: gitleaksType(g.ID), prio: gitleaksPrio, re: regexp.MustCompile(g.Regex)}
		for _, k := range g.Keywords {
			r.keywords = append(r.keywords, strings.ToLower(k))
		}
		r.reach = reach(g.Regex, r.keywords)
		// A rule bound to a file path (*.tf, *.yaml) applies to all text:
		// redacting more is the safe direction.
		if g.ID == "curl-auth-user" {
			// What is no password behind a user (pass, test, x+) has no end
			// there, so every password that begins like it was none.
			g.Allowlists[0].Regexes[0] += `['"]?$`
		}
		lists := append(compileAllowlists(g.Allowlists), global...)
		ofLine := slices.ContainsFunc(lists, func(a allowlist) bool { return a.target == "line" }) // no rule's today: each match would read its line
		group, minEntropy := g.SecretGroup, g.Entropy
		r.match = func(text string, m []int) (int, int, marker.Type, bool) {
			s, e := gitleaksSecret(m, group)
			for s < e && text[s] == '\n' { // gitleaks trims newlines off a match
				s++
			}
			for e > s && text[e-1] == '\n' {
				e--
			}
			if s == e {
				return 0, 0, "", false
			}
			secret := text[s:e]
			if minEntropy != 0 && entropy(secret) <= minEntropy {
				return 0, 0, "", false
			}
			match, line := text[m[0]:m[1]], ""
			if ofLine {
				line = lineAround(text, m[0], m[1])
			}
			for i := range lists {
				if lists[i].allows(secret, match, line) {
					return 0, 0, "", false
				}
			}
			if g.ID == "kubernetes-secret-yaml" {
				// The group starts at the value's key ("tls.key: >-"),
				// which is no part of the secret: the manifest keeps it.
				s += len(kubeYAMLKeyRE.FindString(text[s:e]))
			}
			// A secret group that includes its quotes ("…") is redacted
			// without them.
			s, e = unquoted(text, s, e)
			if g.ID == "curl-auth-user" {
				return curlLogin(text, s, e)
			}
			return s, e, r.typ, true
		}
		out = append(out, r)
	}
	return out
}

// unquoted returns the span without the quotes around it.
func unquoted(text string, s, e int) (int, int) {
	if e-s >= 2 && (text[s] == '"' || text[s] == '\'') && text[e-1] == text[s] {
		return s + 1, e - 1
	}
	return s, e
}

// curlLogin returns what is secret in text[s:e], a user and a password as curl
// takes them. A log has the password without the user, so that is a value of its
// own. What reads as no password (admin:admin, user:password) stays a pair: by
// itself it is a word. A random user is a value of its own too (curl-key), and the
// only one where nothing stands behind it, or what a service wants to see there
// (KEY:x-oauth-basic, KEY:X).
func curlLogin(text string, s, e int) (int, int, marker.Type, bool) {
	user, pw, found := strings.Cut(text[s:e], ":")
	if !found || curlVariableRE.MatchString(user) && pw == "" || curlVariableRE.MatchString(pw) {
		return 0, 0, "", false
	}
	if (len(pw) < 4 || defaults[strings.ToLower(pw)]) && Random(user) {
		return s, s + len(user), marker.APIKey, true
	}
	ps, pe := unquoted(text, s+len(user)+1, e)
	if user != "" && pw != "" && pw[0] == '"' && user[len(user)-1] == '"' { // "user":"pw", without the first and the last
		ps++
	}
	v := unmasked(text[ps:pe])
	if pw == "" || !keyedValueOK("password", v, true, marker.Password) || defaultName(v) && strings.EqualFold(user, v) {
		return s, e, marker.APIKey, true
	}
	return ps, pe, marker.Password, true
}

// curlVariableRE is what a shell, a workflow or a build puts a value in place of:
// $$DB_PASSWORD in a file of Compose, "${{ secrets.KEY }}", %system.password%.
var curlVariableRE = re(`^["']?(?:\$\$?(?:[A-Z_][A-Z0-9_]*|\{[^{}]*\}|\{\{[^{}]*\}\})|%[\w.\-]+%)["']?$`)

var kubeYAMLKeyRE = regexp.MustCompile(`^[\w.-]+:(?:[ \t]*(?:\||>[-+]?)\s+)?[ \t]*`)

// gitleaksSecret returns the span gitleaks reports as the secret: the
// secret group if the rule names one, else the first non-empty group, else
// the whole match.
func gitleaksSecret(m []int, group int) (int, int) {
	if group > 0 {
		if 2*group+1 >= len(m) {
			return 0, 0
		}
		return m[2*group], m[2*group+1]
	}
	for i := 2; i+1 < len(m); i += 2 {
		if m[i] >= 0 && m[i] < m[i+1] {
			return m[i], m[i+1]
		}
	}
	return m[0], m[1]
}

// lineAround returns the whole lines the span [s, e) touches.
func lineAround(text string, s, e int) string {
	return strings.TrimSuffix(text[startOfLine(text, s):endOfLine(text, e)], "\n")
}

func gitleaksType(id string) marker.Type {
	switch {
	case strings.Contains(id, "private-key"):
		return marker.PrivateKey
	case strings.Contains(id, "password"):
		return marker.Password
	case strings.HasPrefix(id, "jwt"):
		return marker.JWT
	case strings.Contains(id, "token") || strings.Contains(id, "-pat"):
		return marker.Token
	}
	return marker.APIKey
}
