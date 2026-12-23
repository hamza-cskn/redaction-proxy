package egress

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"regexp"
	"strings"

	"redactproxy/internal/gateway"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
)

// Position is where in a request a value sits (§6: field binding).
type Position int

const (
	PosAuth   Position = iota // credential headers, cookies, Basic auth
	PosHeader                 // any other header
	PosURL                    // path and query
	PosBody
	// PosBodyB64 is no place a value sits but what an approval covers:
	// base64 markers resolved in request bodies to a host (deRedactB64),
	// the host's own values at once or another value by itself.
	PosBodyB64
	// PosSign is no place a value sits either: it is what a key is bound
	// to a host for, or approved for, when the proxy signs an assertion
	// with it (jwtsign.go).
	PosSign
)

func (p Position) String() string {
	return [...]string{"auth", "header", "url", "body", "body-base64", "jwt-sign"}[p]
}

// verdict is a rule's decision about one value in one position.
type verdict struct {
	allow  bool
	warn   bool   // allowed, but logged as a warning
	queue  bool   // blocked; an approval could allow it (§8)
	reason string // names a rule, never a value
}

// Approved reports whether the user approved de-redacting the value with
// this marker ID to host at pos (§8).
type Approved func(id, host string, pos Position) bool

// rules are the de-redaction and binding rules (§6, §7, §9).
type rules struct {
	mode     gateway.Mode
	policy   *gateway.Policy
	approved Approved
	// bindings, if set, reports the store's bindings: where a value came
	// with its destination attached (brief §6).
	bindings func(id, host string, pos Position) bool
}

func newRules(p *gateway.Policy, approved Approved) *rules {
	if approved == nil {
		approved = func(string, string, Position) bool { return false }
	}
	return &rules{mode: p.Mode, policy: p, approved: approved}
}

// providers are the hosts of the provider whose secrets a detection rule
// names (D-53).
var providers = map[string][]string{
	"github-token":       {"github.com", "*.github.com", "*.githubusercontent.com"},
	"gitlab-token":       {"gitlab.com", "*.gitlab.com"},
	"slack-token":        {"slack.com", "*.slack.com"},
	"stripe-key":         {"api.stripe.com"},
	"openai-key":         {"api.openai.com"},
	"google-api-key":     {"*.googleapis.com"},
	"google-oauth-token": {"*.googleapis.com"},
	"huggingface-token":  {"huggingface.co", "*.huggingface.co"},
	"aws-access-key-id":  {"*.amazonaws.com"},
	"aws-sigv4":          {"*.amazonaws.com", "*.amazonaws.com.cn"}, // no detection rule: where a mounted key signs unasked (sigv4.go)
	"npm-token":          {"registry.npmjs.org"},
	"pypi-token":         {"upload.pypi.org", "pypi.org", "test.pypi.org"},
	"sendgrid-key":       {"api.sendgrid.com"},
}

// providerHosts are the same hosts, to be matched: a secret is bound to them.
var providerHosts = map[string][]*regexp.Regexp{}

func init() {
	for rule, hosts := range providers {
		for _, h := range hosts {
			re := "^" + strings.ReplaceAll(regexp.QuoteMeta(h), `\*\.`, `(?:[a-z0-9_\-]+\.)+`) + "$"
			providerHosts[rule] = append(providerHosts[rule], regexp.MustCompile(re))
		}
	}
}

// kinds are what a person calls the secrets that a rule finds, and where else
// they may belong: a server of that kind that a company runs itself.
var kinds = map[string]struct{ name, own string }{
	"github-token": {"a GitHub token", "your company's own GitHub"}, "gitlab-token": {"a GitLab token", "a GitLab of your own"},
	"slack-token": {name: "a Slack token"}, "stripe-key": {name: "a Stripe key"}, "openai-key": {name: "an OpenAI key"},
	"google-api-key": {name: "a Google key"}, "google-oauth-token": {name: "a Google token"}, "huggingface-token": {name: "a Hugging Face token"},
	"aws-access-key-id": {name: "an AWS key ID"}, "npm-token": {name: "an npm token"}, "pypi-token": {name: "a PyPI token"},
	"sendgrid-key": {name: "a SendGrid key"},
}

// Provider says what a person calls the secrets that rule finds and where they
// belong, for one who asks about host; there: that is one of their provider's.
// kind is "" for a rule of no provider's.
func Provider(rule, host string) (kind, home string, there bool) {
	k := kinds[rule]
	if k.name == "" {
		return "", "", false
	}
	home = strings.TrimPrefix(providers[rule][0], "*.") + ", not there"
	if k.own != "" {
		home = strings.TrimPrefix(providers[rule][0], "*.") + ", or to " + k.own
	}
	return k.name, home, bound(store.Entry{Rule: rule}, host, PosAuth)
}

// bound reports whether e belongs to host at pos: an issued secret to its
// issuer, an issued JWT to the very host its audience names, a provider's
// secret to the provider, in the auth field only.
func bound(e store.Entry, host string, pos Position) bool {
	if pos != PosAuth {
		return false
	}
	if e.Source == store.SourceResponse {
		return e.Ref == host || e.Type == marker.JWT && audNames(e.Value, host)
	}
	for _, re := range providerHosts[e.Rule] {
		if re.MatchString(host) {
			return true
		}
	}
	return false
}

// audNames reports whether the audience of jwt, its "aud" claim, names
// host: a URL on host or the name itself, and no host under it (a Key
// Vault token's audience, https://vault.azure.net, is good at anyone's
// vault). An audience that is no host name (a client ID, api://...) names
// none.
func audNames(jwt, host string) bool {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return false
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return false
	}
	var claims struct {
		Aud any `json:"aud"`
	}
	if json.Unmarshal(payload, &claims) != nil {
		return false
	}
	auds, _ := claims.Aud.([]any)
	if s, ok := claims.Aud.(string); ok {
		auds = []any{s}
	}
	for _, a := range auds {
		name, _ := a.(string)
		if u, err := url.Parse(name); err == nil && u.Scheme == "https" && u.Hostname() != "" {
			name = u.Hostname()
		}
		if host == strings.ToLower(name) {
			return true
		}
	}
	return false
}

// oauthFields are the fields of an OAuth request's form (RFC 6749, 7009,
// 7521, 8628, 8693) that carry what the authorization server issued: there
// a value goes back to the host it came from unasked.
var oauthFields = map[string]bool{
	"refresh_token": true, "code": true, "client_secret": true, "assertion": true, "client_assertion": true,
	"device_code": true, "subject_token": true, "actor_token": true, "token": true,
}

// oauth decides whether the marker for e may be de-redacted in an OAuth
// form field of a request to host: unasked when host issued the value,
// otherwise as anywhere in a body.
func (r *rules) oauth(e store.Entry, host string) verdict {
	if !e.Type.Personal() && e.Source == store.SourceResponse && e.Ref == host {
		return verdict{allow: true}
	}
	return r.marker(e, host, PosBody)
}

// signerHosts are the hosts of one provider each: a key that a mounted
// credential file binds to one of them signs assertions for all of them
// (a service account's key, bound to its token_uri, signs the tokens the
// provider's APIs take directly).
var signerHosts = [][]*regexp.Regexp{{regexp.MustCompile(`^(?:[a-z0-9_\-]+\.)+googleapis\.com$`)}}

// signsFor reports whether bs, a value's bindings, bind it to host for
// signing assertions (PosSign): a binding only the launcher makes, for a
// credential file the user mounted.
func signsFor(bs []store.Binding, host string) bool {
	match := func(res []*regexp.Regexp, h string) bool {
		for _, re := range res {
			if re.MatchString(h) {
				return true
			}
		}
		return false
	}
	for _, b := range bs {
		if b.Position != PosSign.String() {
			continue
		}
		if b.Host == host {
			return true
		}
		for _, group := range signerHosts {
			if match(group, b.Host) && match(group, host) {
				return true
			}
		}
	}
	return false
}

// marker decides whether the marker for e may be de-redacted at pos in a
// request to host (an allowlisted destination).
func (r *rules) marker(e store.Entry, host string, pos Position) verdict {
	if e.Type.Personal() {
		return verdict{reason: "personal data is never de-redacted"}
	}
	if r.approved(e.ID, host, pos) {
		return verdict{allow: true}
	}
	if r.mode == gateway.ModeParanoid {
		if bound(e, host, pos) || (r.bindings != nil && r.bindings(e.ID, host, pos)) {
			return verdict{allow: true}
		}
		return verdict{queue: true, reason: "the secret is not bound to this host and field"}
	}
	if r.policy.PublicSurface(host) && pos != PosAuth {
		return verdict{queue: true, reason: "public-surface host: markers are de-redacted in auth headers only"}
	}
	return verdict{allow: true, warn: pos == PosBody}
}

// real decides whether e's value may leave in real form at pos.
func (r *rules) real(e store.Entry, host string, pos Position) verdict {
	if r.bindings != nil {
		// Strict: the sandbox holds no real value, so one in clear is a leak
		// or a guess (invariant 3).
		return verdict{reason: "a value the sandbox must not have, in clear"}
	}
	if !e.InSandbox {
		return verdict{reason: "a redacted value would leave in real form"}
	}
	if e.Type.Personal() {
		// The sandbox's own files hold it; personal data is protected on the
		// LLM path and never de-redacted, but not blocked here.
		return verdict{allow: true, warn: true}
	}
	if bound(e, host, pos) || r.approved(e.ID, host, pos) {
		return verdict{allow: true}
	}
	return verdict{queue: true, reason: "a repository secret may leave only to its own host and field"}
}

// b64 decides whether the marker for e, found inside base64 in a request
// body, may resolve toward host. own says the value is host's own: learned
// from host's responses, or bound to host (a kubeconfig's credential for
// that server). The user approves host's own values per host, all at once
// (marker ID "", PosBodyB64); any other value only by its own approval
// (its marker ID, PosBodyB64). Neither a binding nor the mode stands in
// for an approval. Personal data never resolves, and a public-surface host
// takes no value in a body.
func (r *rules) b64(e store.Entry, host string, own bool) verdict {
	switch {
	case e.Type.Personal():
		return verdict{reason: "personal data is never de-redacted"}
	case r.policy.PublicSurface(host):
		return verdict{reason: "public-surface host: markers are de-redacted in auth headers only"}
	case r.approved(e.ID, host, PosBodyB64), own && r.approved("", host, PosBodyB64):
		return verdict{allow: true, warn: true}
	case own:
		return verdict{queue: true, reason: "base64 markers in request bodies resolve only toward a host the user approved"}
	}
	return verdict{queue: true, reason: "a value that isn't this host's own resolves in base64 only with its own approval"}
}
