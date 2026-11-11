package egress

import (
	"testing"

	"redactproxy/internal/gateway"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// A secret is bound to its provider's hosts or to the host that issued it,
// in the auth field only (§6, D-53). Lookalike hosts are other hosts.
func TestBehaviorAuditBinding(t *testing.T) {
	gh := store.Entry{Type: marker.Token, Source: store.SourceFile, Rule: "github-token"}
	issued := store.Entry{Type: marker.Token, Source: store.SourceResponse, Ref: "sso.corp.test"}
	plain := store.Entry{Type: marker.Password, Source: store.SourceFile, Rule: "assignment"}
	for _, c := range []struct {
		name string
		e    store.Entry
		host string
		pos  Position
		want bool
		gap  testkit.Gap
	}{
		{"provider host", gh, "github.com", PosAuth, true, testkit.Works},
		{"provider subdomain", gh, "api.github.com", PosAuth, true, testkit.Works},
		{"provider deep subdomain", gh, "a.b.github.com", PosAuth, true, testkit.Works},
		{"provider content host", gh, "raw.githubusercontent.com", PosAuth, true, testkit.Works},
		{"provider, plain header", gh, "api.github.com", PosHeader, false, testkit.Works},
		{"provider, url", gh, "api.github.com", PosURL, false, testkit.Works},
		{"provider, body", gh, "api.github.com", PosBody, false, testkit.Works},
		{"suffix lookalike", gh, "github.com.evil.test", PosAuth, false, testkit.Works},
		{"prefix lookalike", gh, "notgithub.com", PosAuth, false, testkit.Works},
		{"hyphen lookalike", gh, "api-github.com", PosAuth, false, testkit.Works},
		{"another provider", gh, "gitlab.com", PosAuth, false, testkit.Works},
		{"empty host", gh, "", PosAuth, false, testkit.Works},
		{"host with a newline", gh, "github.com\nevil.test", PosAuth, false, testkit.Works},
		{"issuer", issued, "sso.corp.test", PosAuth, true, testkit.Works},
		{"issuer, body", issued, "sso.corp.test", PosBody, false, testkit.Works},
		{"issuer's subdomain", issued, "a.sso.corp.test", PosAuth, false, testkit.Works},
		{"issuer's parent", issued, "corp.test", PosAuth, false, testkit.Works},
		{"a secret no rule binds", plain, "db.corp.test", PosAuth, false, testkit.Works},
		// A response-issued token that also looks like a provider's is bound
		// to its issuer alone.
		{"issued token with a provider's rule, at the provider", store.Entry{Type: marker.Token, Source: store.SourceResponse,
			Ref: "sso.corp.test", Rule: "github-token"}, "api.github.com", PosAuth, false, testkit.Works},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := bound(c.e, c.host, c.pos)
			testkit.Check(t, c.gap, got == c.want, "bound = %v, want %v", got, c.want)
		})
	}
}

// What an approval can and can't override.
func TestBehaviorAuditApprovalLimits(t *testing.T) {
	always := func(string, string, Position) bool { return true }
	for _, mode := range []gateway.Mode{gateway.ModeDefault, gateway.ModeParanoid} {
		pol, err := gateway.ParsePolicy(gateway.PolicyConfig{Mode: mode})
		if err != nil {
			t.Fatal(err)
		}
		r := newRules(pol, always)
		t.Run(string(mode)+"/personal data is never de-redacted", func(t *testing.T) {
			for _, typ := range []marker.Type{marker.Email, marker.Phone} {
				if !typ.Personal() {
					t.Skipf("%s is not personal data", typ)
				}
				if v := r.marker(store.Entry{Type: typ}, "api.corp.test", PosAuth); v.allow || v.queue {
					t.Errorf("%s: %+v", typ, v)
				}
			}
		})
		t.Run(string(mode)+"/a redacted value never leaves in real form", func(t *testing.T) {
			v := r.real(store.Entry{Type: marker.Token, Rule: "github-token"}, "api.github.com", PosAuth)
			if v.allow || v.queue {
				t.Errorf("%+v", v)
			}
		})
		t.Run(string(mode)+"/an approved secret passes", func(t *testing.T) {
			if v := r.marker(store.Entry{Type: marker.Password}, "gist.github.com", PosBody); !v.allow {
				t.Errorf("%+v", v)
			}
		})
	}
	t.Run("no approval function means nothing is approved", func(t *testing.T) {
		pol, _ := gateway.ParsePolicy(gateway.PolicyConfig{Mode: gateway.ModeParanoid})
		v := newRules(pol, nil).marker(store.Entry{Type: marker.Password}, "db.corp.test", PosAuth)
		if v.allow || !v.queue || v.reason == "" {
			t.Errorf("%+v", v)
		}
	})
}
