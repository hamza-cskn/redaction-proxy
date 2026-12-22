package gateway

import (
	"testing"

	"redactproxy/internal/testkit"
)

// Hosts that the install of real projects needs and the default policy
// doesn't have. See TestDefaultPolicyFile for the ones it has.
func TestDefaultPolicyOfProjects(t *testing.T) {
	p, err := LoadPolicy("../../deploy/default-policy.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ host, what string }{
		// Elixir: elixirschool/school_house, hexpm/hexpm, mindwendel/mindwendel, plausible/analytics.
		{"repo.hex.pm", "packages of mix deps.get"},
		{"builds.hex.pm", "Hex and Rebar themselves"},
		// Yarn 2 and later: mastodon/mastodon, mikro-orm/nestjs-realworld-example-app, outline/outline.
		{"repo.yarnpkg.com", "the Yarn that corepack fetches"},
	} {
		t.Run(c.host, func(t *testing.T) {
			testkit.Check(t, testkit.Wrong, p.Allowed(c.host, 443) && p.Registry(c.host), "no way to %s", c.what)
		})
	}
}
