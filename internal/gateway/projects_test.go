package gateway

import (
	"testing"

	"redactproxy/internal/testkit"
)

// Hosts that the install of real projects needs, and whether the default policy
// has them. See TestDefaultPolicyFile for the registries that every language
// needs.
func TestDefaultPolicyOfProjects(t *testing.T) {
	p, err := LoadPolicy("../../deploy/default-policy.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		host, what string
		gap        testkit.Gap
	}{
		// Elixir: elixirschool/school_house, hexpm/hexpm, mindwendel/mindwendel, plausible/analytics.
		{"repo.hex.pm", "packages of mix deps.get", testkit.Works},
		{"builds.hex.pm", "Hex and Rebar themselves", testkit.Works},
		// Yarn 2 and later: mastodon/mastodon, mikro-orm/nestjs-realworld-example-app, outline/outline.
		{"repo.yarnpkg.com", "the Yarn that corepack fetches", testkit.Wrong},
	} {
		t.Run(c.host, func(t *testing.T) {
			testkit.Check(t, c.gap, p.Allowed(c.host, 443) && p.Registry(c.host), "no way to %s", c.what)
		})
	}
	// Where a package is published, and an account's keys are made.
	if p.Allowed("hex.pm", 443) {
		t.Error("hex.pm is allowed")
	}
}
