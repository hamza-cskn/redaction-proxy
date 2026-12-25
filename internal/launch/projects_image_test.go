package launch

import (
	"os"
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

// Settings and packages that the tools of real projects need in the
// sandbox's image. Whether an install runs through, only a launch shows.
func TestImageOfProjects(t *testing.T) {
	agent, err := os.ReadFile("../../deploy/opencode.Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	layer := SandboxDockerfile("base", "proxy", 1000, 1000, []string{"github.com"}, "")
	for _, c := range []struct {
		name, in, why string
		gap           testkit.Gap
	}{
		// elixirschool/school_house, hexpm/hexpm, plausible/analytics.
		{"HEX_CACERTS_PATH", layer, "Mix brings a list of authorities of its own", testkit.Works},
		// WiseLibs/better-sqlite3, brianc/node-postgres, notiz-dev/nestjs-prisma-starter.
		{"npm_config_nodedir", layer, "node-gyp downloads Node's headers, which the image has", testkit.Wrong},
		// psycopg/psycopg, ultrajson/ultrajson, ageron/handson-ml3.
		{"python3-dev", string(agent), "pip compiles an extension and finds no Python.h", testkit.Wrong},
	} {
		t.Run(c.name, func(t *testing.T) {
			testkit.Check(t, c.gap, strings.Contains(c.in, c.name), "not in the image: %s", c.why)
		})
	}
}
