package postgres

import (
	"io"
	"strings"
	"testing"

	"redactproxy/internal/gateway"
	"redactproxy/internal/testkit"
)

// graphile/starter (scripts/setup_db.js), LukeMathWalker/zero-to-production
// (scripts/init_db.sh) and danny-avila/LibreChat make the application's role
// at setup, with the password their .env has. In the sandbox that is a
// marker, and SQL text goes to the server as it is: the role gets the marker
// for a password, and the application's login, where the proxy puts the real
// one back, fails.
func TestRoleOfProjects(t *testing.T) {
	r := newRig(t, gateway.ModeDefault, noTLS)
	r.srv.set(func(k *conf) { k.method = "trust" })
	res := r.connect(opts{})
	if !res.ok {
		t.Fatalf("%+v", res)
	}
	q := message('Q', []byte("CREATE ROLE app WITH LOGIN PASSWORD '"+r.marker+"'\x00"))
	res.conn.Write(q)
	if _, err := io.ReadFull(res.conn, make([]byte, len(q))); err != nil {
		t.Fatal(err)
	}
	seen, _ := r.srv.read()
	testkit.Check(t, testkit.Wrong, strings.Contains(seen, "PASSWORD '"+r.secret+"'"), "the role's password is the marker")
}
