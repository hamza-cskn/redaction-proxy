package detect

import (
	"encoding/base64"
	"encoding/json"
	"net"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// What programs parse is redacted to something they can parse: an address
// to an address, a host name to a host name, a JWT to a JWT. Each is its
// value's marker in another spelling. A password stays a marker.
func TestRedactGivesStandins(t *testing.T) {
	e, st := newEngine(t, Config{})
	sig := testkit.Entropy(43, 31)
	jwt := testkit.JWT(`{"alg":"HS256","typ":"JWT"}`, `{"aud":"billing","exp":1900000000,"email":"alice@corp.example","iss":"https://sso.corp.internal"}`, sig)
	pw := testkit.Entropy(20, 32)
	in := "server: https://10.1.2.3:6443\nallow: 10.8.0.0/24\npeer: fd00:12::7\nhost: db-1.corp.internal\ntoken: " + jwt + "\npassword: " + pw + "\n"
	res, err := e.Redact(in, ProfileDefault, store.Origin{Source: store.SourceFile})
	if err != nil {
		t.Fatal(err)
	}
	testkit.AssertNoLeak(t, res.Text, "redacted text", "10.1.2.3", "10.8.0.0", "fd00:12::7", "db-1.corp.internal", sig, pw, "alice@corp.example", "sso.corp.internal")
	field := func(key string) string {
		_, rest, _ := strings.Cut(res.Text, key+": ")
		v, _, _ := strings.Cut(rest, "\n")
		return v
	}
	if h, _, err := net.SplitHostPort(strings.TrimPrefix(field("server"), "https://")); err != nil || net.ParseIP(h) == nil {
		t.Errorf("server %q: want an address and a port", field("server"))
	}
	if _, n, err := net.ParseCIDR(field("allow")); err != nil || n.String() != field("allow") {
		t.Errorf("allow %q: want a network (%v)", field("allow"), err)
	}
	if ip := net.ParseIP(field("peer")); ip == nil || ip.To4() != nil {
		t.Errorf("peer %q: want an IPv6 address", field("peer"))
	}
	if h := field("host"); !strings.HasSuffix(h, standin.HostSuffix) {
		t.Errorf("host %q: want a name under %s", h, standin.HostSuffix)
	}
	if m := marker.FindAll(field("password")); len(m) != 1 || m[0].Type != marker.Password {
		t.Errorf("password %q: want its marker", field("password"))
	}
	parts := strings.Split(field("token"), ".")
	if len(parts) != 3 {
		t.Fatalf("token %q: want three parts", field("token"))
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	var claims map[string]any
	if err != nil || json.Unmarshal(payload, &claims) != nil {
		t.Fatalf("token payload %q: want JSON (%v)", payload, err)
	}
	if claims["aud"] != "billing" || claims["exp"] != float64(1900000000) {
		t.Errorf("token payload %q: aud and exp changed", payload)
	}

	// Each stand-in is found as the marker of its value.
	var types []string
	for _, m := range standin.FindAll(st, res.Text) {
		en, ok := st.Lookup(m.ID)
		if !ok || !strings.Contains(in, en.Value) {
			t.Errorf("%q is no registered value's marker", res.Text[m.Start:m.End])
		}
		types = append(types, string(m.Type))
	}
	if got := strings.Join(types, " "); got != "ip ip ip hostname jwt password" {
		t.Errorf("found %q", got)
	}

	// Redacted text is left as it is: on its own, inside a JSON document,
	// and under base64, where detection decodes.
	doc, _ := json.Marshal(map[string]string{"out": res.Text})
	for name, text := range map[string]string{"text": res.Text, "JSON": string(doc),
		"base64": "data: " + base64.StdEncoding.EncodeToString([]byte(strings.Join([]string{field("server"), field("allow"), field("peer"), field("host")}, " ")))} {
		again, err := e.Redact(text, ProfileDefault, store.Origin{Source: store.SourceSandbox})
		if err != nil || again.Text != text {
			t.Errorf("%s redacted twice changed (%v):\n%q\n%q", name, err, text, again.Text)
		}
	}
	// The same value gets the same stand-in wherever it is seen again.
	if again, _ := e.Redact("ping 10.1.2.3", ProfileDefault, store.Origin{Source: store.SourceSandbox}); !strings.Contains(field("server"), strings.TrimPrefix(again.Text, "ping ")) {
		t.Errorf("10.1.2.3 is %q in one place and %q in another", field("server"), again.Text)
	}
}
