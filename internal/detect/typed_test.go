package detect

import (
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/testkit"
)

// TestGuessable has, of what the scan of 220 projects hides outside of tests, values of
// each side of the line, and the ones for which the line is known to be wrong.
func TestGuessable(t *testing.T) {
	for _, c := range []struct {
		name, v string
		t       marker.Type
		want    bool
	}{
		// Written without having been read.
		{"a route", "/api/v1/auth/email/login", marker.Password, true},
		{"a port in a pattern", "::443", marker.IP, true},
		{"an address written out", "2001:0db8:85a3:0000:0000:8a2e:0370:7334", marker.IP, true},
		{"a host with digits", "58d7df-3.myshopify.com", marker.Hostname, true},
		{"a phone number", "+41751112233", marker.Phone, true},
		{"a password with a digit", "hunter2", marker.Password, true},
		{"a password in a known shape", "P@ssw0rd$1", marker.Password, true},
		{"words and signs", "demo.Filament@2021!", marker.Password, true},
		{"a database's address", "root@tcp(localhost:3306)/mysql?multiStatements=true&parseTime=true", marker.Password, true},
		{"a placeholder", "{env:FLAKY_MCP_TOKEN}", marker.Token, true},
		{"a key that says what it is", "replace-with-a-random-string", marker.APIKey, true},
		{"a token cut short", "sk_live_8f2c...e10", marker.Token, true},
		{"a name in the code", "usernameMustBeBetween2And20Characters", marker.Token, true},
		{"the head of a token", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", marker.JWT, true},
		{"a head and a body without a signature", "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ0ZXN0LXVzZXIifQ.", marker.JWT, true},
		{"a login in base64", "YWRtaW46cGFzc3dvcmQ=", marker.APIKey, true},
		{"the start of a cookie", "j%3A%7B%22name%22%3A%22", marker.Token, true},
		{"the line that begins a key", "-----BEGIN RSA PRIVATE KEY-----", marker.PrivateKey, true},
		{"where a key is", "path/to/vapid_private.pem", marker.PrivateKey, true},
		{"a sentence", "Elfelejtetted a jelszavad?", marker.Password, true},
		{"a test's card", "4242424242424242", marker.Card, true},
		{"an example's IBAN", "DE89370400440532013000", marker.IBAN, true},
		// Nobody writes these without having read them.
		{"an issuer's token", testkit.GitHub(3), marker.Token, false},
		{"a password of 16 random characters", "pRf7vG2h1L8nQkW9", marker.Password, false},
		{"a framework's key with signs", "=ug_ucl@yi6^mrcjyz%(u0%&g2adt#bz3@yos%#@*t#t!ypx=a", marker.APIKey, false},
		{"a key in hex", "e00ed8254f827f6c73044941473bb9e9", marker.APIKey, false},
		{"a key in hex with dashes", "b84e4048-15dc-4dd0-8640-f4f60813c8af", marker.APIKey, false},
		{"a signed token", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiI3In0." + testkit.Entropy(43, 4), marker.JWT, false},
		{"a login in base64 with a random password", "Z2l1bnRpX2VuZHBvaW50X3VzZXI6eTBKeEZ5Z0ZwMFZkb0ExY3R2b2c=", marker.Token, false},
		{"a password's hash", "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy", marker.PasswordHash, false},
		{"a line of a key", "MIIBVAIBADANBgkqhkiG9w0BAQEFAASCAT4wggE6AgEAAkEAqhHyZfSsYourNxaY", marker.PrivateKey, false},
		{"a session's cookie", "PHPSESSID=0rhuli6ja9kfdsto74ckamvrdj", marker.Token, false},
		{"an address with a signature", "?sv=2020-02-10&ss=bf&srt=o&sp=rlf&se=2025-06-21T02:09:06Z&sig=1jVlax0%2FNb2c" + testkit.Entropy(30, 5), marker.APIKey, false},
		// Where the line is wrong. Random, and under 16 characters:
		{"a short random password", "d2LkV78zLx!t", marker.Password, true},
		{"a short key in hex", "5fb44823a9d0ae5e4df93daf", marker.APIKey, true},
		// A real card's number has the form of a test's.
		{"a card's number", "4539578763621486", marker.Card, true},
		// An example that everybody knows, and an alphabet, look random.
		{"an example's key in hex", "0123456789abcdef0123456789abcdef", marker.APIKey, false},
		{"an option of a program", "vpp_rkrga=format=bgra:afbc=1", marker.Password, false},
	} {
		if got := Guessable(c.t, c.v); got != c.want {
			t.Errorf("%s: Guessable(%s, %q) = %v", c.name, c.t, c.v, got)
		}
	}
}
