package detect

import (
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

// assignRE is what assignments replaced: the same pairs, with values of 512
// characters at most.
var assignRE = re(`(?i)([A-Za-z0-9_.\-]*` + secretKeyWord + `)["']?[ \t]*(?:=>|:=|=|:)[ \t]*(?:"((?:[^"\\\r\n]|\\.){1,512}|[^"\r\n]{1,512})"|'((?:[^'\\\r\n]|\\.){1,512}|[^'\r\n]{1,512})'|([^\s"'#;,&]{1,512}))`)

// Up to 512 characters nothing changed: assignments finds what the regular
// expression found, in texts made of what both look at. Only the next setting
// in the same string is no longer part of a value (nextSettingRE), and a string
// in another string is read since, as are three quotes (wrapped). Behind a line break that is
// written the name begins with its own first letter (keyAt).
func TestAssignmentsAsTheExpression(t *testing.T) {
	pieces := []string{"password", "db.PassWord", "my_token", "api-key", "key", "secret_key_base", "x", "a1", ".", "-", "_", "é",
		"=", ":", ":=", "=>", "==", "::", " ", "\t", "\n", "\r\n", `"`, "'", `\`, `\"`, `\'`, `\n`, `\\`, "#", ";", ",", "&",
		"(", ")", "{", "}", "$", "%", "<", ">", "hunter2", "abcd", "value", strings.Repeat("v", 509), strings.Repeat("é ", 254)}
	next := re(nextSettingRE.String()[1:])
	behind := re(`(?i)\\n[A-Za-z0-9_.\-]*` + secretKeyWord)
	inString := re(`\\["'][ \t]*[=:]|[=:>][ \t]*(?:\\+["']|"""|''')`)
	valid := func(ms [][]int) [][]int { // what matchAssignment would look at: four characters or more
		return slices.DeleteFunc(ms, func(m []int) bool { return max(m[5], m[7], m[9])-max(m[4], m[6], m[8]) < 4 })
	}
	r, same := rand.New(rand.NewPCG(1, 2)), 0
	for range 60000 {
		var b strings.Builder
		for range 3 + r.IntN(14) {
			b.WriteString(pieces[r.IntN(len(pieces))])
		}
		text := b.String()
		if next.MatchString(text) || inString.MatchString(text) || behind.MatchString(text) {
			continue
		}
		got, want := valid(assignments(text, 0, len(text))), valid(assignRE.FindAllStringSubmatchIndex(text, -1))
		if slices.ContainsFunc(got, func(m []int) bool { return long(text[max(m[4], m[6], m[8]):max(m[5], m[7], m[9])]) }) {
			continue
		}
		if same++; !slices.EqualFunc(got, want, slices.Equal) {
			t.Fatalf("%q:\n got %v\nwant %v", text, got, want)
		}
	}
	if same < 50000 {
		t.Errorf("only %d texts had no longer value", same)
	}
}

// A random key may start with a slash: one of 64 in base64, so one of 64
// secret keys of AWS. A path is words, whatever its length.
func TestKeyThatStartsWithASlash(t *testing.T) {
	key, long := "/"+testkit.Entropy(39, 9211), "/"+testkit.Entropy(900, 9212)
	for _, c := range []struct {
		name string
		gap  testkit.Gap
		text string
		gone string
	}{
		{"Terraform", testkit.Works, "secret_key = \"" + key + "\"\n", key},
		{"JSON", testkit.Works, `{"SecretAccessKey": "` + key + `"}`, key},
		{"YAML", testkit.Works, "aws_secret_access_key: " + key + "\n", key},
		{"32 bytes", testkit.Works, "encryption_key: '" + key + "abc='\n", key},
		{"a password", testkit.Works, "password: " + key + "\n", key},
		{"a long token", testkit.Works, "session_token = \"" + long + "\"\n", long},
	} {
		t.Run(c.name, func(t *testing.T) { limGone(t, c.gap, c.text, c.gone) })
	}
	for seed := range uint64(300) { // whatever its characters are
		key := "/" + digits(39, 9300+seed, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")
		if out, _ := limRedact(t, "secret_key = \""+key+"\"\n"); strings.Contains(out, key) {
			t.Errorf("a key is shown: %q", out)
		}
	}
	for _, path := range []string{"/etc/ssl/private/server.pem", "/run/secrets/api_key", "../config/master.key",
		// Of letters, digits and slashes alone, like a key.
		"/o/oauth2/v2/auth", "/etc/letsencrypt/live/privkey1", "/var/lib/kubelet/pki/current", "/api/v1/auth/callback/google",
		"/opt/homebrew/etc/openssl3/private", "/Users/Shared/Keys/Production2024/server"} {
		if out, _ := limRedact(t, "private_key = \""+path+"\"\n"); !strings.Contains(out, path) {
			t.Errorf("a path is hidden: %q", out)
		}
	}
}

// digits returns n random characters of alphabet.
func digits(n int, seed uint64, alphabet string) string {
	r := rand.New(rand.NewPCG(seed, 7))
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[r.IntN(len(alphabet))]
	}
	return string(b)
}
