package detect

import (
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// knowing returns an engine that knows value.
func knowing(t *testing.T, value string, typ marker.Type) *Engine {
	t.Helper()
	e := engines(t)()
	if _, err := e.store.Register(value, typ, store.Origin{Source: store.SourceFile}); err != nil {
		t.Fatal(err)
	}
	return e
}

// shown returns what e makes of text that the sandbox reads.
func shown(t *testing.T, e *Engine, text string) string {
	t.Helper()
	res, err := e.Redact(text, ProfileDefault, store.Origin{Source: store.SourceSandbox})
	if err != nil {
		t.Fatal(err)
	}
	return res.Text
}

// A long secret is matched in pieces of 16 bytes too. A piece that is text
// is in other files as well: an address, the name of a format, a word of a
// sentence. Those files then lost it. The name ends in the repository.
func TestTextIsNoPieceOfASecret(t *testing.T) {
	random := func(n int, seed uint64) string { return testkit.Entropy(n, seed) }
	path := "/ru/%D0%BA%D0%BE%D1%80%D0%B8%D1%81%D1%82%D1%83%D0%B2%D0%B0%D1%87%D1%96/" + random(20, 3)
	for _, c := range []struct {
		name, secret string
		typ          marker.Type
		other        string
	}{
		{"an address (vaultwarden)", "https://github.com/hadolint/hadolint/releases/download/" + random(24, 1), marker.Token,
			`mimalloc = { git = "https://github.com/microsoft/mimalloc", rev = "v2" }`},
		{"the prefix of a format (sops)", "ENC[AES256_GCM,data:" + random(24, 2) + "=,iv:" + random(43, 4) + "=,type:str]", marker.Token,
			"myapp1: ENC[AES256_GCM,data:zlGNmhTYX5xol4ZZFsiaoGkD73nn"},
		{"the prefix of a key (sops)", "AGE-SECRET-KEY-1" + strings.ToUpper(random(58, 5)), marker.PrivateKey,
			`if !strings.HasPrefix(s, "AGE-SECRET-KEY-1") {`},
		{"the indent of a key (authelia)", "-----BEGIN PUBLIC KEY-----\n              MIIBIjAN" + random(56, 11) + "\n-----END PUBLIC KEY-----", marker.PublicKey,
			"          if ! which ${TOOL}; then\n              MISSING=${TOOL}\n          fi"},
		{"a parameter of a signed address (terraform-provider-aws)", "https://sts.us-gov-west-1.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15&X-Amz-Signature=" + random(64, 6), marker.APIKey,
			"func find(conn *sts.Client) (*sts.GetCallerIdentityOutput, error) {"},
		{"percent-encoded letters (PasswordPusher)", path, marker.Password,
			"/uk/%D0%BA%D0%BE%D1%80%D0%B8%D1%81%D1%82%D1%83%D0%B2%D0%B0%D1%87%D1%96/sign_in(.:format)"},
		{"a call in code (authelia)", "regexp.MustCompile(`^" + random(24, 18), marker.Token, "var reIsMapKey = regexp.MustCompile(`\\.\\*(\\[]|\\.|$)`)"},
		{"a variable in code (graphile/starter)", "${process.env.DATABASE_OWNER_PASSWORD}" + random(24, 19), marker.Password, "    connectionString: process.env.DATABASE_URL,"},
		{"the host of a database (sqlc)", "root:" + random(20, 20) + "@tcp(mysql.shop.example.com:3306)/app", marker.Password, "proxy to mysql.shop.example.com:3307"},
		{"an address in an address", "https://example.com/login?next=https%3A%2F%2Fgithub.com%2Fmicrosoft%2F&state=" + random(24, 10), marker.Token,
			"see https://proxy.example/?u=https%3A%2F%2Fgithub.com%2Fgolang%2Fgo"},
		{"Korean (chatwoot)", "비밀번호 재설정 링크를 보냈습니다 " + random(16, 7), marker.Password, "  title: 비밀번호 재설정"},
		{"Afrikaans (authelia)", "Uitgebreide inligting vir WebAuthn Kredential {{description}}", marker.APIKey, "Vertoon inligting vir WebAuthn Kredential"},
		{"Russian (authelia)", "Введите новый пароль для входа " + random(16, 8), marker.Password, "label: Введите новый адрес"},
		{"Hungarian (LibreChat)", "Most már bejelentkezhet az új jelszavával.", marker.Password, "Már bejelentkezhet."},
		{"Slovak", "Neplatný kľúč, získajte nový " + random(16, 9), marker.Password, "label: Neplatný kľúč súboru"},
	} {
		e := knowing(t, c.secret, c.typ)
		if got := shown(t, e, c.other); got != c.other {
			t.Errorf("%s: got  %s\n\twant %s", c.name, got, c.other)
		}
		if got := shown(t, e, "x "+c.secret+" y"); strings.Contains(got, c.secret) {
			t.Errorf("%s: the secret itself stays readable", c.name)
		}
	}
}

// What such a check must not open: 24 bytes of a random secret hold one of
// its pieces at every place, in whatever letters it is written, and next to
// text.
func TestPiecesOfRandomSecretsStayKnown(t *testing.T) {
	pick := func(set string, n int, seed uint64) string {
		b := []byte(testkit.Entropy(n, seed))
		for i := range b {
			b[i] = set[(int(b[i])*31+i*7+int(b[(i+1)%n]))%len(set)]
		}
		return string(b)
	}
	const digits, lower = "0123456789", "abcdefghijklmnopqrstuvwxyz"
	upper := strings.ToUpper(lower)
	for _, set := range []struct{ name, chars string }{
		{"base62", digits + lower + upper}, {"base64", digits + lower + upper + "+/"}, {"base64url", digits + lower + upper + "-_"},
		{"base36", digits + lower}, {"base32", upper + "234567"}, {"hex", digits + "abcdef"}, {"digits", digits},
		{"letters", lower + upper}, {"lower", lower}, {"signs", digits + lower + upper + "!@#$%^&*()=[]{}"},
	} {
		for seed := uint64(1); seed <= 12; seed++ {
			for _, around := range [][2]string{{"", ""}, {"key-", ""}, {"password=", "&user=application"}} {
				random := pick(set.chars, 40, seed)
				e := knowing(t, around[0]+random+around[1], marker.APIKey)
				for off := 0; off+24 <= len(random); off += 4 {
					cut := random[off : off+24]
					if got := shown(t, e, "x "+cut+" y"); strings.Contains(got, cut) {
						t.Errorf("%s in %q: a piece of it is readable: %q", set.name, around, cut)
					}
				}
			}
		}
	}
}

// Known gaps of the pieces, on both sides.
func TestPiecesKnownGaps(t *testing.T) {
	// A part of a password made of words, cut off from the rest. The price
	// of leaving text out (docs/opencode.md, the dictionary).
	words := strings.Join([]string{"correct", "horse", "battery", "staple"}, "-")
	got := shown(t, knowing(t, words, marker.Password), "the log ends in "+words[:16]+"\n")
	testkit.Check(t, testkit.Leak, !strings.Contains(got, words[:16]), "a part of it is readable: %s", got)

	// A language's words without a letter outside of ASCII read as random
	// (authelia's Finnish).
	const save = "Tallennuksen vaihtamisessa tapahtui virhe\n"
	got = shown(t, knowing(t, "Salasanan vaihtamisessa tapahtui virhe", marker.Password), save)
	testkit.Check(t, testkit.FalsePositive, got == save, "got %s", got)

	// So does a name next to such a word (authelia's Croatian).
	const again = "label: Nova WebAuthn vjerodajnica\n"
	got = shown(t, knowing(t, "Proširene informacije za WebAuthn vjerodajnicu {{description}}", marker.APIKey), again)
	testkit.Check(t, testkit.FalsePositive, got == again, "got %s", got)

	// No gaps any more (TestPublicPieceOfASecret has their counter-tests): the
	// parameters of a signed address (terraform-provider-aws).
	const query = "const q = \"X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Date=\"\n"
	got = shown(t, knowing(t, "https://sts.amazonaws.com/?Version=2011-06-15&X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature="+testkit.Entropy(64, 21), marker.APIKey), query)
	testkit.Check(t, testkit.Works, got == query, "got %s", got)

	// A made-up key of the alphabet, with a date behind it: the alphabet is
	// in other files too (terraform-provider-aws).
	const abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	signed := "https://sts.amazonaws.com/?X-Amz-Credential=ASI" + abc[:17] + "%2F20191216%2Fus-west-2%2Fsts%2Faws4_request&X-Amz-Signature=" + testkit.Entropy(64, 13)
	ascii := "in ASCII order: `<=>?@" + abc + "[]^`\n"
	got = shown(t, knowing(t, signed, marker.APIKey), ascii)
	testkit.Check(t, testkit.Works, got == ascii, "got %s", got)

	// What sops encrypted is no secret, and sops can't read a marker.
	sops := `{"db": {"password": "ENC[AES256_GCM,data:` + testkit.Entropy(24, 14) + `=,iv:` + testkit.Entropy(43, 15) + `=,tag:` + testkit.Entropy(22, 16) + `==,type:str]"}}`
	expectKept(t, testkit.FalsePositive, Config{}, sops+"\n", ProfileSecretHeavy)
}

// Known gaps: values that one line teaches and that are no secret in
// another file. The rule that took them is right about secrets in the same
// place: those are known everywhere.
func TestLearnedValuesThatAreNone(t *testing.T) {
	pw := testkit.Entropy(20, 17)
	for _, tc := range []struct {
		name, from, other string
		gap               testkit.Gap
	}{
		{"a name in capitals under a key (terraform-provider-aws)", `  kms_encryption_key          = "AWS_OWNED_KMS_KEY"`, `stringvalidator.OneOf("AWS_OWNED_KMS_KEY"),`, testkit.FalsePositive},
		{"an example with a sign (terraform-provider-aws)", `    password = "test!"`, `value: "/test!/",`, testkit.FalsePositive},
		{"words as a passphrase (crush)", `{"passphrase": "lorem ipsum dolor sit"}`, `strings.Repeat("lorem ipsum dolor sit amet ", 30)`, testkit.FalsePositive},
		{"a header's syntax (packagist)", "  `Authorization: Bearer username:apiToken` (takes precedence)", "// Test with Bearer token in format username:apiToken", testkit.Works},
		{"a sentence about the header (n8n)", "// - Authorization: Bearer provides the user identity", "The node provides two outputs.", testkit.Works},
		{"a word behind Basic (n8n)", "scrubSecretsInText('Authorization: Basic authentication')", "if (authentication === 'googleVertexAiApi') {", testkit.Works},
		{"a sentence behind a key (chatwoot)", "    reset_password: 비밀번호 재설정 요청이 처리되었습니다.", "    reset_password: 비밀번호 재설정 요청이 처리되었습니다.", testkit.FalsePositive},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, _ := newEngine(t, Config{})
			shown(t, e, tc.from+"\n")
			got := shown(t, e, tc.other+"\n")
			testkit.Check(t, tc.gap, got == tc.other+"\n", "got %s", got)
		})
	}
	for _, tc := range [][2]string{
		{`  kms_encryption_key          = "PW"`, `stringvalidator.OneOf("PW"),`},
		{`    password = "PW!"`, `value: "PW!",`},
		{`{"passphrase": "lorem PW dolor sit"}`, `unlock("lorem PW dolor sit")`},
		{"  `Authorization: Bearer username:PW` (takes precedence)", "// Test with Bearer token username:PW"},
		{"scrubSecretsInText('Authorization: Basic PW')", "if (authentication === 'PW') {"},
		{"// - Authorization: Bearer PW the user identity", "The node PW two outputs."},
	} {
		e, _ := newEngine(t, Config{})
		shown(t, e, strings.Replace(tc[0], "PW", pw, 1)+"\n")
		testkit.AssertNoLeak(t, shown(t, e, strings.Replace(tc[1], "PW", pw, 1)+"\n"), tc[1], pw)
	}
}

// A type's name in a secret file, with capitals and a digit in it, looks
// random, and every file with the name lost it (n8n, whose tests keep a
// credentials.json; TestTypeNamesInASecretFile). A secret there stays hidden.
func TestTypeNameInASecretFile(t *testing.T) {
	expectKept(t, testkit.Works, Config{}, `{"type": "microsoftTeamsOAuth2Api", "name": "Teams"}`+"\n", ProfileSecretHeavy)
	pw := testkit.Entropy(20, 22)
	expectRedacted(t, testkit.Works, Config{}, `{"type": "`+pw+`", "name": "Teams"}`+"\n", ProfileSecretHeavy, pw)
}
