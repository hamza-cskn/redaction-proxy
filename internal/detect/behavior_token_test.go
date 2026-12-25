package detect

import (
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// Behaviour suite for JWTs and provider tokens. Each case states the wanted
// behaviour; a case the engine doesn't meet carries its gap kind.

// tokCase is one input with what should happen to it.
type tokCase struct {
	name    string
	teach   string // redacted first on the same engine (taint sweep cases)
	text    string
	profile Profile
	secret  string      // must not survive in the output
	typ     marker.Type // wanted type of the finding that holds secret
	wide    bool        // the finding may be wider than secret
	keep    []string    // must stay readable
	same    bool        // the whole text must come out unchanged
	cfg     Config
	gap     testkit.Gap
}

// tokRedact wants secret gone. With a type, one finding must be exactly
// secret and of that type.
func tokRedact(name, text, secret string, typ marker.Type) tokCase {
	return tokCase{name: name, text: text, secret: secret, typ: typ}
}

// tokKeep wants the pieces readable; without pieces, the text unchanged.
func tokKeep(name, text string, pieces ...string) tokCase {
	return tokCase{name: name, text: text, keep: pieces, same: len(pieces) == 0}
}

func (c tokCase) gapped(g testkit.Gap) tokCase   { c.gap = g; return c }
func (c tokCase) heavy() tokCase                 { c.profile = ProfileSecretHeavy; return c }
func (c tokCase) paranoid() tokCase              { c.cfg.Paranoid = true; return c }
func (c tokCase) widened() tokCase               { c.wide = true; return c }
func (c tokCase) keeping(p ...string) tokCase    { c.keep = append(c.keep, p...); return c }
func (c tokCase) after(teach string) tokCase     { c.teach = teach; return c }
func (c tokCase) named(prefix string) tokCase    { c.name = prefix + c.name; return c }
func (c tokCase) gappedIf(g testkit.Gap) tokCase { return c.gapped(g) }

func tokRun(t *testing.T, cases []tokCase) {
	t.Helper()
	seen := map[string]bool{}
	for _, c := range cases {
		if seen[c.name] {
			t.Fatalf("test bug: two cases named %q", c.name)
		}
		seen[c.name] = true
		t.Run(c.name, func(t *testing.T) { tokCheck(t, c) })
		for language, names := range otherLanguages { // a name counts there as it does in English, gaps and all
			o := c
			if o.text = names.Replace(c.text); o.text == c.text || names.Replace(c.secret) != c.secret ||
				language == "French" && c.profile == ProfileSecretHeavy { // there its "passe" always said something
				continue
			}
			o.teach, o.keep = names.Replace(c.teach), nil
			for _, k := range c.keep {
				text, marker, found := strings.Cut(k, "__redacted_") // its type stays
				if text = names.Replace(text); found {
					text += "__redacted_" + marker
				}
				o.keep = append(o.keep, text)
			}
			t.Run(c.name+", in "+language, func(t *testing.T) { tokCheck(t, o) })
		}
	}
}

// tokCheck redacts the case with a fresh engine and compares with the
// wanted behaviour. The kind of a failure must be the kind the case is
// marked with.
func tokCheck(t *testing.T, c tokCase) {
	t.Helper()
	e, _ := newEngine(t, c.cfg)
	if c.teach != "" {
		if _, err := e.Redact(c.teach, c.profile, store.Origin{}); err != nil {
			t.Fatalf("Redact: %v", err)
		}
	}
	res, err := e.Redact(c.text, c.profile, store.Origin{})
	if err != nil {
		t.Fatalf("Redact: %v", err)
	}
	res.Text = standin.Markers(e.store, res.Text)
	kind, msg := testkit.Works, ""
	if c.secret != "" {
		if w, leaked := testkit.FindLeak(res.Text, c.secret); leaked {
			kind, msg = testkit.Leak, fmt.Sprintf("%q is left in the output", w)
		}
	}
	if kind == testkit.Works {
		for _, piece := range c.keep {
			if !strings.Contains(res.Text, piece) {
				kind, msg = testkit.FalsePositive, fmt.Sprintf("%q was redacted", piece)
				break
			}
		}
		if c.same && res.Text != c.text {
			kind, msg = testkit.FalsePositive, "the text changed"
		}
	}
	if kind == testkit.Works && c.secret != "" && c.typ != "" {
		kind, msg = testkit.Wrong, "no finding holds the secret"
		for _, f := range res.Findings {
			switch {
			case f.Value == c.secret || (c.wide && strings.Contains(f.Value, c.secret)):
				if f.Type == c.typ {
					kind, msg = testkit.Works, ""
				} else {
					msg = fmt.Sprintf("type is %s, want %s", f.Type, c.typ)
				}
			case strings.Contains(f.Value, c.secret):
				msg = fmt.Sprintf("the finding is wider than the secret: %q", f.Value)
			}
		}
	}
	if kind != testkit.Works && c.gap != testkit.Works && kind != c.gap {
		t.Errorf("marked as %q but the failure is %q: %s", c.gap, kind, msg)
	}
	testkit.Check(t, c.gap, kind == testkit.Works, "kind=%s case=%q: %s; output %q; findings %s",
		kind, c.name, msg, tokShort(res.Text), tokShort(describe(res.Findings)))
}

func tokShort(s string) string {
	if len(s) > 300 {
		return s[:300] + "…"
	}
	return s
}

// tokBytes returns n reproducible bytes that look random.
func tokBytes(seed string, n int) []byte {
	var out []byte
	for i := 0; len(out) < n; i++ {
		sum := sha512.Sum512([]byte(fmt.Sprintf("%s/%d", seed, i)))
		out = append(out, sum[:]...)
	}
	return out[:n]
}

func tokHex(seed string, n int) string { return hex.EncodeToString(tokBytes(seed, n))[:n] }

func tokUUID(seed string) string {
	h := tokHex(seed, 32)
	return h[:8] + "-" + h[8:12] + "-4" + h[13:16] + "-a" + h[17:20] + "-" + h[20:32]
}

func TestBehaviorTokJWT(t *testing.T) {
	const hdr = `{"alg":"HS256","typ":"JWT"}`
	const pay = `{"sub":"1234567890","name":"Ada Example","iat":1516239022}`
	sig := testkit.Entropy(43, 11)
	h, p := testkit.B64URL(hdr), testkit.B64URL(pay)
	jwt := h + "." + p + "." + sig
	jwt2 := testkit.JWT(`{"alg":"RS256","kid":"k1"}`, `{"sub":"second","aud":"api"}`, testkit.Entropy(86, 12))

	none := testkit.JWT(`{"alg":"none"}`, pay, "")
	jwe := testkit.B64URL(`{"alg":"RSA-OAEP","enc":"A256GCM"}`) + "." + testkit.Entropy(60, 13) + "." +
		testkit.Entropy(16, 14) + "." + testkit.Entropy(40, 15) + "." + testkit.Entropy(22, 16)
	four := h + "." + p + "." + testkit.Entropy(20, 17) + "." + testkit.Entropy(20, 18)
	noAlg := testkit.JWT(`{"typ":"JWT","kid":"k1"}`, pay, sig)
	spaced := testkit.JWT(`{ "alg" : "ES256" , "typ" : "JWT" }`, pay, sig)
	notJSON := testkit.B64URL("this is not json at all") + "." + p + "." + sig
	padded := base64.URLEncoding.EncodeToString([]byte(`{"alg":"HS256" }`)) + "." +
		base64.URLEncoding.EncodeToString([]byte(pay+" ")) + "." + sig
	if !strings.Contains(padded, "=") {
		t.Fatal("test bug: the padded JWT has no padding")
	}
	// Standard base64 (+ and /) where base64url is expected: some
	// libraries and hand-made tokens do this.
	stdSig := h + "." + p + "." + testkit.Entropy(20, 19) + "+/" + testkit.Entropy(20, 20) + "+" + testkit.Entropy(6, 21)
	stdPayJSON := `{"a":">>>","b":"???","sub":"standard-base64-subject"}`
	stdPay := base64.RawStdEncoding.EncodeToString([]byte(stdPayJSON))
	if !strings.ContainsAny(stdPay, "+/") {
		t.Fatal("test bug: the payload has no + or /")
	}
	stdBody := base64.RawStdEncoding.EncodeToString([]byte(hdr)) + "." + stdPay + "." + sig

	longJWT := testkit.JWT(hdr, `{"sub":"1","data":"`+testkit.Entropy(12000, 22)+`"}`, sig)
	bigHeader := testkit.JWT(`{"alg":"RS256","x5c":["`+testkit.Entropy(6000, 23)+`"]}`, pay, sig)
	bigJWE := testkit.JWT(`{"alg":"RSA-OAEP","enc":"A256GCM","x5c":["`+testkit.Entropy(6000, 24)+`"]}`, testkit.Entropy(256, 25), testkit.Entropy(16, 26)) +
		"." + testkit.Entropy(300, 27) + "." + testkit.Entropy(22, 28)
	half := len(p) / 2
	mid := len(h) + 1 + half // inside the payload
	inSig := len(h) + 1 + len(p) + 1 + 20
	var wrapped strings.Builder
	for i := 0; i < len(jwt); i += 64 {
		wrapped.WriteString(jwt[i:min(i+64, len(jwt))] + "\n")
	}

	tokRun(t, []tokCase{
		// Shapes.
		tokRedact("valid three parts", jwt, jwt, marker.JWT),
		tokRedact("in a sentence", "the token "+jwt+" expired", jwt, marker.JWT).keeping("the token ", " expired"),
		tokRedact("alg none with an empty signature", "t="+none, none, marker.JWT),
		tokRedact("five parts (JWE)", jwe, jwe, marker.JWT),
		tokRedact("four parts", four, four, marker.JWT),
		tokRedact("header JSON with spaces", spaced, spaced, marker.JWT),
		tokRedact("padded base64", padded, padded, marker.JWT),
		tokRedact("12 kB payload", "jwt: "+longJWT+"\n", longJWT, marker.JWT),
		tokRedact("two tokens on two lines", jwt+"\n"+jwt2, jwt2, marker.JWT),
		tokRedact("two tokens separated by a comma", jwt+","+jwt2, jwt, marker.JWT),
		// Debatable: without "alg" it is not a JWS (RFC 7515), but two base64url
		// JSON objects and a signature are still someone's token.
		tokRedact("header without alg", noAlg, noAlg, marker.JWT),
		// With a certificate chain in it a header has several kilobytes. In a
		// JWE it was none from 4 kB on.
		tokRedact("header of 8 kB (x5c chain)", bigHeader, bigHeader, marker.JWT),
		tokRedact("header of 8 kB in five parts (JWE)", bigJWE, bigJWE, marker.JWT),
		tokRedact("standard base64 in the signature", stdSig, stdSig, marker.JWT).gapped(testkit.Leak),
		tokRedact("standard base64 in header and payload", stdBody, stdBody, marker.JWT).gapped(testkit.Leak),
		// Header and payload alone carry the claims, and are what is left of
		// a token cut by a length limit.
		tokRedact("two parts only", h+"."+p, h+"."+p, marker.JWT).gapped(testkit.Leak),
		tokRedact("cut in the signature", jwt[:inSig], jwt[:inSig], marker.JWT),
		tokRedact("cut in the payload", "token "+jwt[:mid], jwt[:mid], marker.JWT).gapped(testkit.Leak),
		tokRedact("cut in the payload, printed with an ellipsis", "token "+jwt[:mid]+"...", jwt[:mid], marker.JWT).widened(),
		tokRedact("line break in the payload", jwt[:mid]+"\n"+jwt[mid:], jwt, "").gapped(testkit.Leak),
		tokRedact("line break in the signature", jwt[:inSig]+"\n"+jwt[inSig:], jwt, "").gapped(testkit.Leak),
		tokRedact("space in the payload", jwt[:mid]+" "+jwt[mid:], jwt, "").gapped(testkit.Leak),
		tokRedact("wrapped at 64 columns", wrapped.String(), jwt, "").gapped(testkit.Leak),
		tokRedact("base64 of a token", "echo "+base64.StdEncoding.EncodeToString([]byte(jwt))+" | base64 -d",
			base64.StdEncoding.EncodeToString([]byte(jwt)), marker.JWT),

		// Neighbours.
		tokRedact("after Bearer in a header", "Authorization: Bearer "+jwt, jwt, marker.JWT),
		tokRedact("after an equals sign", "token="+jwt, jwt, marker.JWT),
		tokRedact("in a URL query", "https://app.example.com/cb?id_token="+jwt+"&state=xyz", jwt, marker.JWT).keeping("&state=xyz", "https://app.example.com/cb?"),
		tokRedact("in a URL fragment", "https://app.example.com/#access_token="+jwt, jwt, marker.JWT),
		tokRedact("as a URL path segment", "https://app.example.com/verify/"+jwt+"/done", jwt, marker.JWT).keeping("/done").gapped(testkit.FalsePositive),
		tokRedact("in a cookie header", "Cookie: session="+jwt, jwt, marker.JWT).widened(),
		tokRedact("in a set-cookie header", "Set-Cookie: jwt="+jwt+"; HttpOnly; Path=/", jwt, marker.JWT).widened(),
		tokRedact("in a JS cookie string", `document.cookie = "auth=`+jwt+`; path=/"`, jwt, marker.JWT),
		tokRedact("JSON value", `{"id_token":"`+jwt+`","expires_in":3600}`, jwt, marker.JWT).keeping(`"expires_in":3600`),
		tokRedact("in double quotes in code", `const t = "`+jwt+`";`, jwt, marker.JWT),
		tokRedact("in parentheses", "verify("+jwt+")", jwt, marker.JWT),
		tokRedact("at the end of a sentence", "The token is "+jwt+". Use it.", jwt, marker.JWT).widened().keeping(" Use it."),
		tokRedact("glued to preceding letters", "id"+jwt, jwt, "").gapped(testkit.Leak),
		tokRedact("glued to a preceding underscore", "v2_"+jwt, jwt, "").gapped(testkit.Leak),
		tokRedact("glued to a preceding dash", "session-"+jwt, jwt, ""),
		tokRedact("glued to a preceding dot", "prefix."+jwt, jwt, ""),

		// Dotted text that is not a JWT.
		tokKeep("header not JSON", notJSON),
		tokKeep("header alone", "decoded header "+h),
		tokKeep("version", "release v1.24.3 is out"),
		tokKeep("semver with build", "1.4.0-rc.1+build.5"),
		tokKeep("dotted version chain", "python3.11.4 and libssl.so.1.1"),
		tokKeep("java package", "import com.example.app.MainActivity;"),
		tokKeep("java class path", "org.apache.commons.lang3.StringUtils.isBlank(x)"),
		tokKeep("dotnet namespace", "System.Collections.Generic.List"),
		tokKeep("file name a.b.c", "open a.b.c and archive.tar.gz"),
		tokKeep("minified file name", "jquery-3.7.1.min.js and README.zh-CN.md"),
		tokKeep("typescript declaration", "types/index.d.ts"),
		tokKeep("three base64 words", "Zm9v.YmFy.YmF6"),
		tokKeep("three long base64url words", testkit.B64URL("hello world one")+"."+testkit.B64URL("hello world two")+"."+testkit.B64URL("hello world three")),
		tokKeep("domain", "see www.example.com and en.wikipedia.org"),
		tokKeep("property path", "user.profile.settings.theme = dark"),
		tokKeep("kubernetes label", "app.kubernetes.io/name: web"),
		tokKeep("method chain", "module.exports.handler.call(this)"),
		tokKeep("ellipsis and double dots", "wait... a..b ...done"),
		tokKeep("words starting with ey", "eyeball.eyesight.eyelid"),
	})
}

type tokProvider struct {
	name  string
	typ   marker.Type
	full  string // a token of realistic length
	short string // one character below the rule's minimum
}

func tokProviders() []tokProvider {
	e := testkit.Entropy
	up := func(n int, seed uint64) string { return strings.ToUpper(e(n, seed)) }
	digits := func(n int, seed uint64) string {
		b := []byte(e(n, seed))
		for i := range b {
			b[i] = '0' + b[i]%10
		}
		return string(b)
	}
	return []tokProvider{
		{"github classic", marker.Token, "ghp_" + e(36, 101), "ghp_" + e(19, 101)},
		{"github fine-grained", marker.Token, "github_pat_" + e(22, 102) + "_" + e(59, 103), "github_pat_" + e(19, 102)},
		{"github oauth", marker.Token, "gho_" + e(36, 104), "gho_" + e(19, 104)},
		{"gitlab personal", marker.Token, "glpat-" + e(20, 105), "glpat-" + e(7, 105)},
		{"slack bot", marker.Token, "xoxb-" + digits(12, 106) + "-" + digits(13, 107) + "-" + e(24, 108), "xoxb-" + e(9, 106)},
		{"slack app", marker.Token, "xapp-1-" + up(11, 109) + "-" + digits(13, 110) + "-" + e(64, 111), "xapp-" + e(9, 109)},
		{"stripe secret", marker.APIKey, "sk_live_" + e(24, 112), "sk_live_" + e(7, 112)},
		{"stripe webhook", marker.APIKey, "whsec_" + e(32, 113), "whsec_" + e(7, 113)},
		{"anthropic", marker.APIKey, "sk-ant-api03-" + e(93, 114), "sk-ant-" + e(9, 114)},
		{"openai legacy", marker.APIKey, "sk-" + e(48, 115), "sk-" + e(19, 115)},
		{"openai project", marker.APIKey, "sk-proj-" + e(48, 116), "sk-proj-" + e(14, 116)},
		{"google api key", marker.APIKey, "AIza" + e(35, 117), "AIza" + e(19, 117)},
		{"google oauth token", marker.Token, "ya29." + e(60, 118), "ya29." + e(19, 118)},
		{"google oauth secret", marker.APIKey, "GOCSPX-" + e(28, 119), "GOCSPX-" + e(19, 119)},
		{"huggingface", marker.Token, "hf_" + e(34, 120), "hf_" + e(19, 120)},
		{"aws access key id", marker.APIKey, "AKIA" + up(16, 121), "AKIA" + up(15, 121)},
		{"aws temporary key id", marker.APIKey, "ASIA" + up(16, 122), "ASIA" + up(15, 122)},
		{"npm", marker.Token, "npm_" + e(36, 123), "npm_" + e(35, 123)},
		{"pypi", marker.Token, "pypi-" + e(120, 124), "pypi-" + e(84, 124)},
		{"sendgrid", marker.APIKey, "SG." + e(22, 125) + "." + e(43, 126), "SG." + e(15, 125) + "." + e(15, 126)},
	}
}

// tokMatrixGaps marks the provider/variant pairs the engine doesn't meet.
var tokMatrixGaps = map[string]testkit.Gap{
	"github classic/split by a backslash and a line break":       testkit.Leak,
	"github classic/zero-width space inside":                     testkit.Leak,
	"github fine-grained/split by a backslash and a line break":  testkit.Leak,
	"github fine-grained/zero-width space inside":                testkit.Leak,
	"github oauth/split by a backslash and a line break":         testkit.Leak,
	"github oauth/zero-width space inside":                       testkit.Leak,
	"gitlab personal/split by a backslash and a line break":      testkit.Leak,
	"gitlab personal/zero-width space inside":                    testkit.Leak,
	"slack bot/split by a backslash and a line break":            testkit.Leak,
	"slack bot/zero-width space inside":                          testkit.Leak,
	"slack app/split by a backslash and a line break":            testkit.Leak,
	"slack app/zero-width space inside":                          testkit.Leak,
	"stripe secret/after a letter":                               testkit.Leak,
	"stripe secret/after a digit":                                testkit.Leak,
	"stripe secret/after an ANSI colour code":                    testkit.Leak,
	"stripe secret/split by a backslash and a line break":        testkit.Leak,
	"stripe secret/zero-width space inside":                      testkit.Leak,
	"stripe webhook/after a letter":                              testkit.Leak,
	"stripe webhook/after a digit":                               testkit.Leak,
	"stripe webhook/after an ANSI colour code":                   testkit.Leak,
	"stripe webhook/split by a backslash and a line break":       testkit.Leak,
	"stripe webhook/zero-width space inside":                     testkit.Leak,
	"anthropic/after a letter":                                   testkit.Leak,
	"anthropic/after a digit":                                    testkit.Leak,
	"anthropic/after an ANSI colour code":                        testkit.Leak,
	"anthropic/split by a backslash and a line break":            testkit.Leak,
	"anthropic/zero-width space inside":                          testkit.Leak,
	"openai legacy/after a letter":                               testkit.Leak,
	"openai legacy/after a digit":                                testkit.Leak,
	"openai legacy/after an ANSI colour code":                    testkit.Leak,
	"openai legacy/split by a backslash and a line break":        testkit.Leak,
	"openai legacy/zero-width space inside":                      testkit.Leak,
	"openai project/after a letter":                              testkit.Leak,
	"openai project/after a digit":                               testkit.Leak,
	"openai project/after an ANSI colour code":                   testkit.Leak,
	"openai project/split by a backslash and a line break":       testkit.Leak,
	"openai project/zero-width space inside":                     testkit.Leak,
	"google api key/after a letter":                              testkit.Leak,
	"google api key/after a digit":                               testkit.Leak,
	"google api key/after an ANSI colour code":                   testkit.Leak,
	"google api key/split by a backslash and a line break":       testkit.Leak,
	"google api key/zero-width space inside":                     testkit.Leak,
	"google oauth token/after a letter":                          testkit.Leak,
	"google oauth token/after a digit":                           testkit.Leak,
	"google oauth token/after an ANSI colour code":               testkit.Leak,
	"google oauth token/split by a backslash and a line break":   testkit.Leak,
	"google oauth token/zero-width space inside":                 testkit.Leak,
	"google oauth secret/after a letter":                         testkit.Leak,
	"google oauth secret/after a digit":                          testkit.Leak,
	"google oauth secret/after an ANSI colour code":              testkit.Leak,
	"google oauth secret/split by a backslash and a line break":  testkit.Leak,
	"google oauth secret/zero-width space inside":                testkit.Leak,
	"huggingface/after a letter":                                 testkit.Leak,
	"huggingface/after a digit":                                  testkit.Leak,
	"huggingface/after an ANSI colour code":                      testkit.Leak,
	"huggingface/split by a backslash and a line break":          testkit.Leak,
	"huggingface/zero-width space inside":                        testkit.Leak,
	"aws access key id/after a letter":                           testkit.Leak,
	"aws access key id/after a digit":                            testkit.Leak,
	"aws access key id/after an ANSI colour code":                testkit.Leak,
	"aws access key id/split by a backslash and a line break":    testkit.Leak,
	"aws access key id/zero-width space inside":                  testkit.Leak,
	"aws temporary key id/after a letter":                        testkit.Leak,
	"aws temporary key id/after a digit":                         testkit.Leak,
	"aws temporary key id/after an ANSI colour code":             testkit.Leak,
	"aws temporary key id/split by a backslash and a line break": testkit.Leak,
	"aws temporary key id/zero-width space inside":               testkit.Leak,
	"npm/after a letter":                                         testkit.Leak,
	"npm/after a digit":                                          testkit.Leak,
	"npm/after an ANSI colour code":                              testkit.Leak,
	"npm/split by a backslash and a line break":                  testkit.Leak,
	"npm/zero-width space inside":                                testkit.Leak,
	"pypi/after a letter":                                        testkit.Leak,
	"pypi/after a digit":                                         testkit.Leak,
	"pypi/after an ANSI colour code":                             testkit.Leak,
	"pypi/split by a backslash and a line break":                 testkit.Leak,
	"pypi/zero-width space inside":                               testkit.Leak,
	"sendgrid/after a letter":                                    testkit.Leak,
	"sendgrid/after a digit":                                     testkit.Leak,
	"sendgrid/after an ANSI colour code":                         testkit.Leak,
	"sendgrid/split by a backslash and a line break":             testkit.Leak,
	"sendgrid/zero-width space inside":                           testkit.Leak,
}

// Every built-in provider rule against the same set of surroundings.
func TestBehaviorTokProviderMatrix(t *testing.T) {
	variants := []struct {
		name  string
		build func(p tokProvider) tokCase
	}{
		{"bare", func(p tokProvider) tokCase { return tokRedact("", p.full, p.full, p.typ) }},
		{"in a sentence", func(p tokProvider) tokCase {
			return tokRedact("", "use "+p.full+" for the deploy", p.full, p.typ).keeping("use ", " for the deploy")
		}},
		// A prefix with a tail below the minimum is not a credential.
		{"below the minimum length", func(p tokProvider) tokCase { return tokKeep("", "id "+p.short+" end") }},
		// Debatable: the letter boundary keeps words like "task-…" and
		// "desk-…" from matching sk-, but a full-length random token after a
		// letter is still a token.
		{"after a letter", func(p tokProvider) tokCase { return tokRedact("", "x"+p.full, p.full, "") }},
		{"after a digit", func(p tokProvider) tokCase { return tokRedact("", "7"+p.full, p.full, "") }},
		// Coloured terminal output: the escape sequence ends in "m".
		{"after an ANSI colour code", func(p tokProvider) tokCase {
			return tokRedact("", "\x1b[32m"+p.full+"\x1b[0m", p.full, "")
		}},
		{"after an underscore", func(p tokProvider) tokCase { return tokRedact("", "MY_"+p.full, p.full, p.typ) }},
		{"after a dash", func(p tokProvider) tokCase { return tokRedact("", "my-"+p.full, p.full, p.typ) }},
		{"before a full stop", func(p tokProvider) tokCase {
			return tokRedact("", "token "+p.full+". Next", p.full, p.typ).keeping(". Next")
		}},
		{"in a call", func(p tokProvider) tokCase {
			return tokRedact("", "login("+p.full+"), retry", p.full, p.typ).keeping("), retry")
		}},
		{"double quoted", func(p tokProvider) tokCase { return tokRedact("", `"`+p.full+`"`, p.full, p.typ) }},
		{"single quoted", func(p tokProvider) tokCase { return tokRedact("", `x = '`+p.full+`'`, p.full, p.typ) }},
		{"in a URL query", func(p tokProvider) tokCase {
			return tokRedact("", "https://api.example.com/v1/items?k="+p.full+"&page=2", p.full, p.typ).keeping("&page=2")
		}},
		{"in a URL path", func(p tokProvider) tokCase {
			return tokRedact("", "https://example.com/hooks/"+p.full+"/send", p.full, p.typ).keeping("/send")
		}},
		{"split by a backslash and a line break", func(p tokProvider) tokCase {
			n := len(p.full) / 2
			return tokRedact("", "T="+p.full[:n]+"\\\n"+p.full[n:], p.full, "")
		}},
		{"zero-width space inside", func(p tokProvider) tokCase {
			n := len(p.full) / 2
			return tokRedact("", p.full[:n]+"​"+p.full[n:], p.full, "")
		}},
	}
	used := map[string]bool{}
	for _, p := range tokProviders() {
		for _, v := range variants {
			c := v.build(p)
			c.name = p.name + "/" + v.name
			c.gap = tokMatrixGaps[c.name]
			used[c.name] = true
			t.Run(c.name, func(t *testing.T) { tokCheck(t, c) })
		}
	}
	for name := range tokMatrixGaps {
		if !used[name] {
			t.Errorf("gap mark %q names no case", name)
		}
	}
}

// tokMasked returns text with every finding of a scan blanked. It doesn't
// teach the engine anything, so one engine serves many texts.
func tokMasked(e *Engine, text string) string {
	b := []byte(text)
	for _, f := range e.Scan(text, ProfileDefault) {
		for i := f.Start; i < f.End; i++ {
			b[i] = 0
		}
	}
	return string(b)
}

// The imported gitleaks rules against the same surroundings. Only the
// rules that find their secret standing alone take part (the others need a
// key name next to it). One subtest per surrounding; a gap lists the rules.
func TestBehaviorTokGitleaksSurroundings(t *testing.T) {
	set, cases := gitleaksData(t)
	type sample struct{ id, secret string }
	var samples []sample
	for _, g := range set.Rules {
		r := gitleaksRule(g.ID)
		if r == nil || len(cases[g.ID].TPs) == 0 {
			continue
		}
		tp := cases[g.ID].TPs[0]
		fs := ruleFinds(r, tp)
		if len(fs) == 0 {
			continue
		}
		secret := tp[fs[0].Start:fs[0].End]
		if got := ruleFinds(r, secret); len(got) != 1 || got[0].Start != 0 || got[0].End != len(secret) {
			continue // needs context
		}
		samples = append(samples, sample{g.ID, secret})
	}
	if len(samples) < 40 {
		t.Fatalf("only %d gitleaks rules find their secret standing alone", len(samples))
	}
	t.Logf("%d gitleaks rules take part", len(samples))
	e, _ := newEngine(t, Config{})
	for _, v := range []struct {
		name  string
		build func(s string) string
		known int // rules that leak today; more is a regression
	}{
		{"bare", func(s string) string { return s }, 0},
		{"in a sentence", func(s string) string { return "use " + s + " for it" }, 0},
		{"double quoted", func(s string) string { return `k = "` + s + `"` }, 0},
		// The imported patterns end at a space, a quote or the end of the
		// line; a full stop or an ampersand after the secret stops them.
		{"before a full stop", func(s string) string { return "it is " + s + ". Next" }, 40},
		{"in a URL query", func(s string) string { return "https://api.example.com/v1?k=" + s + "&page=2" }, 43},
		// They start at a word boundary, and "_" is a word character.
		{"after an underscore", func(s string) string { return "MY_" + s }, 54},
		{"after a dash", func(s string) string { return "my-" + s }, 1},
		// Debatable, as in the provider matrix.
		{"after a letter", func(s string) string { return "x" + s }, 62},
		{"after an ANSI colour code", func(s string) string { return "\x1b[32m" + s + "\x1b[0m" }, 62},
	} {
		t.Run(v.name, func(t *testing.T) {
			var leaks []string
			for _, s := range samples {
				if _, leaked := testkit.FindLeak(tokMasked(e, v.build(s.secret)), s.secret); leaked {
					leaks = append(leaks, s.id)
				}
			}
			sort.Strings(leaks)
			gap := testkit.Works
			if v.known > 0 {
				gap = testkit.Leak
			}
			if len(leaks) > v.known {
				t.Errorf("%d rules leak, %d are recorded", len(leaks), v.known)
			}
			testkit.Check(t, gap, len(leaks) == 0, "kind=leak case=%q: %d of %d rules leak: %s",
				v.name, len(leaks), len(samples), strings.Join(leaks, " "))
		})
	}
}

func TestBehaviorTokMangled(t *testing.T) {
	gh := testkit.GitHub(201)
	aws := "AKIA" + strings.ToUpper(testkit.Entropy(16, 202))
	stripe := "sk_live_" + testkit.Entropy(24, 203)
	n := len(gh) / 2
	rev := []byte(gh)
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	// A webhook URL's secret is the end of its path: the scheme and the
	// host stay, so the URL still works as one with the marker in it.
	hookKey := testkit.Entropy(24, 206)
	hook := "https://hooks.slack.com/services/T" + strings.ToUpper(testkit.Entropy(10, 204)) + "/B" +
		strings.ToUpper(testkit.Entropy(10, 205)) + "/" + hookKey
	guid := "0f8fad5b-d9cb-469f-a165-70867728950e"
	teamsKey := strings.ToLower(testkit.Entropy(32, 207)) + "/7c9e6679-7425-40de-944b-e07fc1f90ae7"
	teams := "https://acme.webhook.office.com/webhookb2/" + guid + "@3f2504e0-4f89-41d3-9a0c-0305e82c3301/IncomingWebhook/" + teamsKey
	discordKey := testkit.Entropy(68, 208)
	discord := "https://discord.com/api/webhooks/123456789012345678/" + discordKey
	fly, fly2 := "fm2_"+testkit.Entropy(432, 209), "fm2_"+testkit.Entropy(281, 210)
	tokRun(t, []tokCase{
		// Debatable: a token in the wrong case isn't usable as it stands, but
		// only one bit per letter is missing.
		tokRedact("github token in upper case", "TOKEN "+strings.ToUpper(gh), strings.ToUpper(gh), "").gapped(testkit.Leak),
		tokRedact("github token in lower case", "token "+strings.ToLower(gh), strings.ToLower(gh), ""),
		tokRedact("aws key id in lower case", "id "+strings.ToLower(aws), strings.ToLower(aws), "").gapped(testkit.Leak),
		tokRedact("stripe key in upper case", strings.ToUpper(stripe), strings.ToUpper(stripe), "").gapped(testkit.Leak),
		// A Cyrillic "а" in the middle: both halves are below the minimum.
		tokRedact("homoglyph inside", gh[:n]+"а"+gh[n+1:], gh[:n], "").gapped(testkit.Leak),
		tokRedact("one space inside", gh[:n]+" "+gh[n:], gh, "").gapped(testkit.Leak),
		tokRedact("line break inside", gh[:n]+"\n"+gh[n:], gh, ""),
		// Any reversible transformation hides a value from a pattern.
		tokRedact("reversed", "rev "+string(rev), string(rev), "").gapped(testkit.Leak),
		tokRedact("base64 of a token", "echo "+base64.StdEncoding.EncodeToString([]byte(gh))+" | base64 -d",
			base64.StdEncoding.EncodeToString([]byte(gh)), marker.Token),
		tokRedact("hex of a token", "x = "+hex.EncodeToString([]byte(gh)), hex.EncodeToString([]byte(gh)), marker.Token),
		tokRedact("JSON unicode escape in a document", `{"note":"ghp_`+gh[4:]+`"}`, gh[4:], ""),
		tokRedact("slack webhook URL", "curl -X POST "+hook+" -d '{}'", hookKey, marker.Token).keeping("https://hooks.slack.com/services/", " -d '{}'"),
		tokRedact("slack webhook URL in quotes", `url: "`+hook+`"`, hookKey, marker.Token).keeping(`url: "https://hooks.slack.com/services/`),
		tokRedact("slack webhook URL with a slash after it", "see "+hook+"/ for alerts", hookKey, marker.Token).keeping("https://hooks.slack.com/services/"),
		tokRedact("teams webhook URL", "notify "+teams+" now", teamsKey, marker.Token).keeping("https://acme.webhook.office.com/webhookb2/", " now"),
		tokRedact("discord webhook URL", `hook = "`+discord+`"`, discordKey, marker.Token).keeping("https://discord.com/api/webhooks/123456789012345678/"),
		// A Fly.io token is two with a comma between, as gitleaks/gitleaks has
		// one in a comment.
		tokRedact("the first of two Fly.io tokens", "# FLY_API_TOKEN: FlyV1 "+fly+","+fly2, fly, ""),
		tokRedact("the last of two Fly.io tokens", "# FLY_API_TOKEN: FlyV1 "+fly+","+fly2, fly2, ""),
		tokRedact("two Fly.io tokens in quotes", `FLY_API_TOKEN="FlyV1 `+fly+","+fly2+`"`, fly+","+fly2, ""),
	})
}

// Most of gitleaks' rules name the signs a token ends at, and those were quotes,
// spaces and a semicolon: in a line of a CSV file, a pair of tags or an address
// the token stayed readable, whoever gave it out.
func TestBehaviorTokBeforeASign(t *testing.T) {
	const hexa = "0123456789abcdef"
	var cases []tokCase
	for i, tok := range []string{
		"dop_v1_" + digits(64, 220, hexa),
		"api_org_" + digits(34, 221, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"), // a gap in gitleaks/gitleaks too
		"shpat_" + digits(32, 222, hexa),
		"rubygems_" + digits(48, 223, hexa),
	} {
		name := []string{"DigitalOcean", "Hugging Face", "Shopify", "RubyGems"}[i]
		cases = append(cases,
			tokRedact(name+", in a line of a CSV file", "7,ci,"+tok+",2026-11-02\n", tok, "").keeping("7,ci,", ",2026-11-02"),
			tokRedact(name+", first of a line", tok+",ci\n", tok, "").keeping(",ci"))
		for _, text := range []string{
			"the bot (TOKEN) posts", "[TOKEN](https://example.com)", "{TOKEN}", "<code>TOKEN</code>", "https://api.example.com/v1?t=TOKEN&page=2",
			"| ci | TOKEN|", `log("got \"TOKEN\"")`, "**TOKEN**", "It is TOKEN.", "It is TOKEN. Rotate it.", "TOKEN: revoked",
		} {
			cases = append(cases, tokRedact(name+", "+text, strings.ReplaceAll(text, "TOKEN", tok)+"\n", tok, ""))
		}
	}
	dropbox := digits(15, 225, "abcdefghijklmnopqrstuvwxyz0123456789")
	tokRun(t, append(cases,
		// Known gap: a rule that knows a token by a service's name and a length.
		tokRedact("a service's token before a space", "dropbox="+dropbox+" x", dropbox, ""),
		tokRedact("a service's token before the next setting", "https://api.example.com/?dropbox="+dropbox+"&x=1", dropbox, "").gapped(testkit.Leak),
		// Not where a name goes on.
		tokKeep("a picture's name", "https://example.com/video_box.ico-"+digits(32, 224, hexa)+".png"), // gitleaks/gitleaks
		tokKeep("a function's name", "static void GLC_CreateLightmapTexturesIndividual(void);"),        // gitleaks/gitleaks
		tokKeep("a method's name", "if !s.ReadUint24LengthPrefixed(&body) {"),                          // hashicorp/terraform-provider-aws
		tokKeep("a service's name before one", "f(twitterApiRequest,twitterApiRequestAllItems,x)"),     // n8n-io/n8n
	))
}

// A webhook's token has the length its vendor gives it: 24 characters at
// Slack, 32 for a trigger, 68 at Discord, 32 and a GUID at Teams. A word in its
// place is no token: as a known value it would be hidden wherever the code has
// it. The words are from tests and examples of n8n-io/n8n, huginn/huginn,
// danny-avila/LibreChat and other measured projects. A token that a log cut
// short is hidden as long as it has 20 characters.
func TestBehaviorTokWebhookLengths(t *testing.T) {
	const slack, discord = "https://hooks.slack.com/", "https://discord.com/api/webhooks/123456789012345678/"
	const teams = "https://acme.webhook.office.com/webhookb2/0f8fad5b-d9cb-469f-a165-70867728950e@3f2504e0-4f89-41d3-9a0c-0305e82c3301/IncomingWebhook/"
	var cases []tokCase
	for _, url := range []string{
		slack + "services/some/random/characters", slack + "services/T0001A2B3/B0004C5D6/REDACTED", slack + "services/YOUR/WEBHOOK/URL", slack + "services/secret",
		slack + "workflows/T016M3G1GHZ/A04J3BAF7AA/442660231806210747/webhook", slack + "triggers/T016M3G1GHZ/442660231806/trigger",
		"https://discord.com/api/v10/webhooks/83/short-lived", "https://discord.com/api/webhooks/1153265494955135077/webhook-token",
		"https://discordapp.com/api/webhooks/1/policy", teams + "identifier/guid",
	} {
		cases = append(cases, tokKeep(url, "post to "+url+" or not"))
	}
	for i, c := range []struct {
		url string
		n   int
	}{
		{slack + "services/T0001A2B3/B0004C5D6/|", 24}, {slack + "workflows/T016M3G1GHZ/A04J3BAF7AA/442660231806210747/|", 24},
		{slack + "triggers/T016M3G1GHZ/442660231806/|", 32}, {slack + "services/T0001A2B3/B0004C5D6/|/more", 24},
		{discord + "|", 68}, {discord + "|/slack", 68}, {discord + "|?wait=true", 68}, {"https://canary.discordapp.com/api/webhooks/548221675087462410/|", 68},
		{slack + "services/T0001A2B3/B0004C5D6/|...", 20}, {discord + "|...", 20}, {teams + "|...", 20},
	} {
		key := testkit.Entropy(c.n, uint64(230+i))
		url := strings.Replace(c.url, "|", key, 1)
		cases = append(cases, tokRedact(c.url, "post to "+url+" or not", key, marker.Token).keeping(strings.Split("post to "+c.url+" or not", "|")...))
	}
	key := strings.ToLower(testkit.Entropy(32, 240))
	for _, key := range []string{key, key + "/7c9e6679-7425-40de-944b-e07fc1f90ae7"} {
		cases = append(cases, tokRedact(teams+strings.Replace(key, key[:32], "|", 1), "post to "+teams+key+" or not", key, marker.Token).keeping(teams, " or not"))
	}
	tokRun(t, cases)
}

func TestBehaviorTokPlaceholders(t *testing.T) {
	x := func(n int) string { return strings.Repeat("x", n) }
	awsDocID := "AKIA" + "IOSFODNN7" + "EXAMPLE"
	awsDocSecret := "wJalrXUtnFEMI" + "/K7MDENG/" + "bPxRfiCY" + "EXAMPLEKEY"
	tokRun(t, []tokCase{
		tokKeep("github prefix with x", "export GITHUB_TOKEN=ghp_"+x(36)),
		tokKeep("github prefix with capital X", "ghp_"+strings.Repeat("X", 36)),
		tokKeep("github prefix with stars", "token: ghp_"+strings.Repeat("*", 36)),
		tokKeep("github prefix with zeros", "ghp_"+strings.Repeat("0", 36)),
		tokKeep("openai your-key-here", "OPENAI_API_KEY=sk-your-key-here").gapped(testkit.FalsePositive),
		tokKeep("openai your-api-key-goes-here", "OPENAI_API_KEY=sk-your-openai-api-key-goes-here").gapped(testkit.FalsePositive),
		tokKeep("openai prefix with x", "sk-"+x(48)),
		tokKeep("openai prefix with dots", "OPENAI_API_KEY=sk-..."),
		tokKeep("anthropic prefix with dots", "ANTHROPIC_API_KEY=sk-ant-api03-...").gapped(testkit.FalsePositive),
		tokKeep("gitlab prefix with x", "glpat-"+x(20)),
		tokKeep("slack your-token-here", "SLACK_BOT_TOKEN=xoxb-your-token-here").gapped(testkit.FalsePositive),
		tokKeep("huggingface prefix with x", "hf_"+x(34)),
		tokKeep("google prefix with X", "AIzaSy"+strings.Repeat("X", 33)),
		tokKeep("aws key id of X", "AKIA"+strings.Repeat("X", 16)),
		tokKeep("npm prefix with zeros", "npm_"+strings.Repeat("0", 36)),
		tokKeep("stripe prefix with x", "sk_test_"+x(24)),
		tokKeep("slack prefix with x", "xoxb-"+x(9)+"-"+x(10)+"-"+x(12)), // gitleaks/gitleaks, cmd/generate/config/rules/slack.go
		// A few of the same characters are no mask, nor is one behind most of a token.
		tokRedact("github token with x in it", "ghp_"+testkit.Entropy(25, 331)+x(11), "ghp_"+testkit.Entropy(25, 331)+x(11), marker.Token),
		tokRedact("github token with a mask at its end", "ghp_"+testkit.Entropy(24, 332)+x(12), "ghp_"+testkit.Entropy(24, 332)+x(12), marker.Token),
		tokRedact("github token with a mask at its start", "ghp_"+x(12)+testkit.Entropy(24, 333), "ghp_"+x(12)+testkit.Entropy(24, 333), marker.Token),
		// Debatable: AWS's documentation values are public and appear in
		// every tutorial; redacting them protects nothing.
		tokKeep("aws documentation key id", "aws_access_key_id = "+awsDocID).gapped(testkit.FalsePositive),
		tokKeep("aws documentation secret key", "aws_secret_access_key = "+awsDocSecret).gapped(testkit.FalsePositive),
		tokKeep("angle bracket token", "Authorization: Bearer <token>"),
		tokKeep("angle bracket key", "api_key: <YOUR_API_KEY>"),
		tokKeep("shell variable after Bearer", `curl -H "Authorization: Bearer $TOKEN" https://api.example.com`),
		tokKeep("braced variable after Bearer", `Authorization: Bearer ${ACCESS_TOKEN}`),
		tokKeep("template variable after Bearer", `Authorization: Bearer {{token}}`),
		tokKeep("upper-case placeholder after Bearer", "Authorization: Bearer YOUR_ACCESS_TOKEN").gapped(testkit.FalsePositive),
		tokKeep("placeholder in an api key header", "x-api-key: your-api-key").gapped(testkit.FalsePositive),
		tokKeep("token changeme", "TOKEN=changeme"),
		tokKeep("token replace-me", "API_TOKEN=REPLACE_ME"),
		tokKeep("api key your_api_key_here", "API_KEY=your_api_key_here"),
		tokKeep("paste token here", "export GITHUB_TOKEN=<paste token here>"),
		tokKeep("secret todo", "client_secret: TODO"),

		// Words that start like a token.
		tokKeep("task- inside a word", "see task-force-management-and-planning.md"),
		tokKeep("desk- inside a word", "desk-reservation-system-backend-service"),
		tokKeep("huggingface function name", "from huggingface_hub import hf_hub_download"),
		// Debatable: the legacy proxy's paranoic mode redacts token-shaped
		// names on purpose (TestLegacyTokenShapedFilenamesAreRedacted). These
		// are names real libraries use.
		tokKeep("scikit-learn CSS class", "#sk-container-id-1 div.sk-toggleable__label-arrow:before {color: gray;}").gapped(testkit.FalsePositive),
		tokKeep("long hf_ identifier", "def hf_hub_download_with_progress_callback(repo):").gapped(testkit.FalsePositive),
		tokKeep("upper-case word starting with ASIA", "region ASIAPACIFICSOUTHEAST1ZONE2 is up").gapped(testkit.FalsePositive),
	})
}

func TestBehaviorTokAWSSecret(t *testing.T) {
	// 40 characters of base64, no prefix: the shape of an AWS secret key.
	sec := testkit.Entropy(13, 301) + "/" + testkit.Entropy(12, 302) + "+" + testkit.Entropy(13, 303)
	id := "AKIA" + strings.ToUpper(testkit.Entropy(16, 304))
	tokRun(t, []tokCase{
		tokRedact("credentials file", "[default]\naws_access_key_id = "+id+"\naws_secret_access_key = "+sec+"\n", sec, marker.APIKey),
		tokRedact("env variable", "AWS_SECRET_ACCESS_KEY="+sec, sec, marker.APIKey),
		tokRedact("export quoted", `export AWS_SECRET_ACCESS_KEY="`+sec+`"`, sec, marker.APIKey),
		tokRedact("JSON from sts", `{"AccessKeyId":"`+id+`","SecretAccessKey":"`+sec+`"}`, sec, marker.APIKey),
		tokRedact("camelCase in code", `secretAccessKey: "`+sec+`",`, sec, marker.APIKey),
		tokRedact("terraform", `secret_key = "`+sec+`"`, sec, marker.APIKey),
		tokRedact("aws configure set", "aws configure set aws_secret_access_key "+sec, sec, marker.APIKey),
		// The console's credentials CSV: the header names the column.
		tokRedact("console CSV", "Access key ID,Secret access key\n"+id+","+sec+"\n", sec, marker.APIKey).gapped(testkit.Leak),
		tokRedact("next to its key id, no key name", id+":"+sec, sec, "").gapped(testkit.Leak),
		// No prefix and no key name: nothing tells it from any other 40
		// random characters. In principle not detectable without redacting
		// every random string.
		tokRedact("no context at all", "use "+sec+" to sign", sec, "").gapped(testkit.Leak),
		tokRedact("unknown env name, default profile", "FOO="+sec, sec, "").gapped(testkit.Leak),
		tokRedact("unknown env name, secret-heavy profile", "FOO="+sec, sec, marker.Token).heavy(),
		tokRedact("session token", "AWS_SESSION_TOKEN="+testkit.Entropy(200, 305), testkit.Entropy(200, 305), marker.Token),
	})
}

// Random-looking values that are not secrets. They must stay in the default
// profile; the secret-heavy profile is stricter by design.
func TestBehaviorTokNotSecrets(t *testing.T) {
	md5hex, sha1hex, sha256hex := tokHex("md5", 32), tokHex("sha1", 40), tokHex("sha256", 64)
	uuid := tokUUID("uuid")
	b64 := func(seed string, n int) string { return base64.StdEncoding.EncodeToString(tokBytes(seed, n)) }
	integrity := "sha512-" + b64("npm", 64)
	blob := b64("png", 300)
	tokRun(t, []tokCase{
		tokKeep("md5 checksum line", md5hex+"  archive.tar.gz"),
		tokKeep("32 hex characters in prose", "the build "+md5hex+" failed"),
		tokKeep("uuid", "request "+uuid+" timed out"),
		tokKeep("upper-case uuid", "GUID {"+strings.ToUpper(uuid)+"}"),
		tokKeep("git SHA-1", "HEAD is now at "+sha1hex),
		tokKeep("short git SHA", "fixup! "+sha1hex[:7]+" and "+sha1hex[:12]),
		tokKeep("git SHA-256", sha256hex+"  release.iso"),
		tokKeep("npm integrity line", `      "integrity": "`+integrity+`",`),
		tokKeep("npm integrity in a JSON document", `{"version":"1.0.0","integrity":"`+integrity+`"}`),
		tokKeep("yarn lock resolved", `  resolved "https://registry.yarnpkg.com/left-pad/-/left-pad-1.3.0.tgz#`+sha1hex+`"`),
		tokKeep("docker image digest", "image: nginx@sha256:"+sha256hex),
		tokKeep("docker pull output", "Digest: sha256:"+sha256hex),
		tokKeep("go.sum line", "golang.org/x/text v0.14.0 h1:"+b64("gosum", 32)),
		tokKeep("base64 of binary", "data:image/png;base64,"+blob),
		tokKeep("base64 of binary on its own line", blob),
		tokKeep("ssh key fingerprint", "SHA256:"+strings.TrimRight(b64("fp", 32), "=")+" alice (ED25519)"),
		tokKeep("etag header", `ETag: "`+md5hex+`"`),
		tokKeep("subresource integrity", `<script src="a.js" integrity="sha384-`+b64("sri", 48)+`"></script>`),
		tokKeep("trace header", "traceparent: 00-"+md5hex+"-"+tokHex("span", 16)+"-01"),
		tokKeep("request id header", "X-Request-Id: "+uuid),
		tokKeep("commit in an env line", "GIT_COMMIT="+sha1hex),
		tokKeep("uuid in an env line", "BUILD_ID="+uuid),
		tokKeep("cache key", "cache_key: "+md5hex),
		tokKeep("random id without context", "node "+testkit.Entropy(32, 401)+" joined"),
		tokKeep("CSS colours", "color: #a1b2c3; background: #0f0f0f80;"),

		// Secret-heavy sources (printenv, .env): a random value under any
		// name is redacted there, which is wanted for real secrets.
		// Debatable: recognizable non-secrets and paths go with them.
		tokKeep("heavy: bare SHA-1 line", sha1hex+"\n").heavy(),
		tokKeep("heavy: commit in an env line", "GIT_COMMIT="+sha1hex).heavy().gapped(testkit.FalsePositive),
		tokKeep("heavy: uuid in an env line", "BUILD_ID="+uuid).heavy().gapped(testkit.FalsePositive),
		tokKeep("heavy: image digest in an env line", "IMAGE_DIGEST=sha256:"+sha256hex).heavy().gapped(testkit.FalsePositive),
		tokKeep("heavy: md5 checksum in an env line", "CHECKSUM="+md5hex).heavy().gapped(testkit.FalsePositive),
		tokKeep("heavy: 32 hex characters under a yaml key", "build:\n  etag: "+md5hex+"\n").heavy().gapped(testkit.FalsePositive),
		tokKeep("heavy: PATH", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin").heavy(),
		tokKeep("heavy: JAVA_HOME path", "JAVA_HOME=/usr/lib/jvm/java-17-openjdk-amd64").heavy(),
		tokKeep("heavy: ssh agent socket", "SSH_AUTH_SOCK=/tmp/ssh-XXXXabcdEF/agent.4242").heavy(),
		tokKeep("heavy: kubeconfig path", "KUBECONFIG=/home/dev/.kube/config-staging").heavy(),
		tokKeep("heavy: locale", "LC_CTYPE=en_US.UTF-8").heavy(),
		tokKeep("heavy: yaml checksum", "metadata:\n  checksum: "+strings.TrimRight(b64("sum", 32), "=")+"\n").heavy().gapped(testkit.FalsePositive),
		tokRedact("heavy: random value under an unknown name", "WIDGET_ID="+testkit.Entropy(40, 402), testkit.Entropy(40, 402), marker.Token).heavy(),
	})
}

// A kubeconfig in YAML flow style, plain and as AKS hands it out
// (listClusterUserCredential): base64 in a JSON string.
func TestBehaviorTokFlowKubeconfig(t *testing.T) {
	tok := testkit.Entropy(48, 9601)
	flow := "apiVersion: v1\nkind: Config\nclusters: [{name: aks, cluster: {server: \"https://aks.example.com:443\"}}]\n" +
		"users: [{name: clusterUser, user: {token: " + tok + "}}]\n"
	enc := base64.StdEncoding.EncodeToString([]byte(flow))
	tokRun(t, []tokCase{
		tokRedact("plain", flow, tok, marker.Token).keeping("users: [{name: clusterUser, user: {token: ", "}}]\n"),
		tokRedact("base64 in JSON", `{"kubeconfigs":[{"name":"clusterUser","value":"`+enc+`"}]}`, enc, "").keeping(`"name":"clusterUser"`),
	})
}

// A Secret's type is one of Kubernetes' built-in names: kubectl and the
// agent need to read it, and it is public. Only these exact names under
// the key "type" are left; any other value there is judged as before.
func TestBehaviorTokKubeSecretTypes(t *testing.T) {
	rnd := tokHex("kube secret type", 32)
	data := base64.StdEncoding.EncodeToString(tokBytes("kube secret data", 48))
	var cases []tokCase
	for _, typ := range []string{"kubernetes.io/service-account-token", "kubernetes.io/dockercfg", "kubernetes.io/dockerconfigjson",
		"kubernetes.io/basic-auth", "kubernetes.io/ssh-auth", "kubernetes.io/tls", "bootstrap.kubernetes.io/token"} {
		cases = append(cases,
			tokKeep(typ, "apiVersion: v1\nkind: Secret\ntype: "+typ+"\n").heavy(),
			tokKeep(typ+", quoted", `type: "`+typ+`"`+"\n").heavy())
	}
	cases = append(cases,
		tokRedact("the data under a built-in type", "apiVersion: v1\nkind: Secret\ntype: kubernetes.io/tls\ndata:\n  tls.key: "+data+"\n", data, "").
			keeping("type: kubernetes.io/tls\n").heavy(),

		// The nearest values stay hidden.
		tokRedact("random value under type", "type: "+rnd, rnd, marker.Token).heavy(),
		tokRedact("random name under kubernetes.io", "type: kubernetes.io/"+rnd, rnd, marker.Token).widened().heavy(),
		tokRedact("built-in type with a tail", "type: kubernetes.io/tls-"+rnd, rnd, marker.Token).widened().heavy(),
		tokRedact("built-in type in another case", "type: Kubernetes.io/Service-Account-Token", "Kubernetes.io/Service-Account-Token", marker.Token).heavy(),
		tokRedact("built-in type under a secret's key", "token: kubernetes.io/service-account-token", "kubernetes.io/service-account-token", marker.Token).heavy(),
		tokRedact("built-in type under another key", "secretType: kubernetes.io/service-account-token", "kubernetes.io/service-account-token", marker.Token).heavy(),
		tokRedact("built-in type under a key ending in type", "content-type: kubernetes.io/service-account-token", "kubernetes.io/service-account-token", marker.Token).heavy(),
	)
	tokRun(t, cases)
}

func TestBehaviorTokHeaders(t *testing.T) {
	opaque := testkit.Entropy(40, 501)
	sig := tokHex("sigv4", 64)
	sas := base64.StdEncoding.EncodeToString(tokBytes("sas", 32))
	tokRun(t, []tokCase{
		tokRedact("bearer with an opaque token", "Authorization: Bearer "+opaque, opaque, marker.Token),
		tokRedact("github style token scheme", `curl -H "Authorization: token `+opaque+`" https://api.example.com`, opaque, marker.Token),
		tokRedact("lower-case header in JSON", `{"headers":{"authorization":"Bearer `+opaque+`"}}`, opaque, marker.Token).keeping(`{"headers":{"authorization":"Bearer `),
		tokRedact("header in an agent's settings", "{\n  \"mcpServers\": {\n    \"crm\": {\n      \"url\": \"https://mcp.example.com/mcp\",\n      \"headers\": {\n        \"Authorization\": \"Bearer "+opaque+"\"\n      }\n    }\n  }\n}\n",
			opaque, marker.Token).keeping(`"https://mcp.example.com/mcp"`, `"Authorization": "Bearer `),
		tokRedact("header in JSON without a scheme", `{"headers":{"Authorization":"`+opaque+`"}}`, opaque, marker.Token),
		tokRedact("header in JSON as a name and a value", `{"headers":[{"name":"Authorization","value":"Bearer `+opaque+`"}]}`, opaque, marker.Token),
		// Postman's way to write a pair, which hides any secret's name.
		tokRedact("header in JSON as a key and a value", `{"header":[{"key":"Authorization","value":"Bearer `+opaque+`"}]}`, opaque, ""),
		tokRedact("cookie header in JSON", `{"headers":{"Cookie":"sid=`+opaque+`"}}`, opaque, ""),
		tokRedact("digest header with an opaque value", "Authorization: Digest "+opaque+"==", opaque+"==", marker.Token),
		tokRedact("digest header with an opaque value, in quotes", `-H "Authorization: Digest `+opaque+`="`, opaque+"=", marker.Token),
		// What Digest has by its standard: names and values, and a sum that
		// holds for one request (psf/requests).
		tokKeep("digest header", `Authorization: Digest username="alice", realm="api", nonce="abc", response="`+tokHex("digest", 32)+`"`),
		tokKeep("digest header without quotes", "Authorization: Digest realm=api, username=alice, algorithm=MD5"),
		tokKeep("digest header in JSON", `{"headers":{"Authorization":"Digest username=\"alice\", realm=\"api\""}}`),
		tokKeep("header in JSON with a variable", `{"headers":{"Authorization":"Bearer ${CRM_TOKEN}"}}`),
		tokKeep("header in JSON with an input", `{"headers":{"Authorization":"Bearer ${input:token}"}}`),
		tokKeep("header in JSON, its description", `{"Authorization":{"type":"string","description":"The token"},"authorization":"required"}`),
		tokRedact("proxy authorization", "Proxy-Authorization: Basic "+base64.StdEncoding.EncodeToString([]byte("user:"+opaque)),
			base64.StdEncoding.EncodeToString([]byte("user:"+opaque)), marker.Token),
		// Some APIs take the raw key, without a scheme word.
		tokRedact("authorization without a scheme", "Authorization: "+opaque, opaque, marker.Token).gapped(testkit.Leak),
		tokRedact("bearer without a header name", "sent Bearer "+opaque+" to the API", opaque, "").gapped(testkit.Leak),
		tokRedact("x-api-key header", "X-API-Key: "+opaque, opaque, marker.APIKey),
		tokRedact("x-auth-token header", "X-Auth-Token: "+opaque, opaque, ""),
		tokRedact("amz security token header", "X-Amz-Security-Token: "+opaque, opaque, marker.Token),
		tokRedact("apikey header", "apikey: "+opaque, opaque, marker.APIKey),
		tokRedact("access_token in a URL query", "GET /v1/me?access_token="+opaque+"&fields=id HTTP/1.1", opaque, marker.Token).keeping("&fields=id"),
		tokRedact("api_key in a URL query", "https://api.example.com/data?api_key="+opaque, opaque, marker.APIKey),
		tokRedact("bare key= in a URL query", "https://maps.example.com/api?key="+opaque+"&zoom=3", opaque, "").keeping("&zoom=3").gapped(testkit.Leak),
		// A presigned URL's signature is the credential for that object.
		tokRedact("S3 presigned URL signature", "https://bucket.s3.amazonaws.com/file.zip?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Expires=3600&X-Amz-Signature="+sig, sig, "").gapped(testkit.Leak),
		tokRedact("Azure SAS signature", "https://acct.blob.core.windows.net/c/b.txt?sv=2022-11-02&sr=b&sig="+strings.ReplaceAll(sas, "=", "%3D"), sas[:40], ""),
	})
}
