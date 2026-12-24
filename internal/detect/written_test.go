package detect

import (
	"encoding/base64"
	"strings"
	"testing"

	"redactproxy/internal/standin"
	"redactproxy/internal/testkit"
)

// A program writes several lines as one string: "GET / HTTP/1.1\r\nCookie: sid=…\r\n"
// (atuin), "\x0d\x0a" (CodeIgniter). The letter of the escape stands right in front of the
// next line, and a rule that asks where a word begins took it for a part of that: nCookie,
// nAKIA…. Each line is hidden there as on a line of its own, the escape stays one, and what
// is shown gives the text back.
func TestBehindAWrittenLineBreak(t *testing.T) {
	pw, basic := testkit.Entropy(20, 9101), base64.StdEncoding.EncodeToString([]byte("app:"+testkit.Entropy(20, 9102)))
	aws := "AKIA" + strings.ToUpper(testkit.Entropy(16, 9103))
	kinds := testkit.Kinds(1903)
	card := kinds[len(kinds)-1].Value
	jwt := testkit.JWT(`{"alg":"HS256"}`, `{"sub":"1"}`, testkit.Entropy(43, 9104))
	lines := []struct{ name, line, want string }{
		{"a cookie", "Cookie: sid=" + pw, "Cookie: <token>"},
		{"a cookie that is set", "Set-Cookie: sid=" + pw + "; Path=/", "Set-Cookie: <token>"},
		{"a bearer", "Authorization: Bearer " + pw, "Authorization: Bearer <token>"},
		{"a login", "Authorization: Basic " + basic, "Authorization: Basic <token>"},
		{"a proxy's login", "Proxy-Authorization: Basic " + basic, "Proxy-Authorization: Basic <token>"},
		{"an API key", "X-Api-Key: " + pw, "X-Api-Key: <apikey>"},
		{"a header by its name", "X-Session-Token: " + pw, "X-Session-Token: <token>"},
		{"a setting", "api_key=" + pw, "api_key=<apikey>"},
		{"a password", "DB_PASSWORD=" + pw, "DB_PASSWORD=<password>"},
		{"a URL", "postgres://app:" + pw + "@db.example.com/x", "postgres://app:<password>@db.example.com/x"},
		{"an AWS key", aws, "<apikey>"},
		{"a JWT", jwt, "<jwt>"},
		{"a GitHub token", testkit.GitHub(9105), "<token>"},
		{"Anthropic's key", "sk-ant-api03-" + pw + pw, "<apikey>"},
		{"a login of .netrc", "machine git.example.com login app password " + pw, "machine git.example.com login app password <password>"},
		{"Redis' password", "requirepass " + pw, "requirepass <password>"},
		{"MySQL's password", "mysql -uroot -p" + pw + " app", "mysql -uroot -p<password> app"},
		{"sshpass", "sshpass -p " + pw + " ssh a@b", "sshpass -p <password> ssh a@b"},
		{"curl's login", "curl -u app:" + pw + " https://x.example.com", "curl -u app:<password> https://x.example.com"},
		{"redis-cli", "redis-cli -a " + pw + " ping", "redis-cli -a <password> ping"},
		{"a Dockerfile", "ENV DB_PASSWORD " + pw, "ENV DB_PASSWORD <password>"},
		{"an e-mail address", "jo.doe@acme-tools.io", "<email>"},
		{"a host", "db1.internal", "<hostname>"},
		{"an address", "10.20.30.41", "<ip>"},
		{"an IPv6 address", "2a01:4f8:1000::5", "<ip>"},
		{"a card", card, "<card>"},
		{"a phone number", "+90532418" + "2736", "<phone>"},
	}
	for _, l := range lines {
		for _, br := range []string{`\n`, `\r\n`, `\n\n`, `\t`, `\x0a`, `\x0d\x0a`, `\u000a`, `\015\012`} {
			for _, f := range [][2]string{
				{"a.go", "package a\n\nvar r = \"first%s\"\n"},
				{"a.py", "r = b\"first%s\"\n"},
				{"a.sh", "printf 'first%s' | nc x 80\n"},
				{"a.log", "12:01 sent \"first%s\" ok\n"},
			} {
				in := func(line string) string {
					return strings.Replace(f[1], "%s", br+line+br+"Host: x", 1)
				}
				e, st := newEngine(t, Config{})
				res, err := e.RedactFile(f[0], in(l.line), ProfileDefault, fromFile)
				if err != nil {
					t.Fatal(err)
				}
				if got := markerTypeRE.ReplaceAllString(standin.Markers(st, res.Text), "<$1>"); got != in(l.want) {
					t.Errorf("%s behind %s in %s:\n got %q\nwant %q", l.name, br, f[0], got, in(l.want))
				}
				if back := fuzzRestore(st, res.Text); back != in(l.line) {
					t.Errorf("%s behind %s in %s is not put back: %q", l.name, br, f[0], back)
				}
			}
		}
	}
}

// In a string in a string each escape has two backslashes. So has a path of Windows, whose
// folder begins with that letter: there it stays a part of the name.
func TestBehindALineBreakWrittenTwice(t *testing.T) {
	pw, aws := testkit.Entropy(20, 9106), "AKIA"+strings.ToUpper(testkit.Entropy(16, 9107))
	for _, tc := range [][2]string{
		{`"{\"log\":\"a\\r\\nCookie: sid=` + pw + `\\r\\nHost: x\"}"`, `"{\"log\":\"a\\r\\nCookie: <token>\\r\\nHost: x\"}"`},
		{`"{\"log\":\"a\\n` + aws + `\\n\"}"`, `"{\"log\":\"a\\n<apikey>\\n\"}"`},
		{`"{\"log\":\"a\\nrequirepass ` + pw + `\\n\"}"`, `"{\"log\":\"a\\nrequirepass <password>\\n\"}"`},
		{`see \\nas01.corp\share`, `see \\<hostname>\share`},
		{`"C:\\Users\\node1.corp\\x"`, `"C:\\Users\\<hostname>\\x"`},
	} {
		if got := shownFile(t, "a.log", "12:01 "+tc[0]+"\n"); got != "12:01 "+tc[1]+"\n" {
			t.Errorf("%s:\n got %q\nwant %q", tc[0], got, "12:01 "+tc[1]+"\n")
		}
	}
}

// What only looks like a line break is a part of the value: there everything is hidden as
// before.
func TestNoWrittenLineBreak(t *testing.T) {
	pw, npm := testkit.Entropy(20, 9111), "npm_"+testkit.Entropy(36, 9112)
	for _, tc := range []struct{ name, text, want string }{
		{"a.txt", `C:\` + npm, `C:\<token>`},
		{"a.txt", `HKCU\Software\token=` + pw, `HKCU\Software\token=<token>`},
		{".env", `DB_PASSWORD=` + pw[:8] + `\n` + pw[8:], `DB_PASSWORD=<password>`},
		{".env", `DB_PASSWORD=` + pw[:8] + `\t` + pw[8:] + `==`, `DB_PASSWORD=<password>`},
		{"a.txt", `password: ` + pw[:8] + `\t` + pw[8:], `password: <password>`},
		{"a.txt", `Cookie: user=CORP\nick; sid=` + pw, `Cookie: <token>`},
	} {
		if got := shownFile(t, tc.name, tc.text+"\n"); got != tc.want+"\n" {
			t.Errorf("%s: got %q, want %q", tc.text, got, tc.want)
		}
	}
}

// A short value is known as a whole word only, and behind such a break it is one.
func TestShortValueBehindAWrittenLineBreak(t *testing.T) {
	e, _ := newEngine(t, Config{})
	pw := "k" + testkit.Entropy(3, 9113) + "7"
	if _, err := e.RedactFile(".env", "DB_PASSWORD="+pw+"\n", ProfileSecretHeavy, fromFile); err != nil {
		t.Fatal(err)
	}
	for _, br := range []string{`\n`, `\x0a`, `\u000a`, `\012`} {
		res, err := e.RedactFile("a.go", "package a\n\nvar x = \"a"+br+pw+br+"b\"\n", ProfileDefault, fromFile)
		if err != nil || strings.Contains(res.Text, pw) {
			t.Errorf("behind %s: %v %q", br, err, res.Text)
		}
	}
}
