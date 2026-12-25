package detect

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// What the rules of ours leave visible by a guess, by the number that each has in the
// list the user decided on (2026-12-25): in paranoid mode it is hidden, and in every
// other mode it stays as it is. Each value is made up.
func TestParanoidHidesWhatOthersGuess(t *testing.T) {
	for _, c := range guessRows {
		for _, mode := range []bool{false, true} {
			e, _ := newEngine(t, Config{Paranoid: mode, ProjectNames: []string{"acme_tiger"}})
			got := shownIn(t, e, c.file, c.text)
			if vis := strings.Contains(got, c.value); vis == mode {
				t.Errorf("row %d, paranoid %v: %s %q shows it: %v: %q", c.row, mode, c.file, c.text, vis, got)
			}
		}
	}
}

// shownIn is what the sandbox gets of text: the user's file name, or without one an
// output.
func shownIn(t *testing.T, e *Engine, name, text string) string {
	t.Helper()
	p := ProfileDefault
	if strings.HasPrefix(name, ".env") {
		p = ProfileSecretHeavy
	}
	var res Result
	var err error
	if name == "" {
		res, err = e.Redact(text, p, store.Origin{Source: store.SourceSandbox})
	} else {
		res, err = e.RedactFile(name, text, p, store.Origin{Source: store.SourceFile, Ref: name, InFile: true})
	}
	if err != nil {
		t.Fatal(err)
	}
	return res.Text
}

var guessRows = []struct {
	row               int
	file, text, value string
}{
	{1, ".env", "DB_PASSWORD_FORMAT=Tiger2024\n", "Tiger2024"},
	{1, ".env", "PASSWORD_LIMIT=correct-horse-battery\n", "correct-horse"},
	{1, ".env", "SECRET_LABEL=sunshine\n", "sunshine"},
	{1, ".env", "AUTH_ROLE=sunshine\n", "sunshine"},
	{2, ".env", "SECRET=/correct/horse/battery\n", "horse"},
	{2, ".env", "ENCRYPTION_KEY=/tiger/lion9/bear\n", "lion9"},
	{2, ".env", "API_TOKEN=sunshine.txt\n", "sunshine"},
	{2, ".env", "JWT_KEY=tiger.key\n", "tiger"},
	{3, ".env", "SESSION_KEY=acme_tiger\n", "acme_tiger"},
	{4, ".env", "DATABASE_URL=postgres://billing:billing@db/app\n", ":billing"},
	{4, ".env", "MQ=amqp://guest:guest@mq\n", ":guest"},
	{4, ".env", "DB_CONNECTION=Server=db;User=sa;Password=sa\n", "Password=sa"},
	{5, ".env", "DB_PASSWORD_DSN=host=db user=anna pin=4921\n", "4921"},
	{5, ".env", "APP_SECRET_DSN=Server=tiger9;Database=lion;\n", "tiger9"},
	{6, ".env", "DB_PASSWORD_MAX=4821733\n", "4821733"},
	{6, ".env", "TOKEN_LIMIT=4821733905\n", "4821733905"},
	{7, ".env", "AUTH_CODE=http://sunshine9\n", "sunshine9"},
	{7, ".env", "AUTH_X=/sunshine\n", "sunshine"},
	{7, ".env", "SECRET_KEY_DOC=https://acme.com/x?y=Hunter2\n", "Hunter2"},
	{7, ".env", "APP_WEBHOOK_URL=http://localhost:3000/sunshine9\n", "sunshine9"},
	{8, ".env", "BACKUPS=tiger,lion,Hunter2\n", "Hunter2"},
	{8, ".env", "WORDS=correct,horse7,battery,Staple2\n", "Staple2"},
	{9, ".env", "NOTE=Correct.Horse.PostgreSQL\n", "Horse"},
	{10, ".env", "URL=mysql://root:{Hunter2}@db/x\n", "Hunter2"},
	{10, "", "postgres://app:${PW:?sunshine9}@db/app\n", "sunshine9"},
	{11, ".env", "DB_PASSWORD=removed\n", "removed"},
	{11, ".env", "DB_PASSWORD=[hidden]\n", "hidden"},
	{12, ".env", "API_KEY=glpat-sunshine\n", "sunshine"},
	{12, ".env", "DB_PASSWORD=true/false\n", "true/false"},
	{13, ".env", "DB_PASSWORD=[a-z]{8}\n", "[a-z]{8}"},
	{14, ".env", "SMTP_AUTH=ntlm\n", "ntlm"},
	{14, ".env", "BASIC_AUTH=login\n", "login"},
	{15, "app.js", "const password = 48217\n", "48217"},
	{15, "settings.py", "password = Sunshine9\n", "Sunshine9"},
	{16, "app.razor", "@code { string password = Sunshine9; }\n", "Sunshine9"},
	{16, "a.vue", "<template><x :password=\"sunshine9\"/></template>\n", "sunshine9"},
	{17, "app.js", "const a = db.internal;\n", "db.internal"},
	{17, "settings.py", "EMAIL = jane@acme.com\n", "jane"},
	{18, "README.md", "call vault.corp(x)\n", "vault.corp"},
	{18, "README.md", "see db.internal(prod)\n", "db.internal"},
	{19, "app.js", "const x = [4242424242424242, 3];\n", "4242424242424242"},
	{19, "settings.py", "x = 219-09-9999\n", "219-09-9999"},
	{20, "config.yml", "db_version: 10.4.7.19\n", "10.4.7.19"},
	{20, "config.yml", "image: acme/db:10.4.7.19\n", "10.4.7.19"},
	{20, "README.md", "Section 10.4.7.19 says\n", "10.4.7.19"},
	{21, "a.svg", "<path d=\"M10.4.7.19 5 L3 4\"/>\n", "10.4.7.19"},
	{24, "app.js", "x = {createToken: 'tiger-horse-seven'}\n", "tiger-horse"},
	{24, "app.js", "x = {useSecret: 'tiger-horse-seven'}\n", "tiger-horse"},
	{25, "app.py", "BASIC_AUTH = \"basic-auth\"\n", "\"basic-auth"},
	{25, "app.py", "TIGER_TOKEN = \"tiger-token\"\n", "\"tiger-token"},
	{26, "", "Authorization: Basic YW5uYTo=\n", "YW5uYTo"},
	{26, "", "Authorization: Basic YW5uYTpzZWNyZXQ=\n", "YW5uYTpzZWNyZXQ"},
	{27, "", "file: password: sunshine 'jwt' is required now\n", "sunshine"},
	{29, "", "https://discord.com/api/webhooks/1234567890/sunshine-tiger\n", "sunshine-tiger"},
	{31, "README.md", "see v4.local\n", "v4.local"},
	{38, "", "https://acme.blob.core.windows.net/c?sv=2024-01-01&se=2030-01-01T00%3A00%3A00Z&sig=" + "aB3dE5fG7hJ9kL2mN4pQ6rS8tU1vW3xY5zA7bC9dE1f%3D\n", "acme"},
	{39, "auth.txt", "anna:sunshine\n", "anna"},
	{40, "app.js", "x = {password_confirmation: 'correct horse battery'}\n", "correct horse"},
	{41, "settings.py", "SECRET_KEY = os.environ.get('SECRET_KEY') or 'you-will-never-guess'\n", "never-guess"},
	{41, "settings.py", "PASSWORD: str = 'SUNSHINE'\n", "SUNSHINE"},
	{41, "app.js", "x = {label: 'Database password', value: 'sunshine'}\n", "sunshine"},
	{41, "README.md", "**Password:** sunshine\n", "sunshine"},
	{41, "config.yml", "密码：阳光灿烂\n", "阳光灿烂"},
	{41, ".env", "DB_ANAHTAR=Hunter2!x\n", "Hunter2!x"},
	{41, "app.js", "if (password == 'sunshine') { open() }\n", "sunshine"},
	{41, "a.html", "<input type=\"radio\" name=\"password\" value=\"sunshine\">\n", "sunshine"},
	{41, "a.resx", "<data name=\"Password\"><value>Sommer</value></data>\n", "Sommer"},
	// The same in JSON, which is read value by value.
	{1, ".env.json", `{"DB_PASSWORD_FORMAT": "Tiger2024"}`, "Tiger2024"},
	{6, ".env.json", `{"TOKEN_LIMIT": "4821733905"}`, "4821733905"},
	{20, "a.json", `{"db_version": "10.4.7.19"}`, "10.4.7.19"},
	{11, "a.json", `{"password": "[hidden]"}`, "hidden"},
}

// The rows that need more than one text: what one shows, and then the value elsewhere.
func TestParanoidKnowsElsewhere(t *testing.T) {
	for _, c := range []struct {
		row                     int
		file, text, then, value string
	}{
		{3, ".env", "DB_PASSWORD=acme_tiger\n", "in acme_tiger here", "acme_tiger"},
		{22, "config.yml", "password: 1.2.3\n", "it was 1.2.3 then", "1.2.3"},
		{22, "config.yml", "password: argon2\n", "it was argon2 then", "argon2"},
		{22, "config.yml", "password: 密码管理员\n", "it was 密码管理员 then", "密码管理员"},
		{30, "config.yml", "password: \"0123456789\"\n", "x0123456789y", "0123456789"},
	} {
		for _, mode := range []bool{false, true} {
			e, _ := newEngine(t, Config{Paranoid: mode, ProjectNames: []string{"acme_tiger"}})
			if got := shownIn(t, e, c.file, c.text); strings.Contains(got, c.value) {
				t.Errorf("row %d, paranoid %v: %q", c.row, mode, got)
			}
			if got := shownIn(t, e, "", c.then); strings.Contains(got, c.value) == mode {
				t.Errorf("row %d, paranoid %v, elsewhere: %q", c.row, mode, got)
			}
		}
	}
}

// A guess that is a name in the project's code stays in an output, but not in paranoid
// mode where a rule finds it there.
func TestParanoidHidesANameInAnOutput(t *testing.T) {
	const file, value = "password: TigerService\n", "TigerService"
	for _, mode := range []bool{false, true} {
		e, st := newEngine(t, Config{Paranoid: mode})
		shownIn(t, e, "config.yml", file)
		st.Names(map[string]marker.Type{value: marker.Password}, store.Origin{Source: store.SourceFile, Rule: "name"})
		if got := shownIn(t, e, "", file); strings.Contains(got, value) == mode {
			t.Errorf("row 23, paranoid %v: %q", mode, got)
		}
	}
}

// A word on a line of its own between two tokens, above them and below.
func TestParanoidHidesAWordBesideTokens(t *testing.T) {
	one, two := testkit.GitHub(9601), testkit.GitHub(9602)
	for _, text := range []string{one + "\nSommer\n" + two + "\n", "Sommer\n" + one + "\n" + two + "\n", one + "\n" + two + "\nSommer\n"} {
		for _, mode := range []bool{false, true} {
			e, _ := newEngine(t, Config{Paranoid: mode})
			if got := shownIn(t, e, "README.md", text); strings.Contains(got, "Sommer") == mode {
				t.Errorf("row 28, paranoid %v: %q", mode, got)
			}
		}
	}
}

// A line of an encrypted key that isn't wrapped, far below its BEGIN line in a log.
func TestParanoidHidesAFarKeyLine(t *testing.T) {
	encrypted := base64.StdEncoding.EncodeToString(append([]byte{0x01}, keyBytes("encrypted", 1191)...))
	text := inALog([]string{testkit.PEM("BEGIN " + "RSA PRIVATE KEY"), "Proc-Type: 4,ENCRYPTED", encrypted}, 9000, true)
	for _, mode := range []bool{false, true} {
		res, _ := redactFresh(t, Config{Paranoid: mode}, text, ProfileDefault)
		if _, leak := testkit.FindLeak(res.Text, encrypted); leak == mode {
			t.Errorf("row 32, paranoid %v: shown %v", mode, leak)
		}
	}
}

// The line of a known certificate that says who signed it, alone in another text.
func TestParanoidHidesTheIssuer(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := signingCert(t, "Acme Tools of the Inner House", key)
	own := ownOf(cert)
	issuer, at := "", 0
	for _, l := range strings.Split(cert, "\n") {
		if len(l) >= 40 && !strings.Contains(l, "-----") && !slices.Contains(own[at:at+len(l)], true) {
			issuer = l
			break
		}
		at += len(l) + 1
	}
	if issuer == "" {
		t.Fatal("the certificate has no line that others could have")
	}
	for _, mode := range []bool{false, true} {
		e, st := newEngine(t, Config{Paranoid: mode})
		if _, err := st.Register(cert, marker.Certificate, fromFile); err != nil {
			t.Fatal(err)
		}
		if got := shownIn(t, e, "", "see "+issuer+" there"); strings.Contains(got, issuer) == mode {
			t.Errorf("row 33, paranoid %v: %q", mode, got)
		}
	}
}

// What only the rules of an earlier version found stays known, whatever these say of it.
func TestParanoidKeepsWhatOthersFound(t *testing.T) {
	for _, mode := range []bool{false, true} {
		path := filepath.Join(t.TempDir(), "store.bin")
		open := func() *store.Store {
			st, err := store.Open(path, bytes.Repeat([]byte{4}, 32), "test")
			if err != nil {
				t.Fatal(err)
			}
			return st
		}
		st := open()
		st.SetRules("before")
		if _, err := st.Register("characters", marker.Token, store.Origin{Source: store.SourceFile, Ref: "a.yml", Rule: "slack-webhook"}); err != nil {
			t.Fatal(err)
		}
		if err := st.Flush(); err != nil {
			t.Fatal(err)
		}
		e := New(open(), Config{Paranoid: mode})
		if known := len(e.KnownHits("all characters count")) > 0; known != mode {
			t.Errorf("row 35, paranoid %v: known %v", mode, known)
		}
	}
}

// The value of a secret file that is longer than any other mode reads over its lines, and a
// phrase whose checksum is wrong.
func TestParanoidHidesLongValues(t *testing.T) {
	var lines []string
	for i := range 1500 {
		lines = append(lines, "part"+testkit.Word(uint64(i))+" of it")
	}
	text := "APP_SECRET=\"" + strings.Join(lines, "\n") + "\"\nPORT=3000\n"
	for _, mode := range []bool{false, true} {
		e, _ := newEngine(t, Config{Paranoid: mode})
		got := shownIn(t, e, ".env", text)
		if strings.Contains(got, lines[300]) == mode || !strings.HasSuffix(got, "\nPORT=3000\n") {
			t.Errorf("row 41, paranoid %v: %.300q", mode, got)
		}
	}
	const phrase = "tiger zebra orbit lunar basket window pencil cousin velvet hammer jungle rocket"
	for _, mode := range []bool{false, true} {
		e, _ := newEngine(t, Config{Paranoid: mode})
		if got := shownIn(t, e, "README.md", phrase+"\n"); strings.Contains(got, "velvet") == mode {
			t.Errorf("row 41, a phrase, paranoid %v: %q", mode, got)
		}
	}
}

// What paranoid mode leaves visible all the same: what is no value, and what is a word or
// a name of the code.
func TestParanoidLeavesWhatIsNoValue(t *testing.T) {
	for _, c := range [][2]string{
		{".env", "URL=mysql://root:%s@db/x\n"},
		{".env", "URL=mysql://root:{password}@db/x\n"},
		{".env", "URL=mysql://root:${PW}@db/x\n"},
		{".env", "APP_NAME=Laravel\nSESSION_DRIVER=file\nPORT=3000\nPASSWORD_CHARACTERS=abcdefghijkmnpqrstuvwxyz23456789\n"},
		{"app.js", "const password = readPassword();\nlogin(user, password);\n"},
		{"app.js", "function f(pass2) { const password = pass2; return res.local.x; }\n"},
		{"app.py", "import threading\npassword = value\ndata = threading.local()\ntoken = self.local\n"},
		{"app.go", "import \"time\"\nloc := time.Local\nx := y.internal\ny = 3\nvar password string\n"},
		{"requirements.txt", "server==10.4.7.19\n"},
	} {
		e, _ := newEngine(t, Config{Paranoid: true})
		if got := shownIn(t, e, c[0], c[1]); got != c[1] {
			t.Errorf("%s: %q, want %q", c[0], got, c[1])
		}
	}
}
