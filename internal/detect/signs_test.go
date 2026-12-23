package detect

import (
	"fmt"
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

// signsInPasswords are all that a generator of passwords puts beside letters and digits.
const signsInPasswords = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"

// asWritten returns v as a program writes it in the place § of text, in quotes or between tags.
func asWritten(text, v string) string {
	switch {
	case strings.Contains(text, `"§"`):
		v = strings.NewReplacer(`"`, `\"`, `\`, `\\`).Replace(v)
	case strings.Contains(text, "'§'"):
		v = strings.ReplaceAll(v, "'", "''")
	case strings.Contains(text, ">§<"):
		v = strings.NewReplacer("<", "&lt;", ">", "&gt;", "&", "&amp;").Replace(v)
	}
	return strings.ReplaceAll(text, "§", v)
}

// inTheClear returns the signs with which a generated password in the place § of text,
// the file name, is not hidden: as its first character, the fourth, the ninth or the last.
func inTheClear(t *testing.T, name, text string) (signs string) {
	t.Helper()
	const before = "Zq7kP2mWv9x4Rt"
	for _, c := range signsInPasswords {
		for _, i := range []int{0, 3, 8, len(before)} {
			got := redactNamed(t, name, asWritten(text, before[:i]+string(c)+before[i:]))
			if strings.Contains(got, before[:3]) || strings.Contains(got, before[4:7]) || strings.Contains(got, before[len(before)-4:]) {
				signs += string(c)
				break
			}
		}
	}
	return signs
}

// A generated password with each sign there is, in every form that has a name in front of
// it. Before, a password without quotes was in the clear with thirteen of them in a file
// of settings and with more in a text, and one that begins with "$", "%" or "<" everywhere.
func TestSignsInAPassword(t *testing.T) {
	for _, c := range []struct{ name, text string }{
		{".env", "DB_PASSWORD=§\n"},
		{".env", "DB_PASSWORD=\"§\"\n"},
		{".env.production", "export DB_PASSWORD=§\nDB_USER=app\n"},
		{"application.yaml", "spring:\n  datasource:\n    password: § # the shop's\n"},
		{"docker-compose.yml", "services:\n  db:\n    environment:\n      POSTGRES_PASSWORD: §\n"},
		{"docker-compose.yml", "services:\n  db:\n    environment:\n      - POSTGRES_PASSWORD=§\n      - POSTGRES_USER=app\n"},
		{"config/db.yml", "db:\n  password: \"§\"\n"}, {"config/db.yml", "db:\n  password: '§'\n"},
		{"application.properties", "spring.datasource.password=§\nspring.datasource.username=app\n"},
		{"config.ini", "[db]\npassword = §\nport = 3306\n"},
		{"my.cnf", "[client]\npassword=§\n"},
		{"app.conf", "# db.password = §\n"},
		{"config.yml.bak", "password: §\n"},
		{"config.toml", "password = \"§\"\n"},
		{"config.json", "{\"password\": \"§\"}\n"},
		{"config.xml", "<password>§</password>\n"},
		{"Dockerfile", "FROM alpine\nENV DB_PASSWORD=§\nARG DB_PASSWORD=§\n"},
		{"deploy/app.Dockerfile", "FROM alpine\nENV DB_PASSWORD §\n"},
		{"run.sh", "export DB_PASSWORD=§\n"},
		{"README.md", "The password: §\n"},
		{"notes.txt", "db: 10.0.0.5, password: §\n"},
		{"app.js", "// password: §\nrun()\n"},
		{"main.go", "package main\n\nconst dbPassword = \"§\"\n"},
		{"ayarlar.yml", "veritabani_sifresi: §\n"},
	} {
		if open := inTheClear(t, c.name, c.text); open != "" {
			t.Errorf("%s: %q leaves a password with one of %s in the clear", c.name, c.text, open)
		}
	}
}

// What isn't of the value stays: a comment, the next setting, the end of a list.
func TestWhereAPasswordWithSignsEnds(t *testing.T) {
	const v = "Zq7#kP2m&Wv9;x"
	for _, c := range []struct{ name, text string }{
		{"a.yml", "password: § # old\nuser: app\n"},
		{"a.yml", "password: §,\n"},
		{"a.ini", "password = § ; old\n"},
		{"a.conf", "password = §;\n"},
		{"a.properties", "db.password=§\r\ndb.user=app\r\n"},
		{"a.txt", "log in with password=§, then go on\n"},
		{"a.txt", "GET /login?password=§&user=app\n"},
		{"a.txt", "Server=db;Password=§;User=app\n"},
		{"a.md", "(password: §).\n"},
		{"tv.nfo", "<url>http://example.org/tv?password=§&amp;language=en</url>\n"}, // jellyfin/jellyfin
		{"a.html", "<div data-x=\"password=§&quot;\">\n"},
		{"a.sh", "PASSWORD=§&&./run\n"},
		{"a.txt", "密码：§，端口：8080\n"},
		{"docker-compose.yml", "      - \"POSTGRES_PASSWORD=§\"\n"},
		{"store.test.ts", "expect(text).toBe('# AI\\nPASSWORD=§\\nN8N_LOG_LEVEL=debug\\n');\n"},
	} {
		if got := markerTypeRE.ReplaceAllString(redactNamed(t, c.name, strings.Replace(c.text, "§", v, 1)), "<$1>"); got != strings.Replace(c.text, "§", "<password>", 1) {
			t.Errorf("%s: %q is shown as %q", c.name, c.text, got)
		}
	}
	// A sign that ends a sentence is of a value that ends at another one.
	const conn = "conn = \"Server=localhost,1433;User ID=sa;Password=%s;TrustServerCertificate=true\";\n"
	if got := shownFile(t, "Factory.cs", fmt.Sprintf(conn, "Your$tr0ngP@ss!")); got != fmt.Sprintf(conn, "<password>") {
		t.Errorf("a connection string is shown as %q", got)
	}
}

// Signs that make no password: a reference to one, a call, a list, writing.
func TestSignsThatAreNoPassword(t *testing.T) {
	for _, c := range []struct{ name, text string }{
		{"a.yml", "password: ${DB_PASSWORD}\npassword: app-${ENV_NAME}\npassword: $DB_PASSWORD\npassword: app$DB_SUFFIX\npassword: $(DB_PASSWORD)\n"},
		{"a.yml", "password: {{ .Values.password }}\npassword: app-{{ .Release.Name }}\npassword: <%= ENV[\"DB_PASSWORD\"] %>\n"},
		{"a.yml", "password: !Ref DBPassword\npassword: !Sub a-${X}\npassword: !secret mqtt_password\npassword: &shared\npassword: [read, write]\npassword: {type: string}\n"},
		{"a.yml", "password: lookup('env', 'DB_PASSWORD')\npassword: getenv(\"DB_PASSWORD\")\npassword: vault(secret/db)\npassword: %env(DB_PASSWORD)%\npassword: <your-password>\n"},
		{"a.properties", "db.password=@db.password@\ndb.password=ENC(G6N718UuyPE5bHyWKyuLQSm02auQPUtm)\ndb.password=%DB_PASSWORD%\ndb.password={cipher}FKSAJDFGYOS8F7GLHAKERGFHLSAJ\n"},
		{"a.yml", "password: (none)\npassword: (optional)\nwrong_password: L'identifiant ou le mot de passe\npassword: Don't share it\n"},
		{"a.yml", "key: v1-deps-{{ checksum \"go.sum\" }}\ncache_key: node-${{ runner.os }}-x\npartition_key: user_id,created_at\ntoken: ${{secrets.GITHUB_TOKEN}}\n"},
		{"a.sh", "PASSWORD=$(openssl rand -hex 16)\nPASSWORD=${1:-}\nTOKEN=$TOKEN_PREFIX$x\nPASSWORD=$PASS;ls\n"},
		{"a.md", "password = data[Key1]\ntoken: Map<String, X1>\npassword: Optional[Str1]\npassword = getPass(User1)\n"},
		// What the rule took in 226 public projects at first: pnpm's versions (shadcn-ui/taxonomy),
		// what sops encrypted (getsops/sops), and a sentence without blanks (Stirling-PDF).
		{"pnpm-lock.yaml", "  next-auth: 4.22.1(next@13.3.2-canary.13)(react-dom@18.2.0)(react@18.2.0)\n  '@next-auth/x-auth': 5.0.0(next@14.2.3(react@18.3.1))\n"},
		{"README.md", "[![codecov](https://codecov.io/gh/acme/shop/graph/badge.svg?token=SFT67X4MEQ)](https://codecov.io/gh/acme/shop)\n"},
		{"import.rs", "session: NativeSessionId::from(\"agent-01Cz14Gbx74QYDbB2WUL3D5T\".to_owned()),\n"},
		{"secrets.rs", "#[case::heredoc(\"AWS_SESSION_TOKEN = <<EOT\\nVALUE\\nEOT\")]\n"},
		{"parsers.spec.ts", "expect(info[MESSAGE_SYMBOL]).toBe('token: sk-[REDACTED]');\n"},
		{"trace.jsonl", "{\"options\":{},\"credentials\":{\"slackApi\":{\"id\":\"j6C0Xg7hFWclO9Wf\"}},\"existingCredentials\":[{\"id\":\"npGSwQsDAB4FDuoX\"}]}\n"},
		{"br.yml", "    invalid_credential: Alc'hwez surentez direizh\n"},
		{"image_spec.rb", "'/rails/blobs/image.png?width=320px&token=a%2Fb#preview'\n"},
		{"create_stage.sql", "CREDENTIALS=(AWS_KEY_ID='1a2b3c' AWS_SECRET_KEY='4x5y6z')\n"},
		{"secrets.yaml", "password: ENC[AES256_GCM,data:8Ll+TDCgzQ==,iv:aao0OSVdFwaB9EGZ0O+Wn5bRJ6do7hgiQioqiwDi1w0=,tag:WKj0nuSSPkm2dBOBwinYvg==,type:str]\n"},
	} {
		if got := redactNamed(t, c.name, c.text); got != c.text {
			t.Errorf("%s: %q is shown as %q", c.name, c.text, markerTypeRE.ReplaceAllString(got, "<$1>"))
		}
	}
}

// A sentence in a language that sets no blanks is not one long value (Stirling-Tools/Stirling-PDF).
// That its first word is taken for the password is the rule's for a name and a value.
func TestSentenceWithoutBlanks(t *testing.T) {
	for _, text := range []string{
		"bullet2 = \"権限パスワード: 印刷、コピー、編集の制限を保護します。一部のアプリは制限を無視する場合があります。\"\n",
		"bullet2 = \"权限密码：保护对打印、复制和编辑的限制。某些应用或查看器可能会忽略这些限制。\"\n",
		"help: 密码：至少8位，且包含字母，数字\n",
	} {
		_, rest, _ := strings.Cut(text, "、")
		if rest == "" {
			_, rest, _ = strings.Cut(text, "，")
		}
		if got := redactNamed(t, "translation.toml", text); !strings.HasSuffix(got, rest) {
			t.Errorf("%q is shown as %q", text, got)
		}
	}
}

// A hash is what the rule for hashes says it is. Left open: one of PBKDF2 (passlib, Authelia)
// isn't among those it knows, and stays in clear.
func TestHashBeginsWithASign(t *testing.T) {
	const argon2, pbkdf2 = "$argon2id$v=19$m=1024,t=6,p=6$EiLE2Nsbo9S6N+acs/beGw$ccyZDCZstr1/+Y/1s3BVZHOJaqfBroT0JCieHug281c",
		"$pbkdf2-sha512$310000$c8p78n7pUMln0jzvd4aK4Q$JNRBzwAo0ek5qKn50cFzzvE9RXV88h1wJn5KGiHrD0YKtZaR"
	for _, form := range []string{"client_secret: '%s'\n", "client_secret: %s\n", "UPDATE users SET password = '%s';\n", "USER_PASSWORD=%s\n"} {
		if got, want := shownFile(t, "configuration.yml", fmt.Sprintf(form, argon2)), fmt.Sprintf(form, "<passwordhash>"); got != want {
			t.Errorf("%q, want %q", got, want)
		}
		got := shownFile(t, "configuration.yml", fmt.Sprintf(form, pbkdf2))
		testkit.Check(t, testkit.Leak, !strings.Contains(got, "JNRBzwAo0ek5"), "%q", got)
	}
}

// A name with no value, or with a part of one, at the end of the text is read as well.
func TestSignsAtTheEndOfAText(t *testing.T) {
	for _, name := range []string{".env", "a.yml", "a.md", "a.go", "Dockerfile"} {
		for _, text := range []string{"password", "password:", "password=", "password: ", "password::", `password="`, "password='", "password: ''",
			"password: '''", "password=#", "password=$", "ENV PASSWORD ", "a?password="} {
			if got := shownFile(t, name, text); got != text {
				t.Errorf("%s: %q is shown as %q", name, text, got)
			}
		}
	}
}
