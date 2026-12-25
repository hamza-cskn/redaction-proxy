package detect

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// A reference is read by the program in the sandbox, so it stays one where a password
// stands. A password can look like one: with a "$" in front, with a default behind it.
func TestReferenceStays(t *testing.T) {
	pw := testkit.Entropy(20, 2460)
	for name, c := range map[string]struct {
		file, text string
		hidden     string // "": nothing
	}{
		"full-stack-fastapi-template's compose": {"compose.yml", "      DATABASE_URL: postgresql://postgres:${POSTGRES_PASSWORD:?Variable not set}@db.example:5432/app\n", ""},
		"in an .env":                            {".env", "DATABASE_URL=postgres://app:${PG_PASSWORD?not set}@db.example/x\n", ""},
		"a connection string":                   {".env", "DB=Host=db.example;Username=app;Password=${PG_PASSWORD}\n", ""},
		"a connection string with Python's":     {".env", "DB=Host=db.example;Username=app;Password=%(password)s\n", ""},
		"a connection string with none yet":     {".env", "DB=Host=db.example;Username=app;Password=\n", ""},
		"a shell's, of the file itself":         {".env", "PG_PASSWORD=" + pw + "\nA=postgres://app:$PG_PASSWORD@db.example/x\nB=Host=db.example;Username=app;Password=$PG_PASSWORD\n", pw},
		"a dollar in front of a password":       {".env", "PG_USER=app\nA=postgres://app:$" + pw + "@db.example/x\n", "$" + pw},
		"the same in a connection string":       {".env", "PG_USER=app\nB=Host=db.example;Username=app;Password=$" + pw + "\n", "$" + pw},
		"a default":                             {".env", "A=postgres://app:${PG_PASSWORD:-" + pw + "}@db.example/x\n", pw},
		"a password in quotes in a template":    {"a.js", "const u = `postgres://app:${dev?'" + pw + "':x}@db.example/x`\n", pw},
		"random letters in braces":              {".env", "B=Host=db.example;Username=app;Password=${" + pw + "}\n", pw},
	} {
		e, _ := newEngine(t, Config{})
		profile := ProfileDefault
		if c.file == ".env" {
			profile = ProfileSecretHeavy
		}
		res, err := e.RedactFile(c.file, c.text, profile, store.Origin{Source: store.SourceFile, Ref: c.file})
		switch {
		case err != nil:
			t.Errorf("%s: %v", name, err)
		case c.hidden == "" && res.Text != c.text:
			t.Errorf("%s: %q", name, res.Text)
		case c.hidden != "" && (strings.Contains(res.Text, c.hidden) || strings.Count(c.text, "$PG_") != strings.Count(res.Text, "$PG_")):
			t.Errorf("%s: %q", name, res.Text)
		}
	}
}

// What a file says a password is that it refers to by name. The first are how real projects
// have it.
func TestWithReferences(t *testing.T) {
	for name, c := range map[string]struct {
		text, env string // env: of a compose file
		want      string // the lines with a word, each word with the password and the settings that say it
	}{
		"full-stack-fastapi-template": {text: "POSTGRES_PASSWORD=pw1\nDATABASE_URL=postgresql://postgres:${POSTGRES_PASSWORD}@db.example:5432/app\n",
			want: "DATABASE_URL=postgresql://postgres:<pw1 POSTGRES_PASSWORD>@db.example:5432/app"},
		"nestjs-prisma-starter": {text: "POSTGRES_USER=prisma\nPOSTGRES_PASSWORD=\"pw1\" # the server's\nDB_HOST=db.example\nDB_PORT=5432\n" +
			"DATABASE_URL=postgresql://${POSTGRES_USER}:${POSTGRES_PASSWORD}@${DB_HOST}:${DB_PORT}/x?schema=${DB_SCHEMA}\n",
			want: "DATABASE_URL=postgresql://$POSTGRES_USER:<pw1 POSTGRES_PASSWORD>@db.example:$DB_PORT/x?schema=$DB_SCHEMA"},
		"zero-to-production": {text: "APP_USER_PWD=\"${APP_USER_PWD:=secret}\"\nDATABASE_URL=postgres://${APP_USER}:${APP_USER_PWD}@localhost:${DB_PORT}/${APP_DB_NAME}\n",
			want: "APP_USER_PWD=\"<secret APP_USER_PWD>\"\nDATABASE_URL=postgres://$APP_USER:<secret APP_USER_PWD>@localhost:$DB_PORT/$APP_DB_NAME"},
		"full-stack-fastapi-template's compose": {text: "      DATABASE_URL: postgresql://postgres:${POSTGRES_PASSWORD:?Variable not set}@db:5432/app\n", env: "POSTGRES_PASSWORD=pw1\n",
			want: "DATABASE_URL: postgresql://postgres:<pw1 POSTGRES_PASSWORD>@db:5432/app"},
		"api-platform": {text: "      DATABASE_URL: postgresql://${POSTGRES_USER:-app}:${POSTGRES_PASSWORD:-!ChangeMe!}@database:5432/x\n", env: "X=1\n",
			want: "DATABASE_URL: postgresql://$POSTGRES_USER:<!ChangeMe! POSTGRES_PASSWORD>@database:5432/x"},
		"a shell":               {text: "export PW='pw1'\npsql postgres://app:$PW@db.example/x\n", want: "psql postgres://app:<pw1 PW>@db.example/x"},
		"a Dockerfile":          {text: "ENV PW=pw1\nENV URL=postgres://app:${PW}@db.example/x\n", want: "ENV URL=postgres://app:<pw1 PW>@db.example/x"},
		"Go's MySQL driver":     {text: "PW=pw1\nDSN=app:${PW}@tcp(db.example:3306)/x\n", want: "DSN=app:<pw1 PW>@tcp(db.example:3306)/x"},
		"a connection string":   {text: "PW=pw1\nDB=Host=db.example;Username=app;Password=${PW}\n", want: "DB=Host=db.example;Username=app;Password=<pw1 PW>"},
		"a setting's name":      {text: "PW=pw1\nDB_HOST=db.example\nDB_PASSWORD=${PW}\n", want: "DB_PASSWORD=<pw1 PW>"},
		"by way of another":     {text: "A=pw1\nDB_PASSWORD=${A}\nURL=postgres://app:$DB_PASSWORD@db.example/x\n", want: "DB_PASSWORD=<pw1 A>\nURL=postgres://app:<pw1 DB_PASSWORD A>@db.example/x"},
		"a dotted name":         {text: "db.password=pw1\nspring.datasource.url=jdbc:postgresql://app:${db.password}@db.example/x\n", want: "spring.datasource.url=jdbc:postgresql://app:<pw1 db.password>@db.example/x"},
		"signs in the password": {text: "PW=Zq7/k#P2$m@x\nURL=postgres://app:${PW}@db.example/x\n", want: "URL=postgres://app:<Zq7/k#P2$m@x PW>@db.example/x"},
		"Python's settings":     {text: "[db]\npw = pw1\nurl = postgres://app:%(PW)s@db.example/x\n", want: "url = postgres://app:<pw1 PW>@db.example/x"},
		"their section for all": {text: "[DEFAULT]\npw = pw1\n[db]\nurl = postgres://app:%(pw)s@db.example/x\n", want: "url = postgres://app:<pw1 pw>@db.example/x"},
		"twice the same":        {text: "PW=pw1\nPW=pw1\nURL=postgres://app:${PW}@db.example/x\n", want: "URL=postgres://app:<pw1 PW>@db.example/x"},
		"two servers": {text: "PW=pw1\nA=postgres://app:${PW}@a.example/x\nB=postgres://app:${PW}@b.example/x\n",
			want: "A=postgres://app:<pw1 PW>@a.example/x\nB=postgres://app:<pw1 PW>@b.example/x"},
		"the word in the file": {text: "# reference and referencex\nPW=pw1\nURL=postgres://app:${PW}@db.example/x\n", want: "URL=postgres://app:<pw1 PW>@db.example/x"},

		"nothing sets it":        {text: "URL=postgres://app:${PW}@db.example/x\n"},
		"an empty one":           {text: "PW=\nURL=postgres://app:${PW}@db.example/x\n"},
		"two values":             {text: "PW=pw1\nPW=pw2\nURL=postgres://app:${PW}@db.example/x\n"},
		"a comment sets it":      {text: "# PW=pw1\nURL=postgres://app:${PW}@db.example/x\n"},
		"a comment refers to it": {text: "PW=pw1\n# URL=postgres://app:${PW}@db.example/x\n"},
		"another section":        {text: "[mail]\npw = pw1\n[db]\nurl = postgres://app:%(pw)s@db.example/x\n"},
		"a workflow's":           {text: "PW: pw1\nURL: postgres://app:${{ env.PW }}@db.example/x\n"},
		"a compose file's own":   {text: "      PW: pw1\n      URL: postgres://app:${PW}@db.example/x\n", env: "X=1\n"},
		"two in the .env":        {text: "      URL: postgres://app:${PW}@db.example/x\n", env: "PW=pw1\nPW=pw2\n"},
		"the container's":        {text: "      URL: postgres://app:$${PW}@db.example/x\n", env: "PW=pw1\n"},
		"no password's place":    {text: "PW=pw1\nURL=postgres://${PW}@db.example/${PW}\nX=${PW}\n"},
		"a name that says less":  {text: "A=pw1\nB=${A}\nURL=postgres://app:${B}@db.example/x\n"},
		"round and round":        {text: "A_PASSWORD=${B_PASSWORD}\nB_PASSWORD=${A_PASSWORD}\nURL=postgres://app:${A_PASSWORD}@db.example/x\n"},
	} {
		var set map[string][]string
		if c.env != "" {
			set = Settings(c.env)
		}
		written, refs := WithReferences(c.text, set)
		var got []string
		for line := range strings.Lines(written) {
			has := false
			for i := len(refs) - 1; i >= 0; i-- { // reference10 before reference1
				r := refs[i]
				has = has || strings.Contains(line, r.Word)
				line = strings.ReplaceAll(line, r.Word, "<"+r.Value+" "+strings.Join(r.Names, " ")+">")
			}
			if has {
				got = append(got, strings.TrimSpace(line))
			}
		}
		if s := strings.Join(got, "\n"); s != c.want {
			t.Errorf("%s:\n%q, want\n%q", name, s, c.want)
		}
	}
}

// ReferenceLines has every line that says which password a reference is: the one that
// refers and the one that sets, whatever stands in that so far. So what a sandbox wrote
// there is known when the user puts the password in.
func TestReferenceLinesKnowsThemAll(t *testing.T) {
	r := rand.New(rand.NewPCG(5, 6))
	pick := func(of ...string) string { return of[r.IntN(len(of))] }
	bound := 0
	for range 3000 {
		a, b := pick("PW", "DB_PASSWORD", "db.pass"), pick("A", "B_PWD")
		ref := fmt.Sprintf(pick("${%s}", "${%s:-x1}", "${%s:?not set}", "${%s-}", "%%(%s)s"), a)
		if !strings.Contains(a, ".") && r.IntN(3) == 0 {
			ref = "$" + a
		}
		lines := []string{
			pick("", "export ", "- ", "ENV ", "  ") + a + pick("=", ": ", " = ") + pick("VALUE", "'VALUE'", "\"VALUE\"", "${"+b+"}", "VALUE # the server's"),
			pick(b+"=VALUE", b+": \"VALUE\""),
			pick("URL=postgres://app:"+ref+"@db.example/x", "url: \"redis://:"+ref+"@db.example\"", "DSN=app:"+ref+"@tcp(db.example:3306)/x",
				"C=Host=db.example;Pwd="+ref, "DB_PASS="+ref, "password: '"+ref+"'"),
		}
		r.Shuffle(len(lines), func(i, j int) { lines[i], lines[j] = lines[j], lines[i] })
		form := strings.Join(lines, "\n") + "\n"
		_, refs := WithReferences(strings.ReplaceAll(form, "VALUE", "Zq7"+"kP2m"), nil)
		bound += len(refs)
		for _, pw := range []string{"", "change" + "me", "<your password>", "it's # here", "\"", "a b"} {
			was := strings.ReplaceAll(form, "VALUE", pw)
			told := ReferenceLines(was, nil)
			for _, ref := range refs {
				for _, name := range ref.Names {
					for line := range strings.Lines(was) {
						m := setsRE.FindStringSubmatch(line)
						if m != nil && strings.EqualFold(m[1], name) && !slices.Contains(told, m[1]+"="+strings.TrimSpace(line)) {
							t.Fatalf("%q: the line %q sets %s and isn't told: %q", was, line, name, told)
						}
					}
					if !slices.ContainsFunc(told, func(s string) bool {
						n, line, _ := strings.Cut(s, "=")
						return n == name && slices.Contains(ReferredNames(line), name)
					}) {
						t.Fatalf("%q: no line is told that refers to %s: %q", was, name, told)
					}
				}
			}
		}
	}
	if bound < 2000 {
		t.Errorf("only %d of the texts refer to a password", bound)
	}
}
