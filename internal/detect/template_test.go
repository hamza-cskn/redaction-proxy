package detect

import (
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

// The password of an address that is only a template holds none: hidden,
// the program puts nothing in its place.
func TestTemplateIsNoURLPassword(t *testing.T) {
	for _, line := range []string{
		`'postgresql+psycopg2://{dbuser}:{dbpass}@{dbhost}/{dbname}'.format(`,                                     // Azure-Samples/msdocs-flask-postgresql-sample-app
		`default=f"postgres://{POSTGRES_USER}:{POSTGRES_PASSWORD}@{POSTGRES_HOST}:{POSTGRES_PORT}/{POSTGRES_DB}"`, // DjangoGirls/djangogirls
		`"https://bors:{}@github.com/{target_repo}.git",`,                                                         // rust-lang/bors
		"`postgres://app:${process.env.MARIADB_PASSWORD}@db:5432/app`",
		"`postgres://app:${encodeURIComponent(pw)}@db:5432/app`",
		`"postgres://app:{encodedpassword}@db:5432/app"`,
		`psql "postgres://$DATABASE_OWNER:$DATABASE_OWNER_PASSWORD@localhost:6543/$DATABASE_NAME"`, // graphile/starter
		`git push https://heroku:$HEROKU_API_KEY@git.heroku.com/$HEROKU_APP_NAME.git`,
		`url: "postgres://{{ .Values.user }}:{{ .Values.password }}@{{ .Values.host }}:5432/app"`,
		`DATABASE_URL=postgres://app:%(password)s@db.acme.dev/app`,
		`DATABASE_URL=postgres://app:${DB_PASS:-}@db/app`,
		`GIT_URL=https://bot:${{ secrets.BOT_TOKEN }}@github.com/acme/app.git`,
	} {
		for _, p := range []Profile{ProfileDefault, ProfileSecretHeavy} {
			if p == ProfileSecretHeavy && strings.HasPrefix(line, "default=f") {
				continue // no line of an environment file: hidden whole
			}
			if res, _ := redactFresh(t, Config{}, line, p); res.Text != line {
				t.Errorf("profile %v: got  %s\n\twant %s", p, res.Text, line)
			}
		}
	}
}

// letters is testkit.Entropy without a digit.
func letters(n int, seed uint64) string {
	return strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return 'g' + r - '0'
		}
		return r
	}, testkit.Entropy(n, seed))
}

// A secret in the same place stays hidden, in whatever looks like a
// template.
func TestSecretInATemplateStaysHidden(t *testing.T) {
	pw := testkit.Entropy(20, 41)
	for _, line := range []string{
		"postgres://{user}:" + pw + "@{host}/{db}",
		"postgres://{user}:{" + pw + "}@{host}/{db}",
		"postgres://$USER:$" + pw + "@$HOST/$DB",
		"postgres://$USER:" + pw + "@$HOST/$DB",
		"postgres://${USER}:${DB_PASS:-" + pw + "}@${HOST}/${DB}",
		"postgres://${USER}:${DB_PASS}" + pw + "@${HOST}/${DB}",
		"postgres://${user}:${env.PASS || '" + pw + "'}@${host}/${db}",
		"postgres://${user}:${env.PASS||'" + pw + "'}@${host}/${db}",
		"postgres://${user}:${decode('" + pw + "')}@${host}/${db}",
		"postgres://{user}:{pass}" + pw + "@{host}/{db}",
		"postgres://%s:" + pw + "@%s/%s",
		"postgres://{{user}}:{{pass|default('" + pw + "')}}@{{host}}/{{db}}",
	} {
		for _, p := range []Profile{ProfileDefault, ProfileSecretHeavy} {
			res, _ := redactFresh(t, Config{}, line, p)
			testkit.AssertNoLeak(t, res.Text, line, pw)
		}
	}
	// Letters alone, in braces, are a variable's name when they read as one.
	word := letters(20, 41)
	expectRedacted(t, testkit.Works, Config{}, "postgres://app:{"+word+"}@db.acme.dev/app\n", ProfileDefault, word)
	expectRedacted(t, testkit.Works, Config{}, "postgres://$USER:$"+word+"@$HOST/$DB\n", ProfileDefault, word)
	// A password may begin with a "$" or stand in braces. Nothing else in
	// the address says that it is a variable.
	for _, line := range []string{
		"postgres://app:$ecret@db.example.com:5432/app", "postgres://app:$ecret@${DB_HOST}:5432/app",
		"postgres://app:#{ecret}@db.example.com:5432/app", "postgres://app:{}@db.example.com:5432/app",
	} {
		if res, _ := redactFresh(t, Config{}, line, ProfileDefault); res.Text == line {
			t.Errorf("readable: %s", line)
		}
	}
}

// Known gap: the same form is a template too. See the marks in
// TestBehaviorURLPasswordTemplates for the others that stay hidden alone.
func TestLoneFieldIsHidden(t *testing.T) {
	expectKept(t, testkit.FalsePositive, Config{}, `let url = format!("https://bot:{}@github.com/acme/app.git", token);`, ProfileDefault)
}

// In a header a template is no secret either, and a secret next to one is.
func TestTemplateIsNoHeader(t *testing.T) {
	pw := testkit.Entropy(24, 43)
	for _, line := range []string{
		"  -H 'X-API-Key: ${API_KEY_FOR_STAGING}'", "  \"Authorization\": `Bearer ${session.accessToken}`,",
		`headers["Authorization"] = f"Bearer {settings.token}"`, `curl -H "Authorization: Bearer ${{ secrets.DEPLOY_TOKEN }}" https://x.example`,
	} {
		expectKept(t, testkit.Works, Config{}, line+"\n", ProfileDefault)
	}
	for _, line := range []string{"Authorization: Bearer {" + pw + "}", "Cookie: sid=${id}" + pw, "X-API-Key: " + pw + "${SUFFIX}"} {
		expectRedacted(t, testkit.Works, Config{}, line+"\n", ProfileDefault, pw)
	}
	// Known gaps: what starts with a "$" is a variable to these rules.
	for _, line := range []string{"Authorization: Bearer ${KEY:-" + pw + "}", "X-API-Key: ${KEY:-" + pw + "}", "X-API-Key: ${" + pw + "}"} {
		expectRedacted(t, testkit.Leak, Config{}, line+"\n", ProfileDefault, pw)
	}
}
