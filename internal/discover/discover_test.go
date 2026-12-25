package discover

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// Dir is Search for a test that has nothing left out.
func Dir(root string) ([]Finding, error) {
	found, _, err := Search(root)
	return found, err
}

func found(fs []Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Source+" "+f.Key+"="+f.Value)
	}
	slices.Sort(out)
	return out
}

func TestDir(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		".env": "# comment\nexport DB_PASSWORD=hunter22\nAPP_NAME=shop\nDATABASE_URL=postgres://app:Sup3rSecret@db:5432/app\n" +
			"API_TOKEN=\"quoted-token-1\"\nEMPTY_SECRET=\nSECRET_PLACEHOLDER=${FROM_VAULT}\n" +
			"AZURE_STORAGE_CONNECTION_STRING=DefaultEndpointsProtocol=https;AccountName=acct;AccountKey=c3RvcmFnZS1rZXk=;EndpointSuffix=core.windows.net\n" +
			"DB_CONN=Server=db;Password=first-Pass1;Encryption Password='second-Pass2'\n" +
			// Go's MySQL driver: the password, and nothing where there is none.
			"MYSQL_DSN=app:Go-Driver-1@tcp(db:3306)/app?parseTime=true\nTEST_DSN=root@tcp(db:3306)/app\nCI_DSN='root:${DB_PASS}@tcp(db:3306)/app'\n",
		".env.example":                     "DB_PASSWORD=changeme-not-real\n",
		".env.dev-sample":                  "SQL_PASSWORD=hello_django\n",
		"web/.ENV":                         "WEB_PASSWORD=as-on-a-Mac-1\n",
		"svc/appsettings.json":             `{"ConnectionStrings":{"Main":"Server=db;Database=x;User Id=sa;Password=Mssql!Pass1;"},"Jwt":{"Secret":"jwt-signing-key"},"Logging":{"Level":"Info"}}`,
		"svc/appsettings.Development.json": `{"Smtp":{"Host":"mail","Password":"smtp-pass-9"},"Feature":{"Enabled":true}}`,
		"node_modules/x/.env":              "DB_PASSWORD=not-ours-dependency\n",
		"README.md":                        "DB_PASSWORD=docs-only\n",
	}
	for rel, c := range files {
		p := filepath.Join(root, rel)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fs, err := Dir(root)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		".env API_TOKEN=quoted-token-1",
		".env AZURE_STORAGE_CONNECTION_STRING (key)=c3RvcmFnZS1rZXk=",
		".env DATABASE_URL (password)=Sup3rSecret",
		".env DB_CONN (password)=first-Pass1",
		".env DB_CONN (password)=second-Pass2",
		".env DB_PASSWORD=hunter22",
		".env MYSQL_DSN (password)=Go-Driver-1",
		"svc/appsettings.Development.json Smtp:Password=smtp-pass-9",
		"svc/appsettings.json ConnectionStrings:Main (password)=Mssql!Pass1",
		"svc/appsettings.json Jwt:Secret=jwt-signing-key",
		"web/.ENV WEB_PASSWORD=as-on-a-Mac-1",
	}
	if got := found(fs); !slices.Equal(got, want) {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// What is declared under a name in another language is declared as well, and what
// is none in English is none there: a colour, the user's name as a password.
func TestNamesInOtherLanguages(t *testing.T) {
	root := t.TempDir()
	os.WriteFile(filepath.Join(root, ".env"), []byte("DB_KULLANICI=dukkan\nDB_SIFRESI=hunter22\nSMTP_KULLANICI=postaci\nSMTP_SIFRE=postaci\nRENK=turkuaz\nCLÉ_API=quoted-token-1\n"), 0o600)
	os.WriteFile(filepath.Join(root, "appsettings.json"), []byte(`{"Eposta":{"Sunucu":"mail","Şifre":"smtp-pass-9"},"Şifreleme":{"Etkin":"evet-lutfen"}}`), 0o600)
	fs, err := Dir(root)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{".env CLÉ_API=quoted-token-1", ".env DB_SIFRESI=hunter22", "appsettings.json Eposta:Şifre=smtp-pass-9"}
	if got := found(fs); !slices.Equal(got, want) {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// The files that projects ignore beside .env are read as one (the names of
// scrub's TestSecretFileNames), and an example of one isn't.
func TestDotenvUnderOtherNames(t *testing.T) {
	root := t.TempDir()
	var want []string
	for i, name := range []string{".dev.vars", ".env-prod", ".env_local", ".environment", ".envs/.production/.postgres", ".flaskenv", ".secrets"} {
		for _, f := range []string{name, name + ".example"} {
			p := filepath.Join(root, f)
			os.MkdirAll(filepath.Dir(p), 0o755)
			if err := os.WriteFile(p, []byte("DB_PASSWORD="+testkit.Entropy(20, uint64(900+i))+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		want = append(want, name+" DB_PASSWORD="+testkit.Entropy(20, uint64(900+i)))
	}
	fs, err := Dir(root)
	if err != nil {
		t.Fatal(err)
	}
	if got := found(fs); !slices.Equal(got, want) {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// direnv's .envrc is a script that sets the environment of the workspace: what
// it sets is a dotenv file's, and the rest of it is none. The lines without a
// value are from helix-editor/helix, orhun/git-cliff and hexpm/hexpm.
func TestEnvrc(t *testing.T) {
	root := t.TempDir()
	script := `# export OLD_PASSWORD=commented-out-1
watch_file shell.nix
use flake || use nix
eval "$shellHook"
dotenv_if_exists .env
source_env_if_exists .local/envrc
if [ -z "$MIX_TOKEN" ]; then
  TOKENS=$(nproc)
elif [ "$DEPLOY_TOKEN" = "not-a-setting-1" ]; then
	export DB_PASSWORD=hunter22
fi
export API_TOKEN="quoted token 1" PATH="$PATH:bin" APP_NAME=shop
export DATABASE_URL='postgres://app:Sup3rSecret@db:5432/app' # local
export A_SECRET=first-Secret1; export B_SECRET=second-Secret2
LOCAL_TOKEN=without-export-1
export VAULT_TOKEN=$(pass show vault/token)
export GH_TOKEN="$(gh auth token)"
export X_TOKEN=` + "`cat x-token`" + `
export Y_TOKEN=$OTHER_TOKEN
export Z_TOKEN="prefix-$OTHER_TOKEN"
export REPO_URL="https://bot:$API_TOKEN@git.example.com/x"
curl --token=not-a-setting-2 "$URL?token=not-a-setting-3"
`
	for name, text := range map[string]string{".envrc": script, ".envrc.example": script, "svc/.envrc.local": "export DB_PASSWORD='a b$c'\n"} {
		p := filepath.Join(root, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fs, err := Dir(root)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		".envrc API_TOKEN=quoted token 1",
		".envrc A_SECRET=first-Secret1",
		".envrc B_SECRET=second-Secret2",
		".envrc DATABASE_URL (password)=Sup3rSecret",
		".envrc DB_PASSWORD=hunter22",
		".envrc LOCAL_TOKEN=without-export-1",
		"svc/.envrc.local DB_PASSWORD=a b$c",
	}
	if got := found(fs); !slices.Equal(got, want) {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// In quotes a setting goes on over the line's end, and is declared as the program gets
// it. It was declared as the rest of its first line, with the quote before it, and a line
// inside as a setting of its own. A quote that nothing closes is a sign of the value.
func TestSettingOverLines(t *testing.T) {
	root := t.TempDir()
	os.WriteFile(filepath.Join(root, ".env"), []byte("DB_PASSWORD=\"correct horse\nbattery staple\"\nexport API_TOKEN='first-1\n  A_SECRET=inside-2\nlast-3' # the shop's\nAPP_NAME=\"the\nshop\"\n"+
		"DB_CONN=\"Server=db;\nPassword=first-Pass1;\nDatabase=shop\"\nDATABASE_URL=\"\npostgres://app:Sup3rSecret@db:5432/app\n\"\nB_SECRET=\"never-closed-4\nC_SECRET=after-5\n"), 0o600)
	os.WriteFile(filepath.Join(root, ".envrc"), []byte("echo \"don't\"\nexport DB_PASSWORD='correct horse\nbattery\nstaple' APP=shop # it's ours\nexport X_TOKEN=\"$(cat\nx-token)\"\nexport Y_TOKEN=\"first-6\nlast-7\"\n"), 0o600)
	fs, err := Dir(root)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		".env API_TOKEN=first-1\n  A_SECRET=inside-2\nlast-3",
		".env B_SECRET=\"never-closed-4",
		".env C_SECRET=after-5",
		".env DATABASE_URL (password)=Sup3rSecret",
		".env DB_CONN (password)=first-Pass1",
		".env DB_PASSWORD=correct horse\nbattery staple",
		".envrc DB_PASSWORD=correct horse\nbattery\nstaple",
		".envrc Y_TOKEN=first-6\nlast-7",
	}
	if got := found(fs); !slices.Equal(got, want) {
		t.Fatalf("got\n%q\nwant\n%q", got, want)
	}
}

// The sandbox can make a settings file longer, by a comment or a member with nothing in
// it. A word in it that was left out is in clear wherever else it stands, and under some
// names in the file too (AuthToken in secrets.json): it is found, or the user is told.
func TestLongSettingsFileIsFoundOrNamed(t *testing.T) {
	const word, limit = "moonlight", 16 << 20
	for _, c := range []struct{ file, text, pad string }{
		{"appsettings.json", `{"Db": {"Password": "` + word + `"}%}`, " "},
		{"secrets.json", `{"Smtp": {"AuthToken": "` + word + `"}%}`, " "},
		{".env", "DB_PASSWORD=" + word + "\n%", "# nothing\n"},
		{".envrc", "export DB_PASSWORD=" + word + "\n%", "# nothing\n"},
	} {
		for _, size := range []int{1 << 10, limit, limit + 64} {
			dir := t.TempDir()
			text := strings.Replace(c.text, "%", strings.Repeat(c.pad, (size-len(c.text)+1)/len(c.pad)), 1)
			if err := os.WriteFile(filepath.Join(dir, c.file), []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
			found, unread, err := Search(dir)
			if err != nil {
				t.Fatal(err)
			}
			read := len(found) == 1 && found[0].Value == word && len(unread) == 0
			named := len(found) == 0 && slices.Equal(unread, []Unread{{c.file, ErrLong}})
			if len(text) <= limit && !read || len(text) > limit && !named {
				t.Errorf("%s with %d bytes: %d found, not read: %v", c.file, len(text), len(found), unread)
			}
		}
	}
}

// Nor can it hold a start up for minutes, with values that are thousands of names deep:
// of these the last ones are read.
func TestDeepSettings(t *testing.T) {
	const word, deep = "moonlight", 5000
	text := strings.Repeat(`{"Logging":`, deep) + `{"Password": "` + word + `", "Level": "Information"}` + strings.Repeat("}", deep)
	found := settings("appsettings.json", []byte(text))
	if len(found) != 1 || found[0].Value != word || !strings.HasSuffix(found[0].Key, ":Logging:Password") || len(found[0].Key) > 1<<10 {
		t.Errorf("%d found: %+v", len(found), found)
	}
}

func TestKube(t *testing.T) {
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	answer := `{"items":[
	 {"type":"Opaque","metadata":{"name":"db","namespace":"shop"},"data":{"password":"` + b64("kube-db-pass") + `","username":"` + b64("app") + `"}},
	 {"type":"kubernetes.io/service-account-token","metadata":{"name":"sa","namespace":"kube-system"},"data":{"ca.crt":"` + b64("-----BEGIN CERTIFICATE-----") + `","namespace":"` + b64("kube-system") + `","token":"` + b64("eyJhbGciOi.sa-token") + `"}},
	 {"type":"helm.sh/release.v1","metadata":{"name":"sh.helm.release.v1.x.v1","namespace":"shop"},"data":{"release":"` + b64("H4sIAAAA-compressed") + `"}},
	 {"type":"Opaque","metadata":{"name":"bin","namespace":"shop"},"data":{"blob":"` + base64.StdEncoding.EncodeToString([]byte{0xff, 0xfe, 0x00, 0x01, 0x02}) + `"}}]}`
	var called []string
	run := func(_ context.Context, name string, args ...string) ([]byte, error) {
		called = append([]string{name}, args...)
		return []byte(answer), nil
	}
	fs, err := Kube(context.Background(), run, "docker-desktop")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(called, " ") != "kubectl --context docker-desktop get secrets --all-namespaces -o json" {
		t.Fatalf("ran %q", called)
	}
	want := []string{
		"kube:docker-desktop/kube-system/sa token=eyJhbGciOi.sa-token",
		"kube:docker-desktop/shop/db password=kube-db-pass",
	}
	// "app" is too short to be anything but a name.
	if got := found(fs); !slices.Equal(got, want) {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// File names reach the agent as they are: only a warning can help.
func TestNames(t *testing.T) {
	root := t.TempDir()
	for _, rel := range []string{"invoices/ahmet.yilmaz@example.com.pdf", "backups/db-10.0.3.7.sql", "kyc/12345678901.png",
		"src/main.go", "docs/v1.2.3-notes.md", "node_modules/x/a@b.co.js",
		// A Rails migration's name starts with its time.
		"db/migrate/20120222223509_create_users.rb", "db/migrate/20120222223509123_create_users.rb"} {
		p := filepath.Join(root, rel)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, nil, 0o600)
	}
	got, err := Names(root)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"backups/db-10.0.3.7.sql", "db/migrate/20120222223509123_create_users.rb", "invoices/ahmet.yilmaz@example.com.pdf", "kyc/12345678901.png"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// The password of a connection string is found by itself, in each form that the rules
// take apart: as a whole, the program in the sandbox knew no host.
func TestPasswordOfAConnectionString(t *testing.T) {
	pw := testkit.Entropy(16, 61)
	for _, line := range []string{
		"PSYCOPG_TEST_DSN=\"host=db.example.com port=5432 user=postgres password=%\"", // psycopg/psycopg
		"PSYCOPG_TEST_DSN=host=127.0.0.1 user=postgres password='%' dbname=test",
		"CachingOptions__Redis=\"cache.example.com:6379,password=%,ssl=True\"", // fullstackhero/dotnet-starter-kit
		"DB_CONN=\"Server=db.example.com;Database=app;User Id=app;Password=%;\"",
		"DATABASE_DSN=app:%@tcp(db.example.com:3306)/app",
	} {
		root := t.TempDir()
		if err := os.WriteFile(filepath.Join(root, ".env"), []byte(strings.ReplaceAll(line, "%", pw)+"\nPG_DSN=\"host=127.0.0.1 user=runner dbname=postgres\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		fs, err := Dir(root)
		if err != nil {
			t.Fatal(err)
		}
		key, _, _ := strings.Cut(line, "=")
		if got, want := found(fs), []string{".env " + key + " (password)=" + pw}; !slices.Equal(got, want) {
			t.Errorf("%s: got %q, want %q", line, got, want)
		}
	}
}

// A word of detect's list is not found: what discover finds is declared,
// and a declared value is matched wherever its bytes are. A value of four
// characters is found.
func TestListedWordsAreNotFound(t *testing.T) {
	root := t.TempDir()
	env := "DB_PASSWORD=admin\nREDIS_PASSWORD=Redis\nMQ_PASSWORD=guest\nROOT_PASSWORD=changeme\nPIN_SECRET=k7Qz\nAPI_TOKEN=xxxxxxxx\n" +
		"DATABASE_URL=postgres://app:secret@db:5432/app\nCACHE_URL=redis://:Wq8z@cache:6379\nDB_CONN=Server=db;Password=PASSWORD\n"
	if err := os.WriteFile(filepath.Join(root, ".env"), []byte(env), 0o600); err != nil {
		t.Fatal(err)
	}
	fs, err := Dir(root)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := found(fs), []string{".env CACHE_URL (password)=Wq8z", ".env PIN_SECRET=k7Qz"}; !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	answer := `{"items":[{"type":"Opaque","metadata":{"name":"db","namespace":"shop"},"data":{"password":"` + b64("postgres\n") + `","pin":"` + b64("Zk4w") + `","user":"` + b64("Admin") + `"}}]}`
	run := func(context.Context, string, ...string) ([]byte, error) { return []byte(answer), nil }
	if fs, err = Kube(context.Background(), run, "c"); err != nil {
		t.Fatal(err)
	}
	if got, want := found(fs), []string{"kube:c/shop/db pin=Zk4w"}; !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// A framework's own secret is found under its own name: Laravel's APP_KEY
// with its "base64:" prefix, Rails' master key and secret_key_base,
// Django's SECRET_KEY, Symfony's APP_SECRET. A name that ends in "key" is
// a secret's when its value looks random, and a setting's otherwise.
func TestFrameworkSecrets(t *testing.T) {
	rnd := func(n int, seed int64) []byte {
		b := make([]byte, n)
		rand.New(rand.NewSource(seed)).Read(b)
		return b
	}
	appKey := "base64:" + base64.StdEncoding.EncodeToString(rnd(32, 1))
	quoted := "base64:" + base64.StdEncoding.EncodeToString(rnd(32, 2))
	master, symfony, base := hex.EncodeToString(rnd(16, 3)), hex.EncodeToString(rnd(16, 4)), hex.EncodeToString(rnd(64, 5))
	django := "django-insecure-" + base64.RawURLEncoding.EncodeToString(rnd(38, 6))[:50]
	root := t.TempDir()
	files := map[string]string{
		".env": "APP_NAME=Laravel\nAPP_ENV=local\nAPP_KEY=" + appKey + "\nAPP_DEBUG=true\nAPP_URL=http://localhost\n" +
			"CACHE_KEY=users\nSORT_KEY=created_at\nPARTITION_KEY=tenant_region_id\nPUSHER_APP_KEY=\nMIX_PUSHER_APP_KEY=\"${PUSHER_APP_KEY}\"\n",
		"api/.env":       "APP_KEY=\"" + quoted + "\"\n",
		"rails/.env":     "RAILS_MASTER_KEY=" + master + "\nSECRET_KEY_BASE=" + base + "\n",
		"django/.env":    "SECRET_KEY='" + django + "'\n",
		"symfony/.env":   "APP_SECRET=" + symfony + "\n",
		".env.example":   "APP_KEY=\nAPP_KEY=base64:" + base64.StdEncoding.EncodeToString(rnd(32, 7)) + "\n",
		"config/app.php": "<?php\nreturn ['key' => env('APP_KEY'), 'cipher' => 'AES-256-CBC'];\n",
	}
	for rel, c := range files {
		p := filepath.Join(root, rel)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fs, err := Dir(root)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		".env APP_KEY=" + appKey,
		"api/.env APP_KEY=" + quoted,
		"django/.env SECRET_KEY=" + django,
		"rails/.env RAILS_MASTER_KEY=" + master,
		"rails/.env SECRET_KEY_BASE=" + base,
		"symfony/.env APP_SECRET=" + symfony,
	}
	if got := found(fs); !slices.Equal(got, want) {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// A comment behind a value is no part of it, whatever reads the value then:
// of the data source name of Go's MySQL driver only the password is a secret,
// and an address has an address for a stand-in.
func TestCommentBehindDSNAndAddress(t *testing.T) {
	pw, addr := testkit.Entropy(14, 77), "jane.doe@acme-tools.io"
	for _, tc := range []struct{ line, secret, key string }{ // key: what the secret is declared under, if it is
		{`DB_DSN="app:` + pw + `@tcp(db:3306)/app" # local`, pw, "DB_DSN (password)"},
		{`AUTH_DSN=app:` + pw + `@tcp(db:3306)/app # local`, pw, "AUTH_DSN (password)"},
		{`AUTH_REDIS_URL=redis://default:` + pw + `@cache:6379/0 # local`, pw, "AUTH_REDIS_URL (password)"},
		{`MAIL_FROM_ADDRESS="` + addr + `"  # sender`, addr, ""},
		{`SMTP_AUTH_USER=` + addr + ` # login`, addr, "SMTP_AUTH_USER"},
		// A default credential, and a password's place in a template.
		{`DATABASE_DSN=root:root@tcp(localhost:3306)/app # local`, "", ""},
		{`AUTH_REDIS_URL=redis://bors:bors@cache:6379/0 # local`, "", ""},
		{`AUTH_REDIS_URL=redis://default:{password}@cache:6379/0 # local`, "", ""},
	} {
		st, err := store.Open(filepath.Join(t.TempDir(), "store.bin"), make([]byte, 32), "x")
		if err != nil {
			t.Fatal(err)
		}
		res, err := detect.New(st, detect.Config{}).Redact(tc.line+"\n", detect.ProfileSecretHeavy, store.Origin{Source: store.SourceFile})
		if err != nil {
			t.Fatal(err)
		}
		want := tc.line + "\n"
		if ms := standin.FindAll(st, res.Text); tc.secret != "" && len(ms) == 1 {
			shown := res.Text[ms[0].Start:ms[0].End]
			want = strings.Replace(want, tc.secret, shown, 1)
			if tc.secret == addr && !standin.EmailForm(shown) {
				t.Errorf("%s: the address reads %q", tc.line, shown)
			}
		}
		if res.Text != want || tc.secret != "" && strings.Contains(res.Text, tc.secret) {
			t.Errorf("%s\nreads %s", tc.line, res.Text)
		}
		var declared []Finding
		if tc.key != "" {
			declared = []Finding{{Source: "x", Key: tc.key, Value: tc.secret}}
		}
		if got := dotenv("x", tc.line); !slices.Equal(got, declared) {
			t.Errorf("%s\ndeclares %v, want %v", tc.line, got, declared)
		}
	}
}

// A setting under a name that only has a secret's word in it, and a default
// credential, are declared no more: as declared values "http", "tozo" and
// 1800 were markers in every file of the project. The lines are those of
// the projects named beside them.
func TestSettingsAreNotDeclared(t *testing.T) {
	for _, text := range []string{
		// authelia/authelia; outline/outline.
		"X_AUTHELIA_HEALTHCHECK_SCHEME=http\nX_AUTHELIA_HEALTHCHECK_HOST=localhost\nX_AUTHELIA_HEALTHCHECK_PORT=9091\n",
		"OIDC_AUTH_URI=http://localhost/authorize\nOIDC_TOKEN_URI=http://localhost/token\n",
		// shadcn-ui/taxonomy, composer/packagist; laravelio/laravel.io,
		// firefly-iii/firefly-iii.
		"NEXTAUTH_URL=http://localhost:3000\nWEBAUTHN_ORIGIN=https://packagist.wip\nWEBAUTHN_RP_ID=packagist.wip\n",
		"AUTH_PASSWORD_RESET_TOKEN_TABLE=password_resets\nAUTHENTICATION_GUARD_HEADER=REMOTE_USER\n",
		// insistence/RuoYi-Vue3-FastAPI.
		"OIDC_REFRESH_TOKEN_IDLE_SECONDS = 604800\nOIDC_MAX_ACCESS_TOKEN_TTL_SECONDS = 1800\nTRANSPORT_CRYPTO_RSA_KEY_SIZE = 4096\n",
		// Stirling-Tools/Stirling-PDF, dani-garcia/vaultwarden, huginn/huginn.
		"STIRLING_FAST_MODEL_MAX_TOKENS=2048\nPASSWORD_ITERATIONS=6000\nRESET_PASSWORD_WITHIN=6.hours\n",
		// adocasts/adocasts; authelia/authelia; miroslavpejic85/mirotalk.
		"GCS_KEY=file://./gcs_key.json\nTLS_PRIVATE_KEY=/etc/ssl/private/tls.key\n",
		"API_KEY= # the key of the search service\nVITE_RESET_PASSWORD={{ .ResetPassword | html }}\n",
		"AUTHOR_LABEL=Author # Author label\nAUTHOR_NAME=Jane Doe # Author name\n",
		// A default credential: the user's own name, or the service's
		// (pgjones/tozo, rust-lang/bors, dani-garcia/vaultwarden).
		"TOZO_QUART_DB_DATABASE_URL=\"postgresql://tozo:tozo@0.0.0.0:5432/tozo\"\n",
		"DATABASE_URL=postgres://bors:bors@localhost:5432/bors\n",
		"export MARIADB_USER=warden\nexport MARIADB_PASSWORD=warden\nPOSTGRES_PASSWORD=postgres\n",
	} {
		if fs := dotenv(".env", text); len(fs) != 0 {
			t.Errorf("%s\ndeclared %q", text, found(fs))
		}
	}
	// A secret in the same places is declared, without the comment.
	key, hexKey := testkit.Entropy(20, 61), fmt.Sprintf("%x", testkit.Entropy(10, 62))
	for text, want := range map[string]string{
		"OIDC_AUTH_URI=http://app:sunshine@localhost/authorize\n":                     "OIDC_AUTH_URI (password)=sunshine",
		"NEXTAUTH_URL=http://localhost:3000/hook/" + key + "\n":                       "NEXTAUTH_URL=" + key,
		"AUTH_PASSWORD_RESET_TOKEN=password_resets\n":                                 "AUTH_PASSWORD_RESET_TOKEN=password_resets",
		"AUTH_ADMIN=sunshine\n":                                                       "AUTH_ADMIN=sunshine",
		"AUTH_REFRESH=604800\n":                                                       "AUTH_REFRESH=604800", // may be a PIN: see TestSettingsInCode
		"REFRESH_TOKEN=604800\n":                                                      "REFRESH_TOKEN=604800",
		"AUTH_TOKENS=48291376051\n":                                                   "AUTH_TOKENS=48291376051",
		"DB_PASSWORD=/etc/ssl/tls.key\n":                                              "DB_PASSWORD=/etc/ssl/tls.key",
		"DB_PASSWORD={{" + key + "\n":                                                 "DB_PASSWORD={{" + key, // no template
		"API_KEY=" + key + " # the key of the search service\n":                       "API_KEY=" + key,
		"DATABASE_URL=postgres://bors:sunshine@localhost:5432/bors\n":                 "DATABASE_URL (password)=sunshine",
		"DATABASE_URL=postgres://" + hexKey + ":" + hexKey + "@localhost/bors\n":      "DATABASE_URL (password)=" + hexKey,
		"# local\n  export MARIADB_USER=warden\n  export MARIADB_PASSWORD=sunshine\n": "MARIADB_PASSWORD=sunshine",
		"MARIADB_USER=warden\nREDIS_PASSWORD=warden\n":                                "REDIS_PASSWORD=warden",
	} {
		if got := found(dotenv(".env", text)); !slices.Equal(got, []string{".env " + want}) {
			t.Errorf("%s\ndeclared %q, want %q", text, got, want)
		}
	}
}

// What a setting's value is in .env it is in the code: a marker, or not. A
// number of six digits or more is one in both (D-64), unless its name ends in
// what it counts.
func TestSettingsInCode(t *testing.T) {
	for _, tc := range []struct {
		env, code string
		gap       testkit.Gap
	}{
		{"RESET_PASSWORD_WITHIN=6.hours\n", "  config.reset_password_within = Utils.parse_duration(ENV['RESET_PASSWORD_WITHIN']).presence || 6.hours\n", testkit.Works}, // huginn/huginn config/initializers/devise.rb
		{"AUTHENTICATION_GUARD_HEADER=REMOTE_USER\n", "'guard_header' => env_default_when_empty(env('AUTHENTICATION_GUARD_HEADER'), 'REMOTE_USER'),\n", testkit.Works},  // firefly-iii/firefly-iii config/auth.php
		{"OIDC_REFRESH_TOKEN_IDLE_SECONDS = 604800\n", "oidc_refresh_token_idle_seconds: int = Field(default=604800,\n", testkit.Works},                                 // insistence/RuoYi-Vue3-FastAPI config/env.py
	} {
		got := codeAfter(t, tc.env, tc.code)
		testkit.Check(t, tc.gap, got == tc.code, "%q after %q became %q", tc.code, tc.env, got)
	}
	for _, env := range []string{"AUTH_PIN=482913\n", "RESET_PASSWORD=482913\n", "AUTH_ADMIN=482913\n"} {
		if got := codeAfter(t, env, "assert login(482913)\n"); strings.Contains(got, "482913") {
			t.Errorf("the secret of %q is readable in the code: %q", env, got)
		}
	}
}

// codeAfter returns what the agent sees of code in a project with the .env
// env, whose secrets are declared when the session starts.
func codeAfter(t *testing.T, env, code string) string {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "s"), []byte(strings.Repeat("k", 32)), "c")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range dotenv(".env", env) {
		if _, err := st.Register(f.Value, marker.Declared, store.Origin{Source: store.SourceFile, Ref: f.Source}); err != nil {
			t.Fatal(err)
		}
	}
	res, err := detect.New(st, detect.Config{}).Redact(code, detect.ProfileDefault, store.Origin{Source: store.SourceFile})
	if err != nil {
		t.Fatal(err)
	}
	return res.Text
}

// The letters that a program draws passwords from are none (DjangoGirls/djangogirls). In
// the sandbox it drew them from a marker.
func TestLettersOfPasswords(t *testing.T) {
	const letters = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	for v, found := range map[string]bool{letters: false, "kHq7ZvR2mWx9LpT4sNc8JbY3": true} {
		if got := value(".env", "PASSWORD_CHARACTERS", v); (len(got) > 0) != found {
			t.Errorf("PASSWORD_CHARACTERS=%s: %v", v, got)
		}
	}
	if len(value(".env", "ADMIN_PASSWORD", letters)) == 0 {
		t.Error("a password in the order of the letters isn't found")
	}
}
