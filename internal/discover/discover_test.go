package discover

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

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
	}
	if got := found(fs); !slices.Equal(got, want) {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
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
