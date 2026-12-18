package detect

import (
	"strings"
	"testing"

	"redactproxy/internal/store"
)

// False positives that stopped real projects (docs/live-projects.md). The
// snippets are the projects' own lines.

// A Rails version has four parts. In a Gemfile and its lockfile it is a
// version, and Bundler must read it.
func TestGemVersionIsNoAddress(t *testing.T) {
	e, _ := newEngine(t, Config{})
	for _, text := range []string{
		"gem \"rails\", \"8.1.4.1\"\n",
		"gem 'rails', '~> 8.1.4.1'\n",
		"  gem \"parser\", \">= 3.3.0.2\", require: false\n",
		"  spec.add_dependency \"rails\", \">= 6.1.4.1\"\n",
		"GEM\n  remote: https://rubygems.org/\n  specs:\n    actioncable (8.1.4.1)\n      actionpack (= 8.1.4.1)\n      activesupport (= 8.1.4.1)\n",
		"    autoprefixer-rails (10.4.21.0)\n      execjs (~> 2)\n",
		"      language_server-protocol (~> 3.17.0.2)\n      parser (>= 3.3.0.2)\n",
		"      rubocop-ast (>= 1.45.1.0, < 2.0)\n",
		"DEPENDENCIES\n  rails (= 8.1.4.1)\n",
		"CHECKSUMS\n  rails (8.1.4.1) sha256=365c3a0ad2713bd6e60628e5e826622d4ca8dee60b5a7e560e9b20844e9650bc\n",
		"            actionpack (= 6.1.4.1)\n            activesupport (= 6.1.4.1)\n",
		"rails ~> 8.1.4.1", "rails >= 8.1.4.1", "rails == 8.1.4.1", "rails != 8.1.4.1",
		// What Bundler prints, and the file it fetches.
		"Fetching rails 8.1.4.1\nInstalling rails 8.1.4.1\nUsing actionpack 8.1.4.1\n",
		"https://rubygems.org/gems/rails-8.1.4.1.gem",
		"Installing nokogiri 1.18.9.1 with native extensions\n",
		"=> Rails 8.1.4.1 application starting in development\n",
		"/usr/local/bundle/gems/railties-8.1.4.1/lib/rails/engine.rb:535:in 'call'\n",
		"/usr/local/bundle/specifications/rails-8.1.4.1.gemspec\n",
		// The longest versions of the measured lockfiles have six digits.
		"Installing autoprefixer-rails 10.4.21.0\n",
		"    libv8-node (24.12.0.1)\n",
		"Rails 6.1.7.10\n",
	} {
		for _, p := range []Profile{ProfileDefault, ProfileSecretHeavy} {
			if fs := e.Scan(text, p); len(fs) != 0 {
				t.Errorf("%q (%s): %s", text, p, describe(fs))
			}
		}
	}
}

// An address in configuration stays one, whatever stands around it.
func TestAddressInConfigStaysAnAddress(t *testing.T) {
	e, _ := newEngine(t, Config{})
	for _, c := range []struct{ text, ip string }{
		{"host: 10.20.30.40\n", "10.20.30.40"},
		{"DB_HOST=10.20.30.40\n", "10.20.30.40"},
		{"IP = 10.20.30.40\n", "10.20.30.40"},
		{"ip = \"8.1.4.1\"\n", "8.1.4.1"},
		{"10.20.30.40 db.example.com db\n", "10.20.30.40"},
		{"url = \"postgres://10.20.30.40:5432/app\"\n", "10.20.30.40"},
		{"Server=10.20.30.40;Database=app;\n", "10.20.30.40"},
		{"PING db (10.20.30.40) 56(84) bytes of data.\n", "10.20.30.40"},
		{"  gateway (10.20.30.40) at 0:1b:21:aa:bb:cc on en0\n", "10.20.30.40"},
		{"  db.example.com (10.20.30.40)\n", "10.20.30.40"},
		{"    server 10.20.30.40;\n", "10.20.30.40"},
		{"hosts: [\"10.20.30.40\", \"10.20.30.41\"]\n", "10.20.30.40"},
		{"connect(\"db\", \"10.20.30.40\")\n", "10.20.30.40"},
		{"if n > 10.20.30.40\n", "10.20.30.40"},
		{"Installing on 10.20.30.40\n", "10.20.30.40"},
		{"Using proxy 10.20.30.40\n", "10.20.30.40"},
		{"Fetching from 10.20.30.40\n", "10.20.30.40"},
		{"Installing nginx 10.20.30.40:8080\n", "10.20.30.40"},
		{"deploy: Installing agent 10.20.30.40\n", "10.20.30.40"},
		{"cache/app-10.20.30.40.gemfile\n", "10.20.30.40"},
		// Where only the line's shape says "version", a number with a part
		// of three digits, or more than six digits in all, is an address.
		{"Installing redis 192.168.1.10\n", "192.168.1.10"},
		{"Using postgres 172.17.0.2\n", "172.17.0.2"},
		{"Fetching mirror 10.0.0.100\n", "10.0.0.100"},
		{"Using cache 10.20.30.40\n", "10.20.30.40"},
		{"nodes:\n    db (192.168.1.10)\n    cache (10.0.0.100)\n", "192.168.1.10"},
		{"nodes:\n    db (192.168.1.10)\n    cache (10.0.0.100)\n", "10.0.0.100"},
		{"    replica (10.20.30.40)\n", "10.20.30.40"},
		{"proxy_pass to Rails 172.16.254.3\n", "172.16.254.3"},
		{"scp backup-10.20.30.40.tar.gz ops@bastion:\n", "10.20.30.40"},
	} {
		found := false
		for _, f := range e.Scan(c.text, ProfileDefault) {
			found = found || f.Rule == "ipv4" && f.Value == c.ip
		}
		if !found {
			t.Errorf("%q: %s is not found", c.text, c.ip)
		}
	}
}

// Laravel's and Django's own .env lines: settings, no secrets. The
// application reads them, so they stay as they are.
func TestEnvSettingsAreNoSecrets(t *testing.T) {
	e, _ := newEngine(t, Config{})
	text := strings.Join([]string{
		"APP_ENV=local", "LOG_CHANNEL=stack", "LOG_LEVEL=debug", "DB_CONNECTION=sqlite",
		"BROADCAST_DRIVER=log", "CACHE_DRIVER=file", "FILESYSTEM_DRIVER=local", "QUEUE_CONNECTION=sync",
		"SESSION_DRIVER=file", "SESSION_LIFETIME=120", "MAIL_HOST=mailhog", "AWS_DEFAULT_REGION=us-east-1",
		"SQL_ENGINE=django.db.backends.postgresql", "SQL_HOST=db", "SQL_DATABASE=hello_django_dev",
		"SESSION_ENGINE=django.contrib.sessions.backends.cache", "AUTH_USER_MODEL_NAME=accounts",
	}, "\n") + "\n"
	if fs := e.Scan(text, ProfileSecretHeavy); len(fs) != 0 {
		t.Errorf("found %s", describe(fs))
	}
	// A host's name is a host, not a token: the sandbox can connect to
	// its stand-in.
	fs := e.Scan("SQL_HOST=db.rplive.internal\n", ProfileSecretHeavy)
	if len(fs) != 1 || fs[0].Rule != "internal-hostname" {
		t.Errorf("SQL_HOST: %s", describe(fs))
	}
}

// What a secret's key holds in a secret file is hidden as before, and a
// random value under any key.
func TestEnvSecretsStayHidden(t *testing.T) {
	e, _ := newEngine(t, Config{})
	for _, c := range []struct{ line, value string }{
		{"DB_PASSWORD=sunshine", "sunshine"},
		{"JWT_SECRET=YR2GbnNRmORcPhNvgaYWqxdP8FuUL8lNBdHDcCbYpnYYj0lNMP9DfjWDFYH4o24F", "YR2GbnNRmORcPhNvgaYWqxdP8FuUL8lNBdHDcCbYpnYYj0lNMP9DfjWDFYH4o24F"},
		{"APP_KEY=base64:rNT34mzgSxSv5YD9xGiz/JZNKlBDLypPnPKSKlgAhPU=", "base64:rNT34mzgSxSv5YD9xGiz/JZNKlBDLypPnPKSKlgAhPU="},
		{"API_TOKEN=q8Zr2LwX9bTn", "q8Zr2LwX9bTn"},
		{"SIGNING_SALT=k3jd8sla", "k3jd8sla"},
		{"SESSION_DRIVER=q8Zr2LwX9bTn4vKp7mHs", "q8Zr2LwX9bTn4vKp7mHs"},
		{"SQL_HOST=q8Zr2LwX9bTn4vKp7mHs", "q8Zr2LwX9bTn4vKp7mHs"},
		{"DATABASE_URL=postgres://app:q8Zr2LwX9bTn@db.example.com/app", "q8Zr2LwX9bTn"},
		{"SENTRY_DSN=https://4f1c2a9be07d4c6c8a3e5b7d9f012345@o1.ingest.sentry.io/5", "4f1c2a9be07d4c6c8a3e5b7d9f012345"},
	} {
		found := false
		for _, f := range e.Scan(c.line+"\n", ProfileSecretHeavy) {
			found = found || f.Value == c.value
		}
		if !found {
			t.Errorf("%s: not found: %s", c.line, describe(e.Scan(c.line+"\n", ProfileSecretHeavy)))
		}
	}
}

// A plain word under a key that only reads like a secret's
// (COOKIE_SAMESITE=strict) is hidden where it stands and matched nowhere
// else: "strict" is in every script. In paranoid mode it is a known value.
func TestEnvPlainWordIsNoKnownValue(t *testing.T) {
	const line, elsewhere = "COOKIE_SAMESITE=strict\n", "'use strict';"
	e, st := newEngine(t, Config{})
	res, err := e.Redact(line, ProfileSecretHeavy, store.Origin{Source: store.SourceFile})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.Text, "strict") {
		t.Errorf("in clear where it was found: %q", res.Text)
	}
	if !unmatched(t, st, "strict") || everyPath(t, e, elsewhere) {
		t.Errorf("strict is matched in %q", elsewhere)
	}
	// A secret's key makes a plain word a known value, as before.
	if _, err := e.Redact("DB_PASSWORD=sunshine\n", ProfileSecretHeavy, store.Origin{Source: store.SourceFile}); err != nil {
		t.Fatal(err)
	}
	if unmatched(t, st, "sunshine") {
		t.Error("sunshine under DB_PASSWORD is registered unmatched")
	}

	e, st = newEngine(t, paranoid)
	if _, err := e.Redact(line, ProfileSecretHeavy, store.Origin{Source: store.SourceFile}); err != nil {
		t.Fatal(err)
	}
	if unmatched(t, st, "strict") || !everyPath(t, e, elsewhere) {
		t.Errorf("paranoid: strict is not matched in %q", elsewhere)
	}
}

// A package's name is no secret's key (composer.json, composer.lock), and
// neither is a class's name a token.
func TestPackageNameIsNoSecretKey(t *testing.T) {
	e, _ := newEngine(t, Config{})
	for _, text := range []string{
		`{"replace": {"illuminate/auth": "self.version", "illuminate/broadcasting": "self.version"}}`,
		`{"require": {"tymon/jwt-auth": "^1.0", "@nestjs/passport-auth": "workspace:^10.0.0"}}`,
		`{"aliases": {"JWTAuth": "Tymon\\JWTAuth\\Facades\\JWTAuth", "JWTFactory": "Tymon\\JWTAuth\\Facades\\JWTFactory"}}`,
	} {
		res, err := e.Redact(text, ProfileDefault, store.Origin{Source: store.SourceFile})
		if err != nil {
			t.Fatal(err)
		}
		if res.Text != text {
			t.Errorf("%s\nbecame %s", text, res.Text)
		}
	}
	// The same lines as text, as a scan of the file reads them, and
	// Laravel's own classes (app/Http/Kernel.php, config/app.php).
	for _, text := range []string{
		"                \"illuminate/auth\": \"self.version\",\n",
		"                        \"JWTAuth\": \"Tymon\\\\JWTAuth\\\\Facades\\\\JWTAuth\",\n",
		"        'auth' => \\App\\Http\\Middleware\\Authenticate::class,\n",
		"        'password.confirm' => \\Illuminate\\Auth\\Middleware\\RequirePassword::class,\n",
		"        'Auth' => Illuminate\\Support\\Facades\\Auth::class,\n",
		// CodeTriage's lib/tasks/schedule.rake: a Ruby symbol.
		"  task check_user_auth: :environment do\n",
		"  validates :password, presence: true, confirmation: true\n  has_secure_password validations: false\n  attr_accessor :reset_token\n  before_save refresh_token: :always\n",
	} {
		if fs := e.Scan(text, ProfileDefault); len(fs) != 0 {
			t.Errorf("%q: %s", text, describe(fs))
		}
	}
	// A secret under the same key is one, and one at the end of a URL's path.
	if fs := e.Scan("https://example.com/reset-password=5e113c71a4c210aff04b3fa66f1b1299", ProfileDefault); len(fs) != 1 {
		t.Errorf("a token in a URL's path: %s", describe(fs))
	}
	const token = "q8Zr2LwX9bTn4vKp7mHs"
	res, err := e.Redact(`{"auth": "`+token+`"}`, ProfileDefault, store.Origin{Source: store.SourceFile})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.Text, token) {
		t.Errorf("in clear: %s", res.Text)
	}
}

// spring-petclinic's user.sql: the password is the application's name. It
// is hidden there, and the name stays a name everywhere else.
func TestSQLPasswordWordIsNoKnownValue(t *testing.T) {
	const line = "CREATE USER IF NOT EXISTS 'petclinic'@'%' IDENTIFIED BY 'petclinic';\n"
	const elsewhere = "spring.datasource.url=jdbc:mysql://localhost/petclinic"
	e, st := newEngine(t, Config{})
	res, err := e.Redact(line, ProfileDefault, store.Origin{Source: store.SourceFile})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(res.Text, "CREATE USER IF NOT EXISTS 'petclinic'@'%' IDENTIFIED BY '__redacted_") {
		t.Errorf("became %q", res.Text)
	}
	if !unmatched(t, st, "petclinic") || everyPath(t, e, elsewhere) {
		t.Errorf("petclinic is matched in %q", elsewhere)
	}
	// One digit makes it a password like any other.
	if _, err := e.Redact("ALTER USER app IDENTIFIED BY 'petclinic7';\n", ProfileDefault, store.Origin{Source: store.SourceFile}); err != nil {
		t.Fatal(err)
	}
	if unmatched(t, st, "petclinic7") {
		t.Error("petclinic7 is registered unmatched")
	}

	e, st = newEngine(t, paranoid)
	if _, err := e.Redact(line, ProfileDefault, store.Origin{Source: store.SourceFile}); err != nil {
		t.Fatal(err)
	}
	if unmatched(t, st, "petclinic") || !everyPath(t, e, elsewhere) {
		t.Errorf("paranoid: petclinic is not matched in %q", elsewhere)
	}
}

// node-express-boilerplate's auth.service.js: a keyword is no password.
func TestAsyncIsNoPassword(t *testing.T) {
	e, _ := newEngine(t, Config{})
	for _, text := range []string{
		"const resetPassword = async (resetPasswordToken, newPassword) => {\n",
		"const loginUserWithEmailAndPassword = async (email, password) => {\n",
		"const refreshAuth = async (refreshToken) => {\n",
	} {
		if fs := e.Scan(text, ProfileDefault); len(fs) != 0 {
			t.Errorf("%q: %s", text, describe(fs))
		}
	}
}
