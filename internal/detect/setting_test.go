package detect

import (
	"encoding/base32"
	"encoding/base64"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// redactEnv redacts line as a line of a secret file.
func redactEnv(t *testing.T, line string) string {
	t.Helper()
	eng, _ := newEngine(t, Config{})
	res, err := eng.Redact(line+"\n", ProfileSecretHeavy, store.Origin{Source: store.SourceFile})
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSuffix(res.Text, "\n")
}

// redactNamed is what the sandbox gets of text, the user's file name.
func redactNamed(t *testing.T, name, text string) string {
	t.Helper()
	eng, _ := newEngine(t, Config{})
	p := ProfileDefault
	if strings.HasPrefix(name, ".env") {
		p = ProfileSecretHeavy
	}
	res, err := eng.RedactFile(name, text, p, store.Origin{Source: store.SourceFile, InFile: true})
	if err != nil {
		t.Fatal(err)
	}
	return res.Text
}

// Settings of real projects' env files that only looked like secrets: by
// their name (REFRESH_TOKEN_IDLE_SECONDS), or because a path, a host or a
// class's name of 16 characters has a random value's entropy. Each was a
// marker, and the application did not start. The project is behind the
// line; one without is what else has such a form.
var plainSettings = []string{
	// URLs without credentials, or with a default one.
	`NEXTAUTH_URL=http://localhost:3000`,                                               // shadcn-ui/taxonomy
	`OIDC_AUTH_URI=http://localhost/authorize`,                                         // outline/outline
	`AUTH_LOGIN_URL=http://localhost:3000/login`,                                       // dhax/go-base
	`WEBHOOK_URL=http://localhost:8888/webhook-endpoint`,                               // miroslavpejic85/mirotalk
	`SPRING_DATASOURCE_URL=jdbc:postgresql://localhost:5432/jhipsterSampleApplication`, // jhipster/jhipster-sample-app
	`DATABASE_URL="sqlite:///%kernel.project_dir%/data/database.sqlite"`,               // symfony/demo
	`DATABASE_URL="file:./data.db?connection_limit=1"`,                                 // epicweb-dev/epic-stack
	`STUN_SERVER_URL=stun:stun.l.google.com:19302`,                                     // miroslavpejic85/mirotalk
	`TURN_SERVER_URL=turn:a.relay.metered.ca:443`,                                      // miroslavpejic85/mirotalk
	`SENTRY_DSN=https://password@host/project`,                                         // koldakov/futuramaapi
	`MAILER_DSN=null://null`,                                                           // composer/packagist
	`SSO_AUTHORITY=http://${KC_HTTP_HOST}:${KC_HTTP_PORT}/realms/${TEST_REALM}`,        // dani-garcia/vaultwarden
	`ALLOWED_CORS_ORIGINS=["http://localhost:3006","http://localhost:8000"]`,           // litestar-org/litestar-fullstack
	`DATABASE_URL="mysql://root:root@localhost:3306/taxonomy?schema=public"`,           // shadcn-ui/taxonomy
	`TOZO_QUART_DB_DATABASE_URL="postgresql://tozo:tozo@0.0.0.0:5432/tozo"`,            // pgjones/tozo
	`NATS_URL=nats://guest:guest@localhost:4222/`,                                      // evrone/go-clean-template
	`VITE_RESET_PASSWORD_CUSTOM_URL={{ .ResetPasswordCustomURL | html }}`,              // authelia/authelia
	`CORS_ORIGINS=http://localhost:3000,http://localhost:8080,https://localhost`,
	`KEYCLOAK_AUTH_URL=${KEYCLOAK_URL}/realms/${REALM}`,
	// Hosts and ports.
	`REDIS_HOST=redis.example.org:6379`,                                 // Massad/gin-boilerplate, with a longer host
	`X_AUTHELIA_HEALTHCHECK_HOST=localhost`,                             // authelia/authelia
	`WEBAUTHN_RP_ID=packagist.wip`,                                      // composer/packagist
	`TRUSTED_HOSTS=^(localhost|php)$`,                                   // api-platform/demo
	`TRUSTED_HOSTS=^example\.com|localhost$`,                            // symfony/demo
	`CORS_ALLOW_ORIGIN='^https?://(localhost|127\.0\.0\.1)(:[0-9]+)?$'`, // api-platform/demo
	`container_registry  = "ghcr.io/fullstackhero"`,                     // fullstackhero/dotnet-starter-kit
	`AUTH_REDIS_ADDR=localhost:6379`,
	`SESSION_LISTEN=0.0.0.0:8080`,
	`AUTH_TRUSTED_PROXIES=127.0.0.0/8,::1/128`,
	`OAUTH_IMAGE=registry.example.org/oauth2-proxy/oauth2-proxy`,
	// Paths.
	`TOZO_QUART_DB_DATA_PATH="migrations/data.py"`,                               // pgjones/tozo
	`IP_GEOLOCATION_DB=test/priv/GeoLite2-City-Test.mmdb`,                        // plausible/analytics
	`ED25519_PRIVATE_KEY_HEX_FILE=/etc/anubis/lobsters.key`,                      // lobsters/lobsters
	`DB_DATABASE=/var/www/html/storage/database.sqlite`,                          // monicahq/monica
	`GCS_KEY=file://./gcs_key.json`,                                              // adocasts/adocasts
	`OPENID_CALLBACK_URL=/oauth/openid/callback`,                                 // danny-avila/LibreChat
	`PLUGIN_ARTIFACT_STORE = 'vf_admin/plugin_artifacts'`,                        // insistence/RuoYi-Vue3-FastAPI
	`ROCKET_TLS={certs="/data/ssl/localhost.crt",key="/data/ssl/localhost.key"}`, // dani-garcia/vaultwarden
	`JAVA_HOME=/usr/lib/jvm/java-17-openjdk-amd64`,
	`SSH_AUTH_SOCK=/run/user/1000/keyring/ssh`,
	`TLS_PRIVATE_KEY=/etc/ssl/private/tls.key`,
	`AUTH_LOG_DIR=C:\Users\app\logs`,
	// Numbers, durations and switches.
	`OIDC_KEY_ROTATION_OVERLAP_SECONDS = 86400`,      // insistence/RuoYi-Vue3-FastAPI
	`TRANSPORT_CRYPTO_RSA_KEY_SIZE = 4096`,           // insistence/RuoYi-Vue3-FastAPI
	`REFRESH_TOKEN_EXPIRY=(1000 * 60 * 60 * 24) * 7`, // danny-avila/LibreChat
	`RESET_PASSWORD_WITHIN=6.hours`,                  // huginn/huginn
	`COOKIE_EXPIRATION_TIME=720h`,                    // lobsters/lobsters
	`PASSWORD_ITERATIONS=6000`,                       // dani-garcia/vaultwarden
	`STIRLING_FAST_MODEL_MAX_TOKENS=2048`,            // Stirling-Tools/Stirling-PDF
	`export TEST_KEYWORD=12345`,                      // sharkdp/bat
	`X_AUTHELIA_HEALTHCHECK_PORT=9091`,               // authelia/authelia
	`OIDC_LEGACY_AUTH_ISOLATION_ENABLED = true`,      // insistence/RuoYi-Vue3-FastAPI
	`JWT_EXPIRES_IN=1h30m`,
	`AUTH_SECURE=disabled`,
	// What the name says they are: an algorithm, a mode, a table, a class.
	`OIDC_ID_TOKEN_SIGNING_ALG=RS256`,  // miroslavpejic85/mirotalk
	`OIDC_SIGNING_KEY_SOURCE = 'file'`, // insistence/RuoYi-Vue3-FastAPI
	`PLUGIN_DEPENDENCY_POLICY_MODE = 'dev=explicit,test=plan_only,stage=locked,prod=plan_only'`, // insistence/RuoYi-Vue3-FastAPI
	`LOG_MASK_FIELDS = 'password,old_password,new_password,api_key,token,access_token'`,         // insistence/RuoYi-Vue3-FastAPI
	`AUTH_PASSWORD_RESET_TOKEN_TABLE=password_resets`,                                           // laravelio/laravel.io
	`AUTHENTICATION_GUARD_HEADER=REMOTE_USER`,                                                   // firefly-iii/firefly-iii
	`ADLDAP_AUTH_FIELD=distinguishedname`,                                                       // firefly-iii/firefly-iii
	`X_AUTHELIA_HEALTHCHECK_SCHEME=http`,                                                        // authelia/authelia
	`CORS_ALLOWED_HEADERS="Accept,Authorization,Content-Type,X-CSRF-Token"`,                     // learning-cloud-native-go/myapp
	`LOG_LEVEL=info,oidcwarden::sso=debug`,                                                      // dani-garcia/vaultwarden
	`MAILER_ADAPTER=Bamboo.LocalAdapter`,                                                        // plausible/analytics
	`STIRLING_FAST_MODEL=anthropic:claude-haiku-5-5`,                                            // Stirling-Tools/Stirling-PDF
	`redis_node_type                  = "cache.t4g.medium"`,                                     // fullstackhero/dotnet-starter-kit
	`DB_TARGET_SESSION_ATTRS=read-write`,                                                        // healthchecks/healthchecks
	`OPENID_GRAPH_SCOPES=User.Read,People.Read,GroupMember.Read.All`,                            // danny-avila/LibreChat
	`TOZO_QUART_AUTH_COOKIE_SAMESITE="Strict"`,                                                  // pgjones/tozo
	`REFRESH_TOKEN_COOKIE_SAME_SITE=strict`,
	`SessionSameSite=strict`,
	`DATABASE_AUTHENTICATOR=graphile_starter_authenticator`,    // graphile/starter
	`GITHUB_CLIENT_ID="MOCK_GITHUB_CLIENT_ID"`,                 // epicweb-dev/epic-stack
	`OAUTH2_GITHUB_CLIENT_ID='test'`,                           // fastapi-practices/fastapi_best_architecture
	`AUTHENTICATION_GUARD=remote_user_guard`,                   // firefly-iii/firefly-iii, with web
	`OPENID_REQUIRED_ROLE_TOKEN_KIND=access`,                   // danny-avila/LibreChat
	`CMD_OAUTH2_USER_PROFILE_USERNAME_ATTR=preferred_username`, // authelia/authelia
	`AUTH_SSO_PROVIDERS=authelia`,                              // authelia/authelia
	`GF_AUTH_ANONYMOUS_ORG_ROLE=Viewer`,
	`AIRFLOW__API__AUTH_BACKENDS='airflow.api.auth.backend.basic_auth,airflow.api.auth.backend.session'`,
	`MONGO_AUTH_MECHANISM=SCRAM-SHA-256`,
	`KAFKA_CFG_SASL_ENABLED_MECHANISMS=PLAIN,SCRAM-SHA-256`,
	`SMTP_AUTHTYPE=LOGIN`,
	`SESSION_SERIALIZATION=json`,
	`SESSION_SAVE_HANDLER=files`,
	`OAUTH2_PROXY_PROMPT=login`,
	`WEBHOOK_EVENTS=push,pull_request`,
	`APP_SWITCHER_APPS=sfu,p2p,c2c,bro,cme,cloud # Apps to show, in order`, // miroslavpejic85/mirotalk
	// An algorithm whose name is no word.
	`PASSWORD_HASH_ALGORITHM=argon2id`,
	`KEY_CURVE=secp256k1`,
	`AUTH_TLS_VERSION=TLSv1.2`,
	// One of a few words, where the name may be a secret's.
	`SMTP_AUTHENTICATION=plain`, // huginn/huginn
	`SMTP_AUTH=LOGIN`,
	`SMTP_AUTH=cram_md5`,
	`KAFKA_SSL_CLIENT_AUTH=requested`,
	`TLS_CLIENT_AUTH=require_and_verify`,
	`SMTP_AUTH="plain login"`,
	`SESSION_SECURE_COOKIE=auto`,
	`JWT_TOKEN_LOCATION=headers,cookies`,
	`SESSION_STORAGE=redis`,
	// The name of a user or of a database, under a name that says so.
	`SPRING_DATASOURCE_USERNAME=jhipsterSampleApplication`, // jhipster/jhipster-sample-app
	`FERRETDB_PG_USER=REPLACE_ME_ferretdb_user`,            // danny-avila/LibreChat
	`POSTGRES_DB=jhipsterSampleApplication`,
	// A comment behind a value is no part of it.
	`HOST_USER_AUTH=false # true or false`,                                       // miroslavpejic85/mirotalk
	`WHISPER_BASE_PATH=https://api.openai.com/v1/ # OpenAI-compatible base path`, // miroslavpejic85/mirotalk
	`CHAT_TRANSLATION_APIKEY= # API key (default: CHATGPT_APIKEY)`,               // miroslavpejic85/mirotalk
	"SECRET_KEY_BASE= # Generate secret with `mix phx.gen.secret`",               // mirego/elixir-boilerplate
	`NEXTAUTH_URL="http://localhost:3000" # without the slash`,
}

func TestSettingsStayReadable(t *testing.T) {
	for _, line := range plainSettings {
		if got := redactEnv(t, line); got != line {
			t.Errorf("%s\nbecame %s", line, got)
		}
	}
}

// hexKey is 32 hexadecimal digits, and uuid a UUID.
func hexKey(seed uint64) string { return fmt.Sprintf("%x", testkit.Entropy(16, seed)) }

func uuid(seed uint64) string {
	h := hexKey(seed)
	return h[:8] + "-" + h[8:12] + "-4" + h[13:16] + "-b" + h[17:20] + "-" + h[20:]
}

// The counter-test: a secret in the place of each setting above. secret is
// what must be gone, the whole value when it is empty.
func TestSecretsInSettingsStayHidden(t *testing.T) {
	hex, b62 := hexKey(33), testkit.Entropy(40, 31)
	for _, tc := range []struct{ line, secret string }{
		// A password, a token or a key inside of an address.
		{`NEXTAUTH_URL=http://admin:sunshine@localhost:3000`, "sunshine"},
		{`DATABASE_URL="postgresql://app:correct-horse@db:5432/app"`, "correct-horse"},
		{`SPRING_DATASOURCE_URL=jdbc:postgresql://db.example.org:5432/app?user=app&password=sunshine`, "sunshine"},
		{`DATABASE_URL="file:./data.db?password=sunshine"`, "sunshine"},
		{`SQLITE_URL="file:./data.db?key=correct-horse"`, "correct-horse"},
		{`SENTRY_DSN=https://` + hex + `@o1.ingest.example.org/5`, hex},
		{`SENTRY_DSN=https://CorrectHorseBatteryStaple@o1.ingest.example.org/5`, "CorrectHorseBatteryStaple"},
		{`SLACK_WEBHOOK_URL=https://hooks.example.org/services/T0A1B2C3D/B0A1B2C3D/` + b62[:24], b62[:24]},
		{`AUTH_CALLBACK=https://app.example.org/hook/` + uuid(34), uuid(34)},
		{`BUILD_WEBHOOK=https://app.example.org/hook/abc123`, "abc123"},
		{`BUILD_WEBHOOK=https://app.example.org/hook/correct-horse`, "correct-horse"},
		{`WEBHOOK_URLS=https://a.example.org/hook,https://b.example.org/correct-horse`, "correct-horse"},
		{`AUTH_URL=https://app.example.org/login?user=app&pw=sunshine`, "sunshine"},
		{`AUTH_URL=https://app.example.org/login?x-auth=sunshine`, "sunshine"},
		{`AUTH_URL=https://` + strings.ToLower(b62[:20]) + `.example.org/login`, strings.ToLower(b62[:20])},
		{`STUN_SERVER_URL=turn:turn.example.org:3478?credential=sunshine`, "sunshine"},
		{`AUTH_ORIGINS=http://localhost:3000,` + b62, b62},
		{`AUTH_HOST=` + strings.ToLower(b62[:20]), strings.ToLower(b62[:20])},
		{`AUTH_SERVER=CorrectHorseBatteryStaple`, "CorrectHorseBatteryStaple"},
		{`CORS_ALLOW_ORIGIN='^` + b62 + `$'`, b62},
		// A key that begins like a path, and a path with a key in it.
		{`TLS_PRIVATE_KEY=/` + b62, b62},
		{`TLS_PRIVATE_KEY=/` + b62[:20] + "/" + b62[20:], b62[:20]},
		{`AUTH_LOG_DIR=/var/log/` + b62, b62},
		{`GCS_KEY=` + b62 + `.json`, b62},
		{`JWT_PRIVATE_KEY=correct/horse`, "correct/horse"},
		{`DB_PASSWORD=/etc/sunshine`, "/etc/sunshine"},
		{`DB_PASSWORD=./config/db.key`, "./config/db.key"},
		{`DB_PASSWORD_PROD=/etc/sunshine`, "/etc/sunshine"},
		{`DB_PASSWORD_PROD=http://localhost/sunshine`, "sunshine"},
		{`PASSWORD_HASH=http://sunshine`, "sunshine"},
		// A number that is a PIN, a code or a key, and one too long for a
		// setting.
		{`AUTH_PIN_NUMBER=482913`, "482913"},
		{`AUTH_CODE=482913`, "482913"},
		{`AUTH_ADMIN=48291376`, "48291376"},
		{`OAUTH_CLIENT=482913760518`, "482913760518"},
		{`AUTH_MAX_AGE_NUMBER=48291376051829384756`, "48291376051829384756"},
		{`TOKENS=` + b62[:12], b62[:12]},
		{`AUTH_TOKENS=482913`, "482913"},
		{`AUTH_MAX_TOKENS=4829137605182938`, "4829137605182938"},
		{`SIGNING_SALT=720h`, "720h"},
		// A secret where a word is expected.
		{`JWT_ALGORITHM=` + b62[:24], b62[:24]},
		{`OIDC_SIGNING_KEY_SOURCE=` + hex, hex},
		{`AUTH_FORMAT=mysecretvalue`, "mysecretvalue"},
		{`SPRING_DATASOURCE_USERNAME=` + b62, b62},
		{`MAILER_ADAPTER=` + b62[:18], b62[:18]},
		{`CORS_ALLOWED_HEADERS=Content-Type,` + b62[:24], b62[:24]},
		{`LOG_LEVEL=info,token=` + b62[:18], b62[:18]},
		{`TLS_OPTIONS={certs="/etc/ssl/tls.crt",key="correct-horse"}`, "correct-horse"},
		{`AUTH_COOKIE_SAMESITE=` + b62[:18], b62[:18]},
		{`SESSION_SAME_SITE=mysecretvalue`, "mysecretvalue"},
		{`AUTH_SITE_KEY=sunshine`, "sunshine"},
		{`OAUTH_CLIENT_ID=` + hex[:20], hex[:20]},
		{`OAUTH_ID=sunshine`, "sunshine"},
		{`DATABASE_AUTHENTICATOR=` + b62[:18], b62[:18]},
		{`AUTH_SSO_PROVIDERS=authelia,` + b62[:18], b62[:18]},
		{`APP_SWITCHER_APPS=` + b62[:6] + "," + b62[6:13] + "," + b62[13:20], b62[6:13]},
		{`APP_SWITCHER_APPS=sfu,p2p,` + b62[:18], b62[:18]},
		{`APP_SWITCHER_TOKENS=sfu,p2p,cloud`, "cloud"},
		{`PASSWORD_HASH_ALGORITHM=argon2id$` + b62[:22], b62[:22]},
		{`PASSWORD_HASH=argon2id`, "argon2id"},
		{`SMTP_AUTH=plain-sunshine`, "sunshine"},
		{`SMTP_AUTH=login:sunshine`, "sunshine"},
		{`SMTP_AUTH=plain sunshine`, "sunshine"},
		{`SMTP_AUTHENTICATION=` + base64.StdEncoding.EncodeToString([]byte("app:sunshine")), "YXBwOnN1bnNoaW5l"},
		{`SESSION_SECURE_COOKIE=correct-horse`, "correct-horse"},
		{`JWT_TOKEN_LOCATION=sunshine`, "sunshine"},
		{`AUTH_STORAGE=redis,sunshine`, "sunshine"},
		// A "#" may belong to a password.
		{`AUTH_ADMIN=Tiger#Monkey42`, "Monkey42"},
		{`DB_PASSWORD=correct # horse`, "correct"},
		{`DB_PASSWORD="correct # horse" # not this`, "horse"},
		{`AUTH_ADMIN=#Tiger42`, "Tiger42"},
	} {
		if got := redactEnv(t, tc.line); strings.Contains(got, tc.secret) {
			t.Errorf("%s\nbecame %s", tc.line, got)
		}
	}
}

// Words may be a password under a name that says nothing about them, or
// only that they have to do with logins: they stay hidden.
func TestWordsStayHiddenUnderSilentNames(t *testing.T) {
	for _, line := range []string{
		`AUTH_ADMIN=sunshine`, `AUTH_USER=sunshine`, `MY_THING=CorrectHorseBatteryStaple`, `AUTH_LOGIN=correct horse battery staple`,
		`SESSION_COOKIE=correct-horse-battery`, `AUTH_BASIC=admin:sunshine`, `AUTH_ADMIN=hunter2`, `MY_THING=Tiger&Monkey*4242`,
		`SESSION_KEY=correct_horse`, `SMTP_AUTH=sunshine`, `AUTH_CONTACT=jane.doe@example.com`,
		`CLERK_SECRET_KEY=sk_test_` + testkit.Entropy(40, 35), `SAAS_STAGING_SECRET_KEY=sb_secret_` + testkit.Entropy(31, 36),
	} {
		name, v, _ := strings.Cut(line, "=")
		if got := redactEnv(t, line); strings.Contains(got, v) || !strings.HasPrefix(got, name+"=") {
			t.Errorf("%s\nbecame %s", line, got)
		}
	}
}

// Ordinary settings of real projects that stay hidden with the values above
// (TestWordsStayHiddenUnderSilentNames): nothing in the line tells them
// from a password, and the user has not decided yet whether they may open.
func TestSettingsLeftHidden(t *testing.T) {
	const words, address = "words under a silent name", "an address like any other"
	for _, tc := range []struct{ line, note string }{
		{`SENTRY_DSN="your-dsn"`, words},                                         // epicweb-dev/epic-stack
		{`LOG_STREAM_KEY = 'log:stream'`, "the name of a stream, under a key's"}, // insistence/RuoYi-Vue3-FastAPI
		{`WINDOWS_SSO_KEY=AUTH_USER`, "the name of a variable, under a key's"},   // firefly-iii/firefly-iii
		{`EMAILS_FROM_EMAIL=info@example.com`, address},                          // fastapi/full-stack-fastapi-template
		{`EMAIL_FROM=no-reply@localhost`, address},                               // igorbenav/FastAPI-boilerplate
	} {
		got := redactEnv(t, tc.line)
		testkit.Check(t, testkit.FalsePositive, got == tc.line, "%s became %s (%s)", tc.line, got, tc.note)
	}
}

// A number under a name that ends in what it counts is a setting, however many digits
// it has and whatever stands before that word. Under any other it may be a PIN.
func TestNumberUnderAMeasure(t *testing.T) {
	for _, line := range []string{
		"OIDC_REFRESH_TOKEN_IDLE_SECONDS = 604800",           // insistence/RuoYi-Vue3-FastAPI
		"SESSION_RETENTION_PERIOD=31556952",                  // mastodon/mastodon
		"DOCKER_COMPOSE_APP_MW_AI_TOKEN_LIMIT_DAILY=1000000", // mindwendel/mindwendel
		"JWT_ACCESS_TOKEN_EXPIRES_IN=\"2592000\"", "JWT_TTL=2592000000", "MAX_TOKEN_SIZE=16777216", "PASSWORD_MAX_LENGTH=1000000",
	} {
		if got := redactEnv(t, line); got != line {
			t.Errorf("%s became %s", line, got)
		}
	}
	for _, line := range []string{
		"AUTH_PIN=482913", "RESET_PASSWORD=482913", "AUTH_ADMIN=482913", "AUTH_REFRESH=604800", "TTL_SECRET=482913",
		"SECONDS_TOKEN=482913", "AUTH_IN=482913", "TOKEN_DAILY=482913", "SESSION_MAX_AGE=48291376051482",
	} {
		_, v, _ := strings.Cut(line, "=")
		if got := redactEnv(t, line); strings.Contains(got, v) {
			t.Errorf("%s shows the number: %s", line, got)
		}
	}
}

// A key that its name and its form both call publishable stands in every page
// of the app, and the vendor's program refuses anything else in its place.
func TestPublishableKey(t *testing.T) {
	clerk := "pk_test_" + base64.StdEncoding.EncodeToString([]byte("example-app-12.clerk.accounts.dev$"))
	stripe, supabase := "pk_live_"+testkit.Entropy(24, 36), "sb_publishable_"+testkit.Entropy(31, 37)
	mapbox := "pk." + base64.RawURLEncoding.EncodeToString([]byte(`{"u":"acme","a":"`+testkit.Entropy(20, 38)+`"}`)) + "." + testkit.Entropy(22, 39)
	for _, tc := range [][2]string{
		{".env", "NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY=" + clerk + "\n"},                                   // ixartz/Next-js-Boilerplate
		{".env", "SAAS_STAGING_PUBLISHABLE_KEY=" + supabase + " # gitleaks:allow\n"},                    // Stirling-Tools/Stirling-PDF
		{"a.properties", "supabase.publishable-key=${SAAS_STAGING_PUBLISHABLE_KEY:" + supabase + "}\n"}, // Stirling-Tools/Stirling-PDF
		{"a.yml", "KEY: ${{ secrets.VITE_SUPABASE_PUBLISHABLE_DEFAULT_KEY || '" + supabase + "' }}\n"},  // Stirling-Tools/Stirling-PDF
		{".env.local", "NEXT_PUBLIC_STRIPE_KEY=\"" + stripe + "\"\nNEXT_PUBLIC_MAPBOX_TOKEN=" + mapbox + "\n"},
		{"a.tsx", "const app = <ClerkProvider publishableKey=\"" + clerk + "\">{children}</ClerkProvider>;\n"},
		{"a.ts", "export const options = { publishableKey: '" + clerk + "' };\n"},
		{"a.py", "STRIPE_PUBLISHABLE_KEY = '" + stripe + "'\n"},
		{"a.yml", "env:\n  - name: STRIPE_PUBLISHABLE_KEY\n    value: " + stripe + "\n"},
		{"a.json", "{\"publishableKey\": \"" + stripe + "\", \"a\": [1]}\n"},
		{"a.html", "<script data-clerk-publishable-key=\"" + clerk + "\"></script>\n"},
		{"Dockerfile", "ENV STRIPE_PUBLISHABLE_KEY " + stripe + "\n"},
	} {
		if got := redactNamed(t, tc[0], tc[1]); got != tc[1] {
			t.Errorf("%s\n%s\nbecame\n%s", tc[0], tc[1], got)
		}
	}
	secret, random := "sk_live_"+testkit.Entropy(24, 40), testkit.Entropy(32, 41)
	for _, tc := range [][3]string{
		{".env", "STRIPE_PUBLISHABLE_KEY=%s\n", secret},
		{".env", "STRIPE_PUBLISHABLE_KEY=%s\n", random},
		{".env", "SUPABASE_PUBLISHABLE_KEY=%s\n", "sb_secret_" + random},
		{".env", "CLERK_SECRET_KEY=%s\n", clerk},
		{".env", "STRIPE_KEY=%s\n", stripe},
		{"a.ts", "const stripe = Stripe('%s');\n", stripe},
		{"a.ts", "const o = { publishableKey: '" + stripe + "', secretKey: '%s' };\n", secret},
		{"a.json", "{\"publishableKey\": \"%s\"}\n", secret},
		{"a.json", "{\"secretKey\": \"%s\"}\n", stripe},
		{"a.txt", "the key is %s\n", stripe},
	} {
		text := strings.ReplaceAll(tc[1], "%s", tc[2])
		if got := redactNamed(t, tc[0], text); strings.Contains(got, tc[2]) {
			t.Errorf("%s\n%s\nbecame\n%s", tc[0], text, got)
		}
	}
}

// What the forms above let through, were it a secret: accepted, because a
// setting looks the same, and no name or form tells the two apart.
func TestSecretsLeftReadable(t *testing.T) {
	for _, tc := range []struct{ line, secret, note string }{
		{`SPRING_DATASOURCE_USERNAME=SunshineMountainRiver`, "SunshineMountain", "words where the name says a user's name: jhipsterSampleApplication"},
		{`AUTH_CALLBACK=https://app.example.org/hook/correct-horse`, "correct-horse", "words in the path of a URL whose name says no webhook"},
		{`SIGNING_SALT=/etc/correct-horse`, "correct-horse", "a path under a key's name says where the key is"},
		{`DB_PASSWORD=Tiger # Monkey42`, "Monkey42", "a comment for every .env reader but docker's --env-file"},
	} {
		got := redactEnv(t, tc.line)
		testkit.Check(t, testkit.Leak, !strings.Contains(got, tc.secret), "%s became %s (%s)", tc.line, got, tc.note)
	}
}

// What stands under a secret's name in real projects and is none: the mode
// of a fetch (etherpad-lite), what a key is called where it is kept
// (firefly-iii) or in the code (vaultwarden), what a route with a secret in its path leads to (huginn),
// and a YAML key that ends in "pass=yes", whose "yes:" was a password in
// every line after it (openstreetmap-website).
func TestNameUnderSecretKeyIsNoSecret(t *testing.T) {
	redact := func(text string) string {
		eng, _ := newEngine(t, Config{})
		res, err := eng.Redact(text, ProfileDefault, store.Origin{Source: store.SourceFile})
		if err != nil {
			t.Fatal(err)
		}
		return res.Text
	}
	for _, text := range []string{
		"fetch('/admin-auth/socket-token', {credentials: 'same-origin'})\n",
		`{"mode": "cors", "credentials": "same-origin"}`,
		"    private const string PRIVATE_KEY = 'oauth_private_key';\n    private const string PUBLIC_KEY  = 'oauth_public_key';\n",
		"    'private_key'            => env('PASSPORT_PRIVATE_KEY'),\n\n    'public_key'             => env('PASSPORT_PUBLIC_KEY'),\n",
		"            \"organizationPublicKey\": public_key,\n                    \"signedPublicKey\": signed_public_key,\n",
		`match "/users/:user_id/web_requests/:agent_id/:secret" => "web_requests#handle_request", :as => :web_requests` + "\n",
		"    mountain_pass=yes: DE:Tag:mountain pass=yes\n    oneway=yes: Ca:Tag:oneway=yes\n",
		"mail:\n  smtp_auth: scram-sha-256\ntls:\n  client_auth: require-and-verify\n",
	} {
		if got := redact(text); got != text {
			t.Errorf("%s\nbecame %s", text, got)
		}
	}
	key, b64 := testkit.Entropy(20, 40), testkit.Entropy(48, 41)
	for _, tc := range []struct{ text, secret string }{
		{"fetch(url, {credentials: '" + key + "'})", key},
		{"fetch(url, {credentials: 'correct-horse-battery'})", "correct-horse"},
		{"login({password: 'same-origin'})", "same-origin"},
		{"PRIVATE_KEY = '" + b64 + "'", b64},
		{"PRIVATE_KEY = 'correct_horse_battery'", "correct_horse"},
		{"PUBLIC_KEY = '" + b64 + "_public_key'", b64},
		{"DB_PASSWORD = 'oauth_private_key'", "oauth_private"},
		{`get "/users/:user_id/:secret" => "` + key + `"`, key},
		{`{"secret": "web_requests#handle_request"}`, "handle_request"},
		{"login failed, password=hunter22: denied", "hunter22"},
		{"password=hunter22:\n", "hunter22"},
		{"DB_PASSWORD=yes:it:is\n", "yes:it:is"},
		{"mail:\n  smtp_auth: scram-sha-256-" + key + "\n", key},
	} {
		if got := redact(tc.text); strings.Contains(got, tc.secret) {
			t.Errorf("%s\nbecame %s", tc.text, got)
		}
	}
}

// The value of a password's name in a path of keys is the next key: hidden
// there, and no known value. argon2 was a marker in all of
// authelia/authelia's docs, from an error in its tests.
func TestKeyInAPathIsNoKnownValue(t *testing.T) {
	random := testkit.Entropy(20, 63)
	for _, tc := range []struct {
		text, value string
		known       bool
	}{
		{"\"authentication_backend: file: password: %: option 'variant' must be one of 'argon2id'\"\n", "argon2", false},
		{"\"file: password: %: option 'iterations' is configured as '-1'\"\n", "pbkdf2", false},
		// A password in the same places, and one that ends the line.
		{"\"file: password: %: option 'variant' must be one of 'argon2id'\"\n", random, true},
		{"login failed, password: %: denied\n", random, true},
		{"err: \"invalid password: %: refused\"\n", random, true},
		{"db: { password: % }\n", "hunter22", true},
		{"file: password: %\n", "hunter22", true},
	} {
		text := strings.ReplaceAll(tc.text, "%", tc.value)
		later := "    password:\n      " + tc.value + ":\n        iterations: 3\nauthelia crypto hash generate " + tc.value + " --help\n"
		got := redactAll(t, ProfileDefault, text, later)
		if strings.Contains(got[0], ": "+tc.value) {
			t.Errorf("%q is readable: %q", tc.value, got[0])
		}
		if known := got[1] != later; known != tc.known {
			t.Errorf("after %q the known value %q: %v, want %v", text, tc.value, known, tc.known)
		}
	}
	// The price: a message can be written like such a path.
	got := redactAll(t, ProfileDefault, "error: password: hunter22: denied\n", "login(\"hunter22\")\n")
	if strings.Contains(got[0], "hunter22") {
		t.Errorf("a password in a message is readable: %q", got[0])
	}
	testkit.Check(t, testkit.Leak, !strings.Contains(got[1], "hunter22"), "a weak password in a message like a path of keys is no known value: %q", got[1])
}

// A message's own words are no password: a field of its format in a shell's quotes, and
// the word in front of an option's name (authelia/authelia, internal/configuration/
// validator/const.go and cmd/authelia-scripts/cmd/helpers_docker.go).
func TestWordsOfAMessageAreNoPassword(t *testing.T) {
	for _, line := range []string{
		"errA = \"identity_validation: reset_password: option 'jwt_secret' is required when the reset password functionality isn't disabled\"\n",
		"errB = \"authentication_backend: file: password: option 'algorithm' \" +\n\t\"must be one of %s but it's configured as '%s'\"\n",
		"errC = \"session: redis: password: option '%s' is required\"\n",
		"fmt.Sprintf(`token=$(curl -X \"POST\" -d '{\"username\": \"'%s'\", \"password\": \"'%s'\"}' https://hub.docker.com/v2/users/login/)`, username, password)\n",
	} {
		if got := redactAll(t, ProfileDefault, line)[0]; got != line {
			t.Errorf("%q became %q", line, got)
		}
	}
	random := testkit.Entropy(20, 64)
	for _, tc := range [][2]string{
		{"err = \"file: password: % 'algorithm' is unknown\"\n", random}, {"err = \"file: password: % 'algorithm' is unknown\"\n", "sunshine4817"},
		{"password: % 'the old one' is gone\n", "sunshine"}, {"file: password: %\n", "sunshine"}, {"file: password: % is the new one\n", "sunshine"},
		{"{\"password\": \"'%'\"}\n", random}, {"{\"password\": \"'%%s'\"}\n", "sunshine"},
	} {
		line := strings.ReplaceAll(tc[0], "%", tc[1])
		if got := redactAll(t, ProfileDefault, line)[0]; strings.Contains(got, tc[1]) {
			t.Errorf("%q shows it: %q", line, got)
		}
	}
}

// A name right behind another one is taken for its value, and refused as one:
// what the first name's match ran over is then searched again.
func TestSecretBehindTwoNames(t *testing.T) {
	for _, tc := range []struct {
		text string
		gap  testkit.Gap
	}{
		{"const auth = { password: 'hunter22' }\n", testkit.Works},
		{"auth: { password: hunter22 }\n", testkit.Works},
		{"auth: {user: bob, password: hunter22}\n", testkit.Works},
		{"{\"auth\": {\"password\": \"hunter22\"}}\n", testkit.Works},
		{"auth:\n  password: hunter22\n", testkit.Works},
		{"const auth = {password: 'hunter22'}\n", testkit.Works},
		{"auth: {password: hunter22}\n", testkit.Works},
		{"auth=dict(password='hunter22')\n", testkit.Works},
		{"login failed, auth: password=hunter22\n", testkit.Works},
		{"AUTH=\"password=hunter22\"\n", testkit.Works},
		// More names, as a minified file has them.
		{"auth={token:{password:'hunter22'}}\n", testkit.Works},
		{"auth={credentials:{secret:{password:'hunter22'}}}\n", testkit.Works},
		{"auth: [{password: hunter22}, {password: x}]\n", testkit.Works},
		{"auth: password = hunter22\n", testkit.Works},
		// The first name's setting names a variable, and gives a value for when
		// it is not set: in a shell, in Compose (Stirling-Tools/Stirling-PDF,
		// mindwendel/mindwendel), in Spring (spring-projects/spring-petclinic).
		{"DB_PASSWORD=\"${DB_PASSWORD:-hunter22}\"\n", testkit.Works},
		{"DB_PASSWORD: ${APP_DB_PASSWORD:-\"hunter22\"}\n", testkit.Works},
		{"DB_PASSWORD=${DB_PASSWORD:=hunter22}\n", testkit.Works},
		{"DB_PASSWORD=${APP_PASSWORD:-${DB_PASSWORD:-hunter22}}\n", testkit.Works},
		// Not the user's name (TestNoSecretBehindTwoNames).
		{"POSTGRES_USER: ${POSTGRES_USER:-billing}\nPOSTGRES_PASSWORD: ${POSTGRES_PASSWORD:-hunter22}\n", testkit.Works},
		{"POSTGRES_USER: ${POSTGRES_USER:-billing}\nPOSTGRES_PASSWORD: hunter22\n", testkit.Works},
		// Without the colon, for a variable that is not set at all. None of the
		// 226 projects read has one.
		{"DB_PASSWORD=${DB_PASSWORD-hunter22}\n", testkit.Leak},
		{"spring.datasource.password=${POSTGRES_PASS:hunter22}\n", testkit.Works},
		{"sed -i 's|^DB_PASSWORD=.*|DB_PASSWORD=hunter22|' .env\n", testkit.Works},
		// Several settings in one string.
		{"f(\"DB_PASSWORD=hunter22\\nAPI_TOKEN=x\\n\")\n", testkit.Works},
		{"f(\"API_TOKEN=x\\nDB_PASSWORD=hunter22\\n\")\n", testkit.Works},
		{"f('DB_PASSWORD=hunter22\\r\\nLOG_LEVEL=debug\\r\\n')\n", testkit.Works},
		// "Key" alone says nothing, and what it says together with the name
		// before it is no better: in Kubernetes it is the name of an entry.
		{"secret: {key: hunter22}\n", testkit.Leak},
	} {
		got := redactAll(t, ProfileDefault, tc.text)[0]
		testkit.Check(t, tc.gap, !strings.Contains(got, "hunter22"), "%q became %q", tc.text, got)
	}
	// In a source file the second name is found the same way.
	for _, text := range []string{"const auth = {password: 'hunter22'};\n", "f({auth:{credentials:{password:'hunter22'}}});\n", "f({auth:{password:`hunter22`}});\n"} {
		e, _ := newEngine(t, Config{})
		if res, err := e.RedactFile("a.js", text, ProfileDefault, fromFile); err != nil || strings.Contains(res.Text, "hunter22") {
			t.Errorf("%q became %q %v", text, res.Text, err)
		}
	}
	// A value that is one is taken whole, whatever it holds: a password with a
	// name in it, a key in base64 that ends like one.
	key := testkit.Entropy(39, 64) + "Key="
	for _, tc := range []struct{ text, want string }{
		{"DB_PASSWORD=mypass=hunter22\n", "DB_PASSWORD=REDACTED_PASSWORD\n"},
		{"api_key: " + key + "\n", "api_key: [REDACTED_API_KEY]\n"},
	} {
		if got := testkit.LegacyView(redactAll(t, ProfileDefault, tc.text)[0]); got != tc.want {
			t.Errorf("%q became %q, want %q", tc.text, got, tc.want)
		}
	}
}

// The secret behind a second name ends where the text says, and none of its
// signs is one of the text's: as a known value it would be found nowhere else.
func TestSecretBehindTwoNamesEnds(t *testing.T) {
	for _, tc := range []struct{ text, want string }{
		{"DB_PASSWORD=\"${DB_PASSWORD:-hunter22}\"\n", "DB_PASSWORD=\"${DB_PASSWORD:-REDACTED_PASSWORD}\"\n"},
		{"DB_PASSWORD: ${DB_PASSWORD:-'hunter22'}\n", "DB_PASSWORD: ${DB_PASSWORD:-'REDACTED_PASSWORD'}\n"},
		{"DB_PASSWORD: ${DB_PASSWORD:hunter22}\n", "DB_PASSWORD: ${DB_PASSWORD:REDACTED_PASSWORD}\n"},
		{"const auth = {password: 'hunter22', x: 1}\n", "const auth = {password: 'REDACTED_PASSWORD', x: 1}\n"},
		{"auth: {password: hunter22}\n", "auth: {password: REDACTED_PASSWORD}\n"},
		{"f(\"DB_PASSWORD=hunter22\\nLOG_LEVEL=debug\\n\")\n", "f(\"DB_PASSWORD=REDACTED_PASSWORD\\nLOG_LEVEL=debug\\n\")\n"},
		{"sed -i 's|^DB_PASSWORD=.*|DB_PASSWORD=hunter22|' .env\n", "sed -i 's|^DB_PASSWORD=.*|DB_PASSWORD=REDACTED_PASSWORD|' .env\n"},
		{"sed -i s/DB_PASSWORD=.*/DB_PASSWORD=hunter22/ .env\n", "sed -i s/DB_PASSWORD=.*/DB_PASSWORD=REDACTED_PASSWORD/ .env\n"},
		{"DB_PASSWORD=hunter22|\n", "DB_PASSWORD=REDACTED_PASSWORD\n"},
		// Without a string around it the "\n" is the value's own.
		{"DB_PASSWORD=hunter22\\nabc\n", "DB_PASSWORD=REDACTED_PASSWORD\n"},
	} {
		if got := testkit.LegacyView(redactAll(t, ProfileDefault, tc.text)[0]); got != tc.want {
			t.Errorf("%q became\n%q, want\n%q", tc.text, got, tc.want)
		}
	}
}

// "otpauth" ends like a secret's name, and all behind it was its value: the
// key of a second factor was read in every project that has such an address
// (danny-avila/LibreChat, pyauth/pyotp, NimblePros/eShopOnWeb).
func TestSecretOfASecondFactor(t *testing.T) {
	key := base32.StdEncoding.EncodeToString([]byte(testkit.Entropy(20, 71)))
	for _, text := range []string{
		"otpauth://totp/Example:alice?secret=" + key + "&issuer=Example\n",
		"otpauthUrl: 'otpauth://totp/Example:alice@example.com?issuer=Example&secret=" + key + "',\n",
		`{"uri": "otpauth://hotp/Example:alice?secret=` + key + `&counter=0"}` + "\n",
		"https://qr.example.com/?size=250&text=otpauth%3A%2F%2Ftotp%2FExample%3Aalice%3Fsecret%3D" + key + "%26issuer%3DExample\n",
	} {
		if got := redactAll(t, ProfileDefault, text)[0]; strings.Contains(got, key) {
			t.Errorf("%q became %q", text, got)
		}
	}
}

// What stands behind a second name and is no secret stays. The lines are from
// projects, and none was a finding before the search went on behind the first.
func TestNoSecretBehindTwoNames(t *testing.T) {
	for _, tc := range []struct{ repo, text string }{
		{"danny-avila/LibreChat", "POSTGRES_PASSWORD: ${FERRETDB_PG_PASSWORD:?set in search/.env}\n"},
		{"fullstackhero/dotnet-starter-kit", "RUSTFS_ACCESS_KEY: ${RUSTFS_ACCESS_KEY:?RUSTFS_ACCESS_KEY is required}\n"},
		{"made up", "auth: ${DB_PASSWORD:+--password-stdin}\n"},
		{"made up", "DB_PASSWORD: ${DB_PASSWORD:-}\n"},
		// The user's name again (userNamed), here as the default of a variable.
		{"spring-projects/spring-petclinic", "spring.datasource.username=${POSTGRES_USER:petclinic}\nspring.datasource.password=${POSTGRES_PASS:petclinic}\n"},
		{"made up", "POSTGRES_USER: ${POSTGRES_USER:-billing}\nPOSTGRES_PASSWORD: ${POSTGRES_PASSWORD:-billing}\n"},
		{"made up", "POSTGRES_USER: ${POSTGRES_USER:-billing}\nPOSTGRES_PASSWORD: billing\n"},
		{"healthchecks/healthchecks", "a?\"This is a top-100 common password\":\"This is a very common password\":\"english_wikipedia\"===e.name\n"},
		{"laravelio/laravel.io", "sed -e 's|^MAIL_PASSWORD=.*|MAIL_PASSWORD=null|' .env\n"},
		{"n8n-io/n8n", "write(plain, 'OPENAI_API_KEY=new\\nANTHROPIC_API_KEY=a\\nN8N_LOG_LEVEL=debug\\n');\n"},
		{"getsops/sops", "input: \"secret: first\\n---\\nsecret: second\\n---\\nsops: {}\\n\"\n"},
	} {
		if got := redactAll(t, ProfileDefault, tc.text)[0]; got != tc.text {
			t.Errorf("%s: %q became %q", tc.repo, tc.text, got)
		}
	}
}

// No name makes a random value a setting, whatever wrote it: a setting has
// a form, or reads as words. The names are one of each kind.
func TestRandomValueIsNoSetting(t *testing.T) {
	const lower, digits = "abcdefghijklmnopqrstuvwxyz", "0123456789"
	upper := strings.ToUpper(lower)
	rnd := rand.New(rand.NewPCG(7, 11))
	pick := func(set string, n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = set[rnd.IntN(len(set))]
		}
		return string(b)
	}
	names := []string{
		"APP_THING", "DATASOURCE_USERNAME", "LOG_LEVEL", "LOG_DIR", "REDIS_HOST", "AUTH_ADMIN", "AUTH_TYPE", "AUTH_HOST", "AUTH_LOG_DIR",
		"SESSION_TIMEOUT", "TOKEN_TTL", "SIGNING_KEY_SOURCE", "PRIVATE_KEY_PATH", "MODEL_MAX_TOKENS",
	}
	for _, g := range []struct {
		kind, set string
		n         int
	}{
		{"hex", digits + "abcdef", 32},
		{"hex of an MD5", digits + "ABCDEF", 32},
		{"base62", lower + upper + digits, 20},
		{"base64", lower + upper + digits + "+/", 32},
		{"base64url", lower + upper + digits + "-_", 32},
		{"base36", lower + digits, 20},
		{"base32", upper + "234567", 26},
		{"letters", lower + upper, 20},
		{"lower case", lower, 20},
		{"printable", lower + upper + digits + "!$%&()*+,-./:;<=>?@[]^_{|}~", 20},
		{"digits", digits, 20},
	} {
		for range 1000 {
			v := pick(g.set, g.n)
			for _, name := range names {
				if readName(name).setting(v) {
					t.Errorf("%s: %s=%s is a setting", g.kind, name, v)
				}
			}
			if fileForm(v) {
				t.Errorf("%s: %s is a file's name", g.kind, v)
			}
		}
	}
}

// The name of a module under a name that says nothing is a setting.
func TestDottedNameInASetting(t *testing.T) {
	for _, line := range []string{
		"DatabaseOptions__MigrationsAssembly=FSH.Starter.Migrations.PostgreSQL", // fullstackhero/dotnet-starter-kit
		"APP_FACTORY=Granite.Orders.Startup",
	} {
		if got := redactEnv(t, line); got != line {
			t.Errorf("%s became %s", line, got)
		}
	}
	random := testkit.Entropy(24, 9971)
	for _, c := range [][2]string{
		{"DatabaseOptions__MigrationsAssembly=", random[:8] + "." + random[8:16] + "." + random[16:]},
		{"DatabaseOptions__MigrationsAssembly=", "FSH.Starter.Migrations." + random},
		{"MY_THING=", "FSH.Starter.Migrations.PostgreSQL4817"},
		{"DB_PASSWORD=", "Granite.Orders.Startup"}, {"API_KEY=", "Granite.Orders.Startup"},
	} {
		if got := redactEnv(t, c[0]+c[1]); strings.Contains(got, c[1]) {
			t.Errorf("%s shows its value", c[0])
		}
	}
}

// A container image and what a program is started with look random by their digits. As
// markers they stopped docker compose ("invalid reference format") and node ("bad
// option").
func TestImagesAndOptionsStayReadable(t *testing.T) {
	inMode := func(paranoid bool, line string) string {
		e, _ := newEngine(t, Config{Paranoid: paranoid})
		return shownIn(t, e, ".env", line+"\n")
	}
	for _, line := range []string{
		"IMAGE=postgres:16-alpine", "REDIS_IMAGE=redis:7.2-bookworm", "POSTGRES_IMAGE=postgres:16.2-alpine3.19",
		"APP_IMAGE=bitnami/postgresql:16.1.0-debian-12-r4", "APP_IMAGE=registry.acme.example:5000/team/app:1.2-slim",
		"IMAGE=postgres:16-alpine@sha256:4327b9fd295502f326f44153a1045a7170ddbfffed1c3829798328556cfd09e2",
		"NODE_OPTIONS=--max-old-space-size=4096", "NODE_ARGS=--max-old-space-size=4096 --import=./src/tracing2.mjs",
	} {
		if got := inMode(false, line); got != line+"\n" {
			t.Errorf("%s became %q", line, got)
		}
	}
	for _, line := range []string{"IMAGE=postgres:16-alpine", "NODE_OPTIONS=--max-old-space-size=4096"} {
		if got := inMode(true, line); got == line+"\n" {
			t.Errorf("paranoid shows %s", line)
		}
	}
	random, pw := testkit.Entropy(20, 84), "wombats"+"4817"
	for _, line := range []string{
		"IMAGE=" + random, "IMAGE=app:" + random, "IMAGE=acme/" + random + ":1.2", "IMAGE=mysecret:16-alpine",
		"RUN_ARGS=--id=" + random, "RUN_ARGS=-" + random, "JAVA_OPTS=-Dkeystore.password=" + pw + " -Xmx1g", "NODE_ARGS=--api-key=" + pw + "-alpine16",
		"MY_THING=--max-old-space-size=4096", "API_KEY_OPTIONS=--max-old-space-size=4096",
	} {
		for _, paranoid := range []bool{false, true} {
			if got := inMode(paranoid, line); got == line+"\n" {
				t.Errorf("paranoid %v shows %s", paranoid, line)
			}
		}
	}
}
