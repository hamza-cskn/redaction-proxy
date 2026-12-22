package detect

import (
	"encoding/base64"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// Settings without a value, one below the other, are lines of base64
// alphabet: API_KEY= reads as a padded one. As one folded block they once
// became one marker, with the value of the setting above them: the names
// were gone and the lines below moved up. The lines are those of the
// projects named beside them.
func TestEmptySettingsKeepTheirNames(t *testing.T) {
	for repo, text := range map[string]string{
		"goravel/goravel":                                 "OPENAI_API_KEY=\nOPENAI_BASE_URL=\nOPENAI_TIMEOUT=30\n",
		"brocoders/nestjs-boilerplate":                    "FILE_DRIVER=local\nACCESS_KEY_ID=\nSECRET_ACCESS_KEY=\nAWS_S3_REGION=\nAWS_DEFAULT_S3_BUCKET=\n\nMAIL_HOST=maildev\n",
		"composer/packagist":                              "# Images\nCDN_ACCESS_KEY_ID=\nCDN_SECRET_ACCESS_KEY=\nCDN_ENDPOINT=\nCDN_BUCKET_NAME=\n\nOTHER=1\n",
		"dhax/go-base":                                    "AUTH_JWT_REFRESH_EXPIRY=1h\r\n\r\nEMAIL_SMTP_HOST=\r\nEMAIL_SMTP_PORT=\r\nEMAIL_SMTP_USER=\r\nEMAIL_SMTP_PASSWORD=\r\nEMAIL_FROM_ADDRESS=\r\nEMAIL_FROM_NAME=\r\n\r\nENABLE_CORS=false\r\n",
		"NarHakobyan/awesome-nest-boilerplate":            "DB_DATABASE=awesome_nest_db\nAWS_S3_ACCESS_KEY_ID=\nAWS_S3_SECRET_ACCESS_KEY=\nTHROTTLER_LIMIT=10\n",
		"mindwendel/mindwendel":                           "DOCKER_COMPOSE_APP_PROD_DATABASE_NAME=\nDOCKER_COMPOSE_APP_PROD_DATABASE_PORT=5432\nDOCKER_COMPOSE_APP_PROD_DATABASE_SSL=true\nDOCKER_COMPOSE_APP_PROD_DATABASE_HOST=\nDOCKER_COMPOSE_APP_PROD_DATABASE_USER=\nDOCKER_COMPOSE_APP_PROD_DATABASE_USER_PASSWORD=\nDOCKER_COMPOSE_APP_PROD_MW_DEFAULT_LOCALE=en\n",
		"amitshekhariitbhu/go-backend-clean-architecture": "CONTEXT_TIMEOUT=2\nDB_HOST=mongodb\nDB_PORT=27017\nDB_USER=\nDB_PASS=\nDB_NAME=go-backend-clean-architecture-db\n",
		"authelia/authelia":                               "SyslogIdentifier=authelia\nCapabilityBoundingSet=\nAmbientCapabilities=\nNoNewPrivileges=yes\n",
		"names in small letters":                          "db_password=\ndb_user_password=\nsecret_key_base=\n",
	} {
		for _, p := range []Profile{ProfileDefault, ProfileSecretHeavy} {
			eng, _ := newEngine(t, Config{})
			res, err := eng.Redact(text, p, store.Origin{Source: store.SourceFile})
			if err != nil {
				t.Fatal(err)
			}
			if res.Text != text {
				t.Errorf("%s, %s: got\n%s\nwant\n%s", repo, p, res.Text, text)
			}
		}
	}
	// A secret above, between or below them is one marker on its own line.
	key := testkit.Entropy(40, 901)
	b64Key := base64.StdEncoding.EncodeToString([]byte(testkit.Entropy(33, 902)))
	for _, tc := range []struct{ text, want string }{
		{"SECRET_KEY=" + key + "\nAPI_KEY=\nDEBUG=\n", "SECRET_KEY=#\nAPI_KEY=\nDEBUG=\n"},
		{"DEBUG=\nSECRET_KEY=" + b64Key + "\nAPI_KEY=\nMAIL_FROM=\n", "DEBUG=\nSECRET_KEY=#\nAPI_KEY=\nMAIL_FROM=\n"},
		{"API_KEY=\nDEBUG=\nDB_PASSWORD=sunshine\nDB_NAME=\nDB_USER=\n", "API_KEY=\nDEBUG=\nDB_PASSWORD=#\nDB_NAME=\nDB_USER=\n"},
	} {
		eng, _ := newEngine(t, Config{})
		res, err := eng.Redact(tc.text, ProfileSecretHeavy, store.Origin{Source: store.SourceFile})
		if err != nil {
			t.Fatal(err)
		}
		if got := marker.Pattern.ReplaceAllString(res.Text, "#"); got != tc.want {
			t.Errorf("got\n%s\nwant\n%s", got, tc.want)
		}
	}
}

// The name of an empty setting is no value either, so the code that reads
// the setting keeps it. A password in the same file is replaced there.
func TestEmptySettingIsReadableInCode(t *testing.T) {
	password := testkit.Entropy(24, 903)
	for _, tc := range []struct{ env, code string }{
		{"ALGOLIA_APP_ID=\nALGOLIA_ADMIN_KEY=\nALGOLIA_SEARCH_KEY=\nALGOLIA_INDEX_NAME=\n",
			"index_name: '%env(ALGOLIA_INDEX_NAME)%'\n"}, // composer/packagist config/packages/twig.yaml
		{"DOCKER_COMPOSE_APP_PROD_DATABASE_HOST=\nDOCKER_COMPOSE_APP_PROD_DATABASE_USER=\nDOCKER_COMPOSE_APP_PROD_DATABASE_USER_PASSWORD=\n",
			"password: System.get_env(\"DATABASE_USER_PASSWORD\"),\n"}, // mindwendel/mindwendel config/runtime.exs
		{"FILE_DRIVER=local\nACCESS_KEY_ID=\nSECRET_ACCESS_KEY=\nAWS_S3_REGION=\nAWS_DEFAULT_S3_BUCKET=\n",
			"  AWS_DEFAULT_S3_BUCKET: string;\n"}, // brocoders/nestjs-boilerplate src/files/config/file.config.ts
	} {
		eng, _ := newEngine(t, Config{})
		redact := func(text string, p Profile) string {
			t.Helper()
			res, err := eng.Redact(text, p, store.Origin{Source: store.SourceFile})
			if err != nil {
				t.Fatal(err)
			}
			return res.Text
		}
		redact(tc.env+"\nDB_PASSWORD="+password+"\n", ProfileSecretHeavy)
		if got := redact(tc.code, ProfileDefault); got != tc.code {
			t.Errorf("got %q, want %q", got, tc.code)
		}
		if got := redact("connect("+password+")\n", ProfileDefault); strings.Contains(got, password) {
			t.Errorf("the password of the same file is readable: %q", got)
		}
	}
}

// What the rule for empty settings must not open: the padded last line of
// wrapped base64 that happens to read as a name, and a value that stands
// below its name.
func TestPaddedLineIsNoEmptySetting(t *testing.T) {
	for _, tail := range []string{"ABC=", "abc=", "KEYNAME=", "secretkeyid="} {
		for _, lines := range []int{1, 2, 3} {
			var body []string
			for i := range lines {
				body = append(body, base64.StdEncoding.EncodeToString([]byte(testkit.Entropy(48, uint64(910+i)))))
			}
			enc := strings.Join(append(body, tail), "\n")
			for name, text := range map[string]string{
				"base64 output": "$ base64 key.bin\n" + enc + "\n$ done\n",
				"yaml block":    "data:\n  tls.key: |\n    " + strings.ReplaceAll(enc, "\n", "\n    ") + "\n  other: x\n",
				"quoted":        "TLS_KEY=\"" + enc + "\"\nOTHER=x\n",
				"pem":           testkit.PrivateKey("", enc) + "\n",
			} {
				eng, _ := newEngine(t, Config{})
				res, err := eng.Redact(text, ProfileSecretHeavy, store.Origin{Source: store.SourceFile})
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(res.Text, tail) || strings.Contains(res.Text, body[0][:20]) || testkit.Markers(res.Text) != 1 {
					t.Errorf("%s, %d lines and %s:\n%s", name, lines, tail, res.Text)
				}
			}
		}
	}
	// A value on the line below its name is hidden, and the name stays.
	for _, tc := range []struct{ name, value string }{
		{"API_KEY=", testkit.Entropy(40, 921)},
		{"DB_PASSWORD=", "correct-horse-battery"},
		{"AWS_SECRET_ACCESS_KEY=", base64.StdEncoding.EncodeToString([]byte(testkit.Entropy(30, 922)))},
	} {
		for _, p := range []Profile{ProfileDefault, ProfileSecretHeavy} {
			for _, above := range []string{"", "DEBUG=\n", "PORT=80\n"} {
				eng, _ := newEngine(t, Config{})
				res, err := eng.Redact(above+tc.name+"\n"+tc.value+"\nOTHER: x\n", p, store.Origin{Source: store.SourceFile})
				if err != nil {
					t.Fatal(err)
				}
				if got := marker.Pattern.ReplaceAllString(res.Text, "#"); got != above+tc.name+"\n#\nOTHER: x\n" {
					t.Errorf("%s: %s after %q: got %q", p, tc.name, above, res.Text)
				}
			}
		}
	}
}
