package detect

import (
	"regexp"
	"strings"
	"testing"

	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// codeSettings is a settings file that is code, ignored by git, that the user let the
// sandbox have. «…» stands around each secret; all else is what the program needs.
type codeSettings struct {
	name, text string
}

func (c codeSettings) read(t *testing.T, paranoid bool) (users, sandbox string, secrets []string) {
	t.Helper()
	for _, m := range regexp.MustCompile(`«([^»]*)»`).FindAllStringSubmatch(c.text, -1) {
		secrets = append(secrets, m[1])
	}
	users = strings.NewReplacer("«", "", "»", "").Replace(c.text)
	e, _ := newEngine(t, Config{SecretCode: []string{c.name}, Paranoid: paranoid})
	res, err := e.RedactFile(c.name, users, ProfileDefault, store.Origin{Source: store.SourceFile, Ref: c.name})
	if err != nil {
		t.Fatal(err)
	}
	return users, res.Text, secrets
}

var markerInTextRE = regexp.MustCompile(`__redacted_[a-z]+_[0-9a-f]{32}__`)

// check: the sandbox has no secret, and each line of the file is the user's, with a marker
// or a stand-in of a key's shape where a secret stood, and nowhere else.
func (c codeSettings) check(t *testing.T) {
	t.Helper()
	users, sandbox, secrets := c.read(t, false)
	for _, s := range secrets {
		if strings.Contains(sandbox, s) {
			t.Errorf("%s: the sandbox reads the secret %q", c.name, s)
		}
	}
	marked, has := strings.Split(c.text, "\n"), strings.Split(sandbox, "\n")
	if len(marked) != len(has) {
		t.Fatalf("%s has %d lines in the sandbox, not %d:\n%s", c.name, len(has), len(marked), sandbox)
	}
	for i, line := range strings.Split(users, "\n") {
		want := "^" + regexp.QuoteMeta(marked[i]) + "$"
		want = regexp.MustCompile(`«[^»]*»`).ReplaceAllString(want, `(?:__redacted_[a-z]+_[0-9a-f]{32}__|facade[A-Za-z0-9]+)`)
		if !regexp.MustCompile(want).MatchString(has[i]) {
			t.Errorf("%s, line %d:\n  the user has  %s\n  the sandbox   %s", c.name, i+1, line, has[i])
		}
	}
}

// The values of a settings file that is code are a secret file's, and its code is code. In
// the shape of netbox's configuration.py: a password deep under names, a key with signs in
// it, a pepper under a number, weak passwords under the names that say what they are, and
// what is commented out. The module paths, hosts and switches that Django starts with stay.
func TestSettingsInPythonThatTheUserLetIn(t *testing.T) {
	db, redis, django, pepper, old := testkit.Entropy(24, 9101), testkit.Entropy(24, 9102), "x7#Rq"+testkit.Entropy(20, 9103)+"!p(2m@"+testkit.Entropy(18, 9104)+"^&d", testkit.Entropy(60, 9105), testkit.Entropy(24, 9106)
	codeSettings{"netbox/netbox/configuration.py", `#########################
#   Required settings   #
#########################

# This is a list of valid fully-qualified domain names (FQDNs) for the NetBox server.
#
# Example: ALLOWED_HOSTS = ['netbox.example.com', 'www.example.com']
ALLOWED_HOSTS = ['localhost', '127.0.0.1']

# PostgreSQL database configuration. See the Django documentation for a complete list of available parameters:
#   https://docs.djangoproject.com/en/stable/ref/settings/#databases
DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.postgresql',  # Database engine
        'NAME': 'netbox',         # Database name
        'USER': 'netbox',         # PostgreSQL username
        'PASSWORD': '«` + db + `»',     # PostgreSQL password
        # 'PASSWORD': '«` + old + `»',
        'HOST': 'localhost',      # Database server
        'PORT': '',               # Database port (leave blank for default)
        'CONN_MAX_AGE': 300,      # Max database connection age
    }
}

REDIS = {
    'tasks': {
        'HOST': 'localhost',
        'PORT': 6379,
        'USERNAME': '',
        'PASSWORD': '«` + redis + `»',
        'DATABASE': 0,
        'SSL': False,
    },
    'caching': {
        'HOST': 'localhost',
        'PORT': 6379,
        'PASSWORD': "«kedi12»",
        'DATABASE': 1,
    }
}

# This key is used for secure generation of random numbers and strings. It must never be exposed outside of this file.
SECRET_KEY = '«` + django + `»'
# the key before: «` + old + `»

API_TOKEN_PEPPERS = {1: '«` + pepper + `»'}
OLD_PEPPERS = {
    2: '«kedi12»',
}
SESSION_SECRETS = ['«Winter2024!»', "«correct horse battery»"]

#########################
#   Optional settings   #
#########################

ADMINS = [
    # ('John Doe', 'jdoe@example.com'),
]
AUTH_PASSWORD_VALIDATORS = [
    {
        'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator',
        'OPTIONS': {'min_length': 12},
    },
]
BASE_PATH = 'netbox/'
CORS_ORIGIN_REGEX_WHITELIST = [r'^(https?://)?(\w+\.)?example\.com$']
DEFAULT_LANGUAGE = 'en-us'
EMAIL = {
    'SERVER': 'localhost',
    'PORT': 25,
    'USERNAME': '',
    'PASSWORD': '',
    'FROM_EMAIL': '',
}
LOGIN_REQUIRED = True
MEDIA_ROOT = '/opt/netbox/netbox/media'
REMOTE_AUTH_BACKEND = 'netbox.authentication.RemoteUserBackend'
REMOTE_AUTH_HEADER = 'HTTP_REMOTE_USER'
REMOTE_AUTH_USER_EMAIL = 'HTTP_REMOTE_USER_EMAIL'
SESSION_COOKIE_NAME = 'sessionid'
STORAGE_BACKEND = os.environ.get('STORAGE_BACKEND', 'storages.backends.s3boto3.S3Boto3Storage')
LDAP_BIND_PASSWORD = os.environ.get('LDAP_BIND_PASSWORD', '«kedi12»')
TIME_ZONE = 'UTC'
DATE_FORMAT = 'N j, Y'
`}.check(t)
}

// In the shape of the two files of nestjs-realworld-example-app, and of a config.js.
func TestSettingsInTypeScriptThatTheUserLetIn(t *testing.T) {
	jwt, db := testkit.Entropy(48, 9111), testkit.Entropy(24, 9112)
	codeSettings{"src/config.ts", "export const SECRET = '«" + jwt + "»';\nexport const EXPIRES: string = '1h';\n"}.check(t)
	codeSettings{"src/mikro-orm.config.ts", `import { defineConfig } from '@mikro-orm/mysql';
import { SqlHighlighter } from '@mikro-orm/sql-highlighter';
import { entities } from './entities.generated';

export default defineConfig({
  host: 'localhost',
  port: 3306,
  user: 'root',
  password: '«` + db + `»',
  // password: '«kedi12»',
  dbName: 'nestjsrealworld',
  entities,
  debug: true,
  highlighter: new SqlHighlighter(),
  dynamicImportProvider: id => import(id),
});
`}.check(t)
	codeSettings{"app/src/config.js", `'use strict';
const path = require('path');

module.exports = {
    server: {
        listen: { ip: '0.0.0.0', port: process.env.PORT || 3000 },
        cors: { origin: '*', methods: ['GET', 'POST'] },
        ssl: { cert: path.join(__dirname, '../ssl/cert.pem'), key: path.join(__dirname, '../ssl/key.pem') },
    },
    jwt: {
        key: process.env.JWT_KEY || '«` + jwt + `»',
        exp: process.env.JWT_EXP || '1h',
    },
    host: {
        protected: true,
        users: [
            { username: 'admin', password: '«kedi12»', displayname: 'Admin', allowedRooms: ['*'] },
        ],
    },
    api: {
        keySecret: process.env.API_KEY_SECRET || '«mirotalkp2p_default_secret»',
        allowed: { stats: true, meeting: true },
    },
    ui: { theme: 'dark', logo: '../images/logo.svg', title: ` + "`MiroTalk ${process.env.NAME || 'P2P'}`" + ` },
};
`}.check(t)
}

func TestSettingsInPHPThatTheUserLetIn(t *testing.T) {
	db, salt := testkit.Entropy(24, 9121), testkit.Entropy(64, 9122)
	codeSettings{"config/env.php", `<?php

// Environment specific application configuration

return function (array $settings): array {
    $settings['db']['host'] = 'localhost';
    $settings['db']['database'] = 'slim_skeleton_dev';
    $settings['db']['username'] = 'root';
    $settings['db']['password'] = '«` + db + `»';
    // $settings['db']['password'] = '«kedi12»';
    $settings['db']['collation'] = 'utf8mb4_unicode_ci';
    $settings['mail'] = [
        'driver' => env('MAIL_DRIVER', 'smtp'),
        'password' => env('MAIL_PASSWORD', '«kedi12»'),
        'class' => App\Mail\Transport::class,
        'handler' => 'App\\Mail\\SmtpHandler',
    ];
    define('AUTH_SALT', '«` + salt + `»');
    define('DB_CHARSET', 'utf8mb4');
    $settings['error']['display_error_details'] = true;

    return $settings;
};
`}.check(t)
}

func TestSettingsInRubyThatTheUserLetIn(t *testing.T) {
	base, db := testkit.Entropy(64, 9131), testkit.Entropy(24, 9132)
	codeSettings{"config/initializers/local.rb", `# Be sure to restart your server when you modify this file.
Rails.application.configure do
  config.secret_key_base = '«` + base + `»'
  config.cache_store = :memory_store
  config.action_mailer.smtp_settings = {
    address: 'localhost',
    port: 1025,
    user_name: 'shop',
    :password => "«kedi12»",
    authentication: :plain,
  }
  config.database = { adapter: 'postgresql', host: ENV.fetch('DB_HOST', 'localhost'), password: '«` + db + `»' }
  config.time_zone = 'Europe/Berlin'
  config.active_job.queue_adapter = ActiveJob::QueueAdapters::SidekiqAdapter
end
ENV['SECRET_KEY_BASE'] ||= '«` + base + `»'
`}.check(t)
}

// What still shows, and is written down: a weak password under a name that says nothing, or
// under none. One that looks random is hidden there too.
func TestSettingsInCodeUnderANameThatSaysNothing(t *testing.T) {
	random := testkit.Entropy(32, 9141)
	users, sandbox, _ := codeSettings{"settings/local.py", "MAGIC = 'kedi12'\nconnect('shop', 'kedi12')\nOTHER = '" + random + "'\nconnect('shop', '" + random + "')\n"}.read(t, false)
	if strings.Contains(sandbox, random) {
		t.Errorf("a value that looks random shows:\n%s", sandbox)
	}
	testkit.Check(t, testkit.Leak, !strings.Contains(sandbox, "kedi12"), "a weak password under a name that says nothing shows, of:\n%s", users)
}

// A file that is not read as code is a secret file as a whole, as a .env is.
func TestSettingsInCodeThatDoesNotRead(t *testing.T) {
	_, sandbox, _ := codeSettings{"settings/local.py", "MAGIC = 'kedi12\nPASSWORD = kedi12\n"}.read(t, false)
	if !markerInTextRE.MatchString(sandbox) || strings.Contains(sandbox, "PASSWORD = kedi12") {
		t.Errorf("the sandbox reads:\n%s", sandbox)
	}
}

// A code file that the user didn't let in is read as before.
func TestCodeThatIsNoSettingsFileOfTheUsers(t *testing.T) {
	e, _ := newEngine(t, Config{SecretCode: []string{"settings/local.py"}})
	const text = "OLD_PEPPERS = {\n    2: 'kedi12',\n}\n"
	res, err := e.RedactFile("settings/other.py", text, ProfileDefault, store.Origin{Source: store.SourceFile, Ref: "settings/other.py"})
	if err != nil || res.Text != text {
		t.Errorf("%q, %v", res.Text, err)
	}
}
