package detect

import (
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// Under the secret-heavy profile a URL keeps its scheme, host and port, so
// the host stays usable as an address; a random-looking part that can carry
// a secret (user name, path segment, query value, fragment) is redacted.
func TestSecretHeavyURLParts(t *testing.T) {
	hex := "8f3a9c2b7e1d4f6a9b0c5d2e7f1a3b4c"
	tok := testkit.Entropy(32, 21)
	for _, tc := range []struct {
		line, secret, keep string
	}{
		{"CALLBACK=https://example.com/hook/" + hex, hex, "https://example.com/hook/"},
		{"ENDPOINT=https://api.telegram.org/bot123456789:" + tok + "/sendMessage", tok, "https://api.telegram.org/"},
		{"PRESIGNED=https://bucket.s3.amazonaws.com/f?X-Amz-Signature=" + hex + hex, hex, "https://bucket.s3.amazonaws.com/f?X-Amz-Signature="},
		{"FEED=https://example.com/feed?key=" + tok, tok, "https://example.com/feed?key="},
		{"SHARE=https://example.com/s/" + tok + "#frag", tok, "https://example.com/s/"},
		{"GIT_REMOTE=https://" + tok + "@git.example.org/org/repo.git", tok, "@git.example.org/org/repo.git"},
		{"NOTE_URL=https://example.com/#" + tok, tok, "https://example.com/#"},
		// A URL that doesn't parse as one is judged as a whole value.
		{"JDBC_URL=jdbc:postgresql://db.example.com:5432/app?user=app&ssl=" + tok, tok, "JDBC_URL="},
	} {
		eng, _ := newEngine(t, Config{})
		res, err := eng.Redact(tc.line, ProfileSecretHeavy, store.Origin{Source: store.SourceFile})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(res.Text, tc.secret) || !strings.Contains(res.Text, tc.keep) {
			t.Errorf("%s\n  got  %s\n  want %q kept, the secret gone", tc.line, res.Text, tc.keep)
		}
	}
	// Nothing random-looking: the URL stays as it is.
	eng, _ := newEngine(t, Config{})
	for _, line := range []string{"HOMEPAGE=https://example.com/docs/getting-started", "API=https://api.example.com:8443/v1/items?page=2"} {
		if res, _ := eng.Redact(line, ProfileSecretHeavy, store.Origin{Source: store.SourceFile}); res.Text != line {
			t.Errorf("%s redacted: %s", line, res.Text)
		}
	}
}

// What a parameter with a secret's name is given is one whatever it looks like, as
// behind the name on a line of its own, and so is a passphrase in the path. An
// address was searched for random-looking parts alone, and those have no blanks.
func TestSpelledSecretInAnAddress(t *testing.T) {
	phrase := strings.Join([]string{"hazel", "velvet", "pepper", "pumpkin"}, " ")
	short := "hun" + "ter2"
	for _, tc := range []struct{ line, secret, want string }{
		{"CALLBACK=https://api.shop.com/v1/hook?token=VALUE", phrase, "CALLBACK=https://api.shop.com/v1/hook?token=<token>"},
		{"CALLBACK=\"https://api.shop.com/v1/hook?id=7&access_token=VALUE&page=2\" # the shop's", phrase, "CALLBACK=\"https://api.shop.com/v1/hook?id=7&access_token=<token>&page=2\" # the shop's"},
		{"CALLBACK=https://api.shop.com/v1/hook?token=VALUE", short, "CALLBACK=https://api.shop.com/v1/hook?token=<token>"},
		{"CALLBACK=https://api.shop.com/v1/hook?key=VALUE", short, "CALLBACK=https://api.shop.com/v1/hook?key=<token>"},
		{"SOCKET=wss://live.shop.com/?client_secret=VALUE", phrase, "SOCKET=wss://live.shop.com/?client_secret=<token>"},
		{"HOOK=https://api.shop.com/v1/hook/VALUE", phrase, "HOOK=https://api.shop.com/v1/hook/<token>"},
		{"HOOK='https://api.shop.com/v1/hook/VALUE/orders'", phrase, "HOOK='https://api.shop.com/v1/hook/<token>/orders'"},
		{"HOOK=https://api.shop.com/v1/hook/VALUE", "Hazel-7 velvet " + "pepper's 42", "HOOK=https://api.shop.com/v1/hook/<token>"},
		{"HOOK=https://api.shop.com/v1/hook#VALUE", phrase, "HOOK=https://api.shop.com/v1/hook#<token>"},
	} {
		res, _ := redactFresh(t, Config{}, strings.Replace(tc.line, "VALUE", tc.secret, 1)+"\n", ProfileSecretHeavy)
		if got := marker.Pattern.ReplaceAllString(res.Text, "<token>"); got != tc.want+"\n" {
			t.Errorf("%s with %q: got %q, want %q", tc.line, tc.secret, got, tc.want)
		}
	}
	// A phrase in a path has no name that says what it is: it is hidden there
	// alone, and stays where the project says the same.
	res, _ := redactFresh(t, Config{}, "HOOK=https://api.shop.com/v1/hook/"+phrase+"\nTITLE="+phrase+"\n", ProfileSecretHeavy)
	if strings.Count(res.Text, phrase) != 1 {
		t.Errorf("a phrase in a path and in another line: %q", res.Text)
	}
	// Places of files, settings and what stands for a value.
	for _, line := range []string{
		"DOCS=https://wiki.shop.com/pages/Shared Documents/Price list.pdf",
		"DOCS=https://wiki.shop.com/files/Price list of 2024.pdf",
		"SHARE=smb://files.shop.com/Orders of this week/All open ones",
		"APP=file:///C:/Program Files/My very own App/run.exe",
		"LINK=https://chat.shop.com/send?text=Check out our new app",
		"DB=mongodb://db.shop.com/orders?authSource=admin&authMechanism=PLAIN&replicaSet=main",
		"JDBC=jdbc:mysql://db.shop.com/orders?allowPublicKeyRetrieval=true&passwordCharacterEncoding=utf8",
		"API=https://api.shop.com/v1?token=${API_TOKEN}&page=2",
		"API=https://api.shop.com/v1?token=<your token>",
		"API=https://api.shop.com/v1?token={token}",
		"API=https://api.shop.com/v1?token=&page=2",
		"TLS=https://api.shop.com/v1?key=/etc/ssl/shop.key",
		"CACHE=https://api.shop.com/v1?token_ttl=3600&token_type=bearer",
	} {
		if res, _ := redactFresh(t, Config{}, line+"\n", ProfileSecretHeavy); res.Text != line+"\n" {
			t.Errorf("%s became %s", line, res.Text)
		}
	}
}

// A value with "://" that net/url can't take as a URL with a host (a
// socket path, a file, several hosts, a JDBC URL) is still a URL: its
// scheme, hosts, ports and plain path stay, as on main, where nothing with
// "://" went to the entropy rule.
func TestSecretHeavyUnparsedURL(t *testing.T) {
	for _, line := range []string{
		"JDBC_URL=jdbc:postgresql://db.example.com:5432/app",
		"CONFIG=file:///home/user/projects/app/config.yaml",
		"DOCKER_HOST=unix:///var/run/docker.sock",
		"DB=sqlite:///var/lib/app/data.db",
		"F=file:///home/u/project/config.yaml",
		"MONGO=mongodb://h1.example.com:27017,h2.example.com:27017/db?replicaSet=rs0",
		"JDBC2=jdbc:postgresql://db.example.com:5432/application_database?sslmode=require",
	} {
		eng, _ := newEngine(t, Config{})
		res, err := eng.Redact(line, ProfileSecretHeavy, store.Origin{Source: store.SourceFile})
		if err != nil {
			t.Fatal(err)
		}
		testkit.Check(t, testkit.Works, res.Text == line, "%s redacted: %s", line, res.Text)
	}
	// An internal host name is still a host name.
	eng, _ := newEngine(t, Config{})
	res, _ := eng.Redact("JDBC=jdbc:mysql://db.internal:3306/app", ProfileSecretHeavy, store.Origin{Source: store.SourceFile})
	if !strings.HasPrefix(res.Text, "JDBC=jdbc:mysql://") || !strings.HasSuffix(res.Text, ":3306/app") || strings.Contains(res.Text, "db.internal") {
		t.Errorf("jdbc with an internal host: %s", res.Text)
	}
	// A secret in such a URL is still redacted.
	tok, pw := testkit.Entropy(32, 22), "Mg-"+testkit.Entropy(21, 23)
	for _, tc := range []struct{ line, secret, keep string }{
		{"MONGO=mongodb://app:" + pw + "@h1.example.com,h2.example.com/db", pw, "MONGO=mongodb://app:"},
		{"JDBC=jdbc:mysql://db.example.com:3306/app?user=app&password=" + tok, tok, "JDBC=jdbc:mysql://db.example.com:3306/app?user=app&password="},
		{"F=file:///home/u/" + tok + "/config.yaml", tok, "F=file:///home/u/"},
		{"U=https://host.example.com/%zz/" + tok, tok, "U=https://host.example.com/%zz/"},
		{"MONGO=mongodb://h1.example.com:27017,h2.example.com:27017/db?replicaSet=rs0&token=" + tok, tok, "h2.example.com:27017/db?replicaSet=rs0&token="},
	} {
		eng, _ := newEngine(t, Config{})
		res, _ := eng.Redact(tc.line, ProfileSecretHeavy, store.Origin{Source: store.SourceFile})
		if strings.Contains(res.Text, tc.secret) || !strings.Contains(res.Text, tc.keep) {
			t.Errorf("%s\n  got  %s\n  want %q kept, the secret gone", tc.line, res.Text, tc.keep)
		}
	}
}

// A path segment of words (a slug, a file name) isn't random however long:
// it stays. A token with hyphens or underscores in it is still one.
func TestSecretHeavyURLSlugs(t *testing.T) {
	for _, line := range []string{
		"DOC=https://example.com/docs/getting-started-with-kubernetes",
		"IMG=https://cdn.example.com/assets/application-bundle.min.js",
		"REGISTRY=https://registry.example.com/v2/library/postgresql-client/manifests/latest",
		"S3=s3://my-bucket-name/path/to/some-object-key-2024.tar.gz",
		"REPO=https://github.com/kubernetes-sigs/controller-runtime",
		"DL=https://example.com/releases/download/v1.2.3/Release_Notes_For_Version-2024.pdf",
	} {
		eng, _ := newEngine(t, Config{})
		res, _ := eng.Redact(line, ProfileSecretHeavy, store.Origin{Source: store.SourceFile})
		if res.Text != line {
			t.Errorf("%s redacted: %s", line, res.Text)
		}
	}
	for _, tok := range []string{
		testkit.Entropy(12, 31) + "-" + testkit.Entropy(10, 32) + "_" + testkit.Entropy(12, 33),
		testkit.B64URL("\xfb\xef\xbe" + testkit.Entropy(24, 34) + "\xff\xfe"),
		"0f8fad5b-d9cb-469f-a165-70867728950e",
		testkit.GitHub(35),
		"xkqzvbn-plmrtws-qhzkvwx-mbvncxz",
		"KQZXwPbMvRtL-nHgSdFjKaPq",
	} {
		line := "CALLBACK=https://example.com/hook/" + tok + "/run"
		eng, _ := newEngine(t, Config{})
		res, _ := eng.Redact(line, ProfileSecretHeavy, store.Origin{Source: store.SourceFile})
		if strings.Contains(res.Text, tok) || !strings.Contains(res.Text, "CALLBACK=https://example.com/hook/") {
			t.Errorf("%s\n  got %s", line, res.Text)
		}
	}
}

// A value found in percent-encoded text takes the whole encoded run, a
// random part of a URL too, so an escape can't split a value from its
// rest (the assignment rule stops at "&").
func TestSecretHeavyURLPercentEncodedPart(t *testing.T) {
	tok := testkit.Entropy(32, 36)
	line := "U=https://host.example.com/a?x=" + tok + "%3D%3D"
	eng, _ := newEngine(t, Config{})
	res, _ := eng.Redact(line, ProfileSecretHeavy, store.Origin{Source: store.SourceFile})
	if strings.Contains(res.Text, tok) {
		t.Errorf("%s\n  got %s", line, res.Text)
	}
	for _, p := range []Profile{ProfileSecretHeavy, ProfileDefault} {
		line := "X=password%3DTr0ub4dor%263xyz"
		eng, _ := newEngine(t, Config{})
		res, _ := eng.Redact(line, p, store.Origin{Source: store.SourceFile})
		if strings.Contains(res.Text, "Tr0ub4dor") || strings.Contains(res.Text, "3xyz") {
			t.Errorf("%s: %s", p, res.Text)
		}
	}
}

// A URL under a secret-like name (a webhook, a DSN) keeps its scheme and
// host like any other, so curl can still use it: its random-looking parts
// are the secret. One with no such part is a secret as a whole, as its
// name says.
func TestSecretHeavyURLUnderSecretName(t *testing.T) {
	tok := testkit.Entropy(32, 37)
	for _, tc := range []struct{ line, secret, keep string }{
		{"SLACK_WEBHOOK_URL=https://hooks.slack.com/services/T04ABCDEFGH/B07ABCDEFGH/" + tok[:24], tok[:24], "SLACK_WEBHOOK_URL=https://hooks.slack.com/services/"},
		{"OPS_WEBHOOK_URL=https://hooks.corp.test/services/hook/" + tok, tok, "OPS_WEBHOOK_URL=https://hooks.corp.test/services/hook/"},
		{"  ops_webhook: https://hooks.corp.test/services/hook/" + tok, tok, "ops_webhook: https://hooks.corp.test/services/hook/"},
		{"SENTRY_DSN=https://" + tok + "@o1.ingest.example/42", tok, "@o1.ingest.example/42"},
		{"AUTH_CALLBACK=https://example.com/cb?state=" + tok, tok, "AUTH_CALLBACK=https://example.com/cb?state="},
	} {
		eng, _ := newEngine(t, Config{})
		res, err := eng.Redact(tc.line, ProfileSecretHeavy, store.Origin{Source: store.SourceFile})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(res.Text, tc.secret) || !strings.Contains(res.Text, tc.keep) {
			t.Errorf("%s\n  got  %s\n  want %q kept, the secret gone", tc.line, res.Text, tc.keep)
		}
	}
	eng, _ := newEngine(t, Config{})
	line := "WEBHOOK_URL=https://example.com/hook/abc123"
	if res, _ := eng.Redact(line, ProfileSecretHeavy, store.Origin{Source: store.SourceFile}); strings.Contains(res.Text, "abc123") || strings.Contains(res.Text, "example.com") {
		t.Errorf("%s: %s", line, res.Text)
	}
}
