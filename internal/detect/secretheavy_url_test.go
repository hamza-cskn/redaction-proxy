package detect

import (
	"strings"
	"testing"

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

// A URL that doesn't parse with a host is judged as a whole value, so a
// random-looking one is taken whole even with nothing secret in it; main's
// rule kept every value with "://" out of the entropy rule.
func TestSecretHeavyUnparsedURL(t *testing.T) {
	for _, line := range []string{
		"JDBC_URL=jdbc:postgresql://db.example.com:5432/app",
		"CONFIG=file:///home/user/projects/app/config.yaml",
	} {
		eng, _ := newEngine(t, Config{})
		res, err := eng.Redact(line, ProfileSecretHeavy, store.Origin{Source: store.SourceFile})
		if err != nil {
			t.Fatal(err)
		}
		testkit.Check(t, testkit.FalsePositive, res.Text == line, "%s redacted: %s", line, res.Text)
	}
}
