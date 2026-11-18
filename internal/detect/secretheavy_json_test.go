package detect

import (
	"encoding/base64"
	"strings"
	"testing"

	"redactproxy/internal/store"
)

// kubectl get secret -o json: under the secret-heavy profile a base64
// value is a secret whatever its key, as in the YAML form, where
// secret-heavy-yaml takes it.
func TestSecretHeavyJSONSecretData(t *testing.T) {
	b := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	vals := []string{"letmein-2024", "db-prod-01:5432", "hunter2hunter2"}
	out := `{
    "apiVersion": "v1",
    "data": {
        "api": "` + b(vals[0]) + `",
        "conn": "` + b(vals[1]) + `",
        "password": "` + b(vals[2]) + `"
    },
    "kind": "Secret",
    "metadata": {
        "name": "db",
        "namespace": "default",
        "resourceVersion": "1234567890",
        "uid": "6f1c2a9e-1b2c-4d5e-8f90-123456789abc"
    },
    "type": "Opaque"
}
`
	eng, _ := newEngine(t, Config{})
	res, err := eng.Redact(out, ProfileSecretHeavy, store.Origin{Source: store.SourceSandbox})
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range vals {
		if strings.Contains(res.Text, b(v)) {
			t.Errorf("%q left in clear:\n%s", v, res.Text)
		}
	}
	for _, keep := range []string{`"name": "db"`, `"namespace": "default"`, `"resourceVersion": "1234567890"`, `"type": "Opaque"`, `"kind": "Secret"`} {
		if !strings.Contains(res.Text, keep) {
			t.Errorf("%s redacted:\n%s", keep, res.Text)
		}
	}
	// The default profile is unchanged: an ordinary JSON value stays (a
	// fresh store: the one above knows the value now).
	eng, _ = newEngine(t, Config{})
	res, _ = eng.Redact(`{"blob": "`+b("letmein-2024")+`"}`, ProfileDefault, store.Origin{Source: store.SourceSandbox})
	if !strings.Contains(res.Text, b("letmein-2024")) {
		t.Errorf("default profile redacted a base64 value: %s", res.Text)
	}
}
