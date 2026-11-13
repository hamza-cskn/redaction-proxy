package detect

import (
	"encoding/base64"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// A base64 value that needed no padding is still standard base64: its
// redacted form keeps the padding its new length needs.
func TestRedactEncodedPadding(t *testing.T) {
	eng, _ := newEngine(t, Config{})
	value := "GITHUB_TOKEN=" + testkit.GitHub(1) + "\n" // 54 bytes: base64 without "="
	run := base64.StdEncoding.EncodeToString([]byte(value))
	if strings.Contains(run, "=") {
		t.Fatal("fixture needs a run without padding")
	}
	res, err := eng.RedactEncoded("data: "+run+"\n", ProfileSecretHeavy, store.Origin{Source: store.SourceFile})
	if err != nil {
		t.Fatal(err)
	}
	got := strings.TrimSuffix(strings.TrimPrefix(res.Text, "data: "), "\n")
	dec, err := base64.StdEncoding.DecodeString(got)
	if err != nil {
		t.Fatalf("redacted value is not standard base64: %v (%q)", err, got)
	}
	if m := marker.FindAll(string(dec)); len(m) != 1 || m[0].Type != marker.Token {
		t.Errorf("decoded value %q, want the token as a marker", dec)
	}
}
