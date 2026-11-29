package detect

import (
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// Ported from the legacy proxy's test/sensitive-text-policy.test.mjs and
// test/reversible-texts.test.mjs (user-defined secrets are declared secrets
// in the new design, D-64). Restoring markers in responses is superseded by
// D-21, so only the outbound half is ported.

func TestLegacyDeclaredRejectsSingleASCIIAndBlank(t *testing.T) {
	for c := 0; c <= 127; c++ {
		if _, _, err := ValidateDeclared([]string{string(rune(c))}); err == nil {
			t.Errorf("ASCII %d accepted", c)
		}
	}
	for _, v := range []string{"", " ", "\t\n", "   ", "x__redacted_y"} {
		if _, _, err := ValidateDeclared([]string{v}); err == nil {
			t.Errorf("%q accepted", v)
		}
	}
	if _, _, err := ValidateDeclared([]string{"sensitive-private-example", "A"}); err == nil || strings.Contains(err.Error(), "sensitive-private-example") {
		t.Fatalf("error must reject the list without echoing entries: %v", err)
	}
}

func TestLegacyDeclaredShortEntriesStayValid(t *testing.T) {
	values := []string{"ab", "[R", "é", "🔒", " a ", "a\n", "\x00a", "ab  cd", "abcde"}
	got, short, err := ValidateDeclared(append(slices.Clone(values), "ab"))
	if err != nil || !slices.Equal(got, values) {
		t.Fatalf("got %q, %v", got, err)
	}
	if want := []int{0, 1, 2, 3, 4, 5, 6, 9}; !slices.Equal(short, want) {
		t.Fatalf("short entries %v, want %v", short, want)
	}
}

func declaredEngine(t *testing.T, values ...string) *Engine {
	t.Helper()
	e := engines(t)()
	for _, v := range values {
		if _, err := e.store.Register(v, marker.Declared, store.Origin{Source: store.SourceFile, Ref: "declared"}); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

func TestLegacyDeclaredTextsAndAllTypes(t *testing.T) {
	custom := []string{"private-service", "private-service-production", "line one\nline two", "literal.*$value"}
	e := declaredEngine(t, custom...)
	token := "ghp_" + strings.Repeat("Ab12", 9)
	jwt := testkit.JWT(`{"alg":"HS256"}`, `{"sub":"example"}`, "signature")
	pem := testkit.PrivateKey("", "QUJDREVGRw==")
	in := token + "\n" + jwt + "\n" + pem + "\nhttp://alice:password@10.20.30.40/api\n" + strings.Join(custom, "\n") + "\nPRIVATE-SERVICE"
	res, err := e.Redact(in, ProfileDefault, store.Origin{Source: store.SourceSandbox, InSandbox: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range append([]string{token, jwt, pem, ":password@", "10.20.30.40"}, custom...) {
		if strings.Contains(res.Text, v) {
			t.Errorf("%q survived", v)
		}
	}
	for _, typ := range []string{"token", "jwt", "privatekey", "password", "ip", "declared"} {
		if !strings.Contains(standin.Markers(e.store, res.Text), "__redacted_"+typ+"_") {
			t.Errorf("no %s marker in %q", typ, res.Text)
		}
	}
	if !strings.Contains(res.Text, "PRIVATE-SERVICE") {
		t.Error("matching must be case-sensitive")
	}
	again, _ := e.Redact(in, ProfileDefault, store.Origin{Source: store.SourceSandbox})
	if again.Text != res.Text {
		t.Error("markers are not persistent")
	}
}

func TestLegacyDeclaredOverlapAndJSONEscapes(t *testing.T) {
	token := "ghp_" + strings.Repeat("Ab12", 9)
	custom := []string{"private-service", "private-service-production", "line one\nline two", "literal.*$value"}
	e := declaredEngine(t, append(slices.Clone(custom), token, "password")...)
	content := custom[1] + " " + custom[2] + " " + custom[3] + " " + token + " http://alice:password@host"
	in := testkit.NestedArgs(content)
	res, err := e.Redact(in, ProfileDefault, store.Origin{Source: store.SourceSandbox})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.Text, "-production") || strings.Contains(res.Text, "line one") || strings.Contains(res.Text, token) {
		t.Fatalf("longest match must win and escapes must not hide values: %q", res.Text)
	}
	if again, _ := e.Redact(res.Text, ProfileDefault, store.Origin{Source: store.SourceSandbox}); again.Text != res.Text {
		t.Fatal("markers must not be masked again")
	}
}

func TestLegacyDeclaredShortLiteralsKeepMarkersIntact(t *testing.T) {
	token := "ghp_" + strings.Repeat("Ab12", 9)
	phrase := "private phrase " + token + " end"
	e := declaredEngine(t, phrase, "[R", "IP", "REDACTED", "ip", "redacted")
	in := phrase + " [R IP REDACTED 10.20.30.40"
	res, err := e.Redact(in, ProfileDefault, store.Origin{Source: store.SourceSandbox})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.Text, "private phrase") || strings.Contains(res.Text, "10.20.30.40") {
		t.Fatalf("got %q", res.Text)
	}
	// Short declared values such as "ip" and "redacted" occur inside marker
	// syntax; registered markers are never matched (D-80).
	for _, m := range marker.FindAll(res.Text) {
		if !e.store.Registered(m.ID) {
			t.Fatalf("marker %s damaged in %q", m.ID, res.Text)
		}
	}
	if again, _ := e.Redact(res.Text, ProfileDefault, store.Origin{Source: store.SourceSandbox}); again.Text != res.Text {
		t.Fatalf("redacting again changed it:\n%q\n%q", res.Text, again.Text)
	}
}
