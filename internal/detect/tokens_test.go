package detect

import (
	"encoding/binary"
	"hash/fnv"
	"math/rand/v2"
	"strings"
	"testing"

	"redactproxy/internal/store"
)

// The counts are Betterleaks' own test cases for its tokenizer
// (internal/tokenizer/tokenizer_test.go, MIT), which it made with
// tiktoken-go v0.1.8.
func TestTokenCount(t *testing.T) {
	cases := []struct {
		in   string
		want int
	}{
		{"", 0},
		{"MIGRATE_HELM_2TO3", 9},
		{"linkedinX9qB2mK7pR4zT8", 15},
		{"this-is-a-long-readable-placeholder-value", 7},
		{"ghp_aB3dE5fG7hI9jK1mN3pQ5rS7tU9vW1xY3zA5", 38},
		{"line one\r\nline two\n\nline three", 8},
		{"<|endoftext|>", 7},
		{"こんにちは世界", 4},
		{"🔐 secrets café", 5},
		{strings.Repeat("a", 1_000), 125},
	}
	for _, c := range cases {
		if got := tokenCount(c.in); got != c.want {
			t.Errorf("tokenCount(%q) = %d, want %d", c.in, got, c.want)
		}
	}

	// Betterleaks' compatibility corpus: 2000 random strings of letters,
	// digits, signs, white space and other scripts, and one digest of
	// their counts.
	inputs := make([]string, 0, 2010)
	for _, c := range cases {
		inputs = append(inputs, c.in)
	}
	random := rand.New(rand.NewPCG(0x5eed, 0xc0ffee))
	alphabet := []rune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-./:+ =\r\n世界🔐é")
	for range 2_000 {
		value := make([]rune, random.IntN(128))
		for i := range value {
			value[i] = alphabet[random.IntN(len(alphabet))]
		}
		inputs = append(inputs, string(value))
	}
	digest := fnv.New64a()
	var count [8]byte
	for _, in := range inputs {
		binary.LittleEndian.PutUint64(count[:], uint64(tokenCount(in)))
		digest.Write(count[:])
	}
	if got := digest.Sum64(); got != 0x5183dc9c07b70cf4 {
		t.Errorf("digest of the counts = %#x, want 0x5183dc9c07b70cf4", got)
	}
}

func TestCl100kVocabulary(t *testing.T) {
	if n := len(cl100kRanks()); n != 100_256 {
		t.Errorf("%d tokens, want 100256", n)
	}
}

func TestTextLike(t *testing.T) {
	for v, want := range map[string]bool{
		"meta.diff.header.to-file":                 true,
		"TransientService":                         true,
		"cancellation-source":                      true,
		"correct-horse-battery-staple":             true, // the cost: a secret that is words
		"a4f892f94d72767f62318f50d6b32cc9":         false,
		"cFtFZVYWlp9f55t7l5uCtbCrAvW68m+58h2hJ487": false,
		"89a50d7d-33b1-19c0-c2a6-4cdebf86ea5f":     false,
		"emriczrksxb9pmzt":                         false,
		"839172645501":                             false, // digits are three to a token
		strings.Repeat("word ", 60):                false, // too long to judge
		"":                                         false,
	} {
		if got := textLike(v); got != want {
			t.Errorf("textLike(%q) = %v, want %v", v, got, want)
		}
	}
}

func BenchmarkTextLike(b *testing.B) {
	cl100kRanks()
	for name, v := range map[string]string{
		"name":   "meta.diff.header.to-file",
		"hex32":  "a4f892f94d72767f62318f50d6b32cc9",
		"base64": "cFtFZVYWlp9f55t7l5uCtbCrAvW68m+58h2hJ487",
	} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				textLike(v)
			}
		})
	}
}

// A name under a key, token or secret's key is hidden there and is no
// known value: the user's own source stays as it is. A random value is
// matched everywhere, and so is a password with a digit in it. In a
// secret file and in paranoid mode the name is matched everywhere too.
func TestNameUnderTokenKey(t *testing.T) {
	file := store.Origin{Source: store.SourceFile}
	for _, c := range []struct{ text, name string }{
		{`provide: { token: 'TransientService' }`, "TransientService"},
		{`"auth": "admin.auth.components"`, "admin.auth.components"},
		{`<apiKey>wildcard-tls-cert</apiKey>`, "wildcard-tls-cert"},
		{"- name: AUTH_TOKEN\n  value: cancellation-source\n", "cancellation-source"},
		{`SECRET_KEY = "Summer2024!"`, "Summer2024!"}, // the cost: a secret that reads as text
	} {
		elsewhere := "see " + c.name + " for the details"
		e, st := newEngine(t, Config{})
		res, err := e.Redact(c.text, ProfileDefault, file)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(res.Text, c.name) {
			t.Errorf("%s is in clear where it was found: %q", c.name, res.Text)
		}
		if !unmatched(t, st, c.name) || everyPath(t, e, elsewhere) {
			t.Errorf("%s is matched everywhere", c.name)
		}
		for _, w := range []struct {
			cfg Config
			p   Profile
		}{{paranoid, ProfileDefault}, {Config{}, ProfileSecretHeavy}} {
			e, st = newEngine(t, w.cfg)
			if _, err := e.Redact(c.text, w.p, file); err != nil {
				t.Fatal(err)
			}
			if unmatched(t, st, c.name) || !everyPath(t, e, elsewhere) {
				t.Errorf("%+v, %v: %s is not matched everywhere", w.cfg, w.p, c.name)
			}
		}
	}
	for _, c := range []struct{ text, value string }{
		{`token: 'a4f892f94d72767f62318f50d6b32cc9'`, "a4f892f94d72767f62318f50d6b32cc9"},
		{`"api_key": "emriczrksxb9pmzt"`, "emriczrksxb9pmzt"},
		{`DB_PASSWORD=Summer2024!`, "Summer2024!"},
	} {
		e, st := newEngine(t, Config{})
		if _, err := e.Redact(c.text, ProfileDefault, file); err != nil {
			t.Fatal(err)
		}
		if unmatched(t, st, c.value) {
			t.Errorf("%s is registered unmatched", c.value)
		}
	}
	e, st := newEngine(t, Config{})
	if res, _ := e.RedactField("token", "TransientService", ProfileDefault, file); res.Text == "TransientService" || !unmatched(t, st, "TransientService") {
		t.Errorf("RedactField: the name became %q, or is matched everywhere", res.Text)
	}
}
