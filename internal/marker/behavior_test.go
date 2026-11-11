package marker

import (
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

// Near-miss markers: what FindAll takes for a marker and what it doesn't.
// The rule is the pattern alone: "__redacted_", a type word of lowercase
// letters and digits, "_", exactly 32 lowercase hex digits, "__". Whether
// the type word is in the vocabulary, and whether the ID is known, is for
// the store to say.
func TestBehaviorNearMissMarkers(t *testing.T) {
	id := strings.Repeat("0123456789abcdef", 2)
	mk := Format(Password, id)
	cases := []struct {
		name string
		text string
		want []string // the type words found, in order
	}{
		{"exact", mk, []string{"password"}},
		{"glued to letters and digits", "abc" + mk + "123", []string{"password"}},
		{"between more underscores", "___" + mk + "___", []string{"password"}},
		{"two glued", mk + Format(IP, id), []string{"password", "ip"}},
		{"two sharing their underscores: the first takes them", mk[:len(mk)-2] + Format(IP, id), []string{"password"}},
		{"a marker opened inside another", "__redacted_password_" + Format(IP, id), []string{"ip"}},
		{"a type word outside the vocabulary", "__redacted_zzz9_" + id + "__", []string{"zzz9"}},
		{"a type word of hex digits", "__redacted_cafe_" + id + "__", []string{"cafe"}},

		{"upper-cased", strings.ToUpper(mk), nil},
		{"upper-case hex digits", "__redacted_password_" + strings.ToUpper(id) + "__", nil},
		{"capitalized type", "__redacted_Password_" + id + "__", nil},
		{"31 digits", "__redacted_password_" + id[:31] + "__", nil},
		{"33 digits", "__redacted_password_" + id + "0__", nil},
		{"a digit that isn't hex", "__redacted_password_" + id[:31] + "g__", nil},
		{"no type word", "__redacted__" + id + "__", nil},
		{"an underscore in the type word", "__redacted_pass_word_" + id + "__", nil},
		{"a hyphen in the type word", "__redacted_pass-word_" + id + "__", nil},
		{"one opening underscore", mk[1:], nil},
		{"one closing underscore", mk[:len(mk)-1], nil},
		{"no closing underscores", mk[:len(mk)-2], nil},
		{"a space inside", mk[:25] + " " + mk[25:], nil},
		{"a line break inside", mk[:25] + "\n" + mk[25:], nil},
		{"a zero-width space inside", mk[:25] + "​" + mk[25:], nil},
		{"escaped underscores", strings.ReplaceAll(mk, "_", `\_`), nil},
		{"full-width underscores", strings.ReplaceAll(mk, "_", "＿"), nil},
		{"REDACTED in another spelling", "__redacted-password-" + id + "__", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var got []string
			for _, m := range FindAll(c.text) {
				got = append(got, string(m.Type))
				if m.ID != id || !Type(m.Type).Valid() || c.text[m.Start:m.End] != Format(m.Type, m.ID) {
					t.Errorf("match %+v doesn't format back to its text", m)
				}
			}
			testkit.Check(t, testkit.Works, strings.Join(got, ",") == strings.Join(c.want, ","), "found %v, want %v", got, c.want)
		})
	}
}

// Format takes any type and ID: a type with "_" gives text that FindAll
// doesn't read back. The store validates the type before it formats; a
// caller that formats by hand gets no error. Wanted (debatable): Format
// can't produce what FindAll can't read.
func TestBehaviorFormatDoesNotValidate(t *testing.T) {
	mk := Format("api_key", strings.Repeat("ab", 16))
	testkit.Check(t, testkit.Wrong, len(FindAll(mk)) == 1, "Format gave %q, which is not a marker", mk)
}

// The ID is a function of the exact bytes: values that differ in case, in
// trailing whitespace or in Unicode form are different values.
func TestBehaviorIDIsByteExact(t *testing.T) {
	m, err := NewMinter([]byte(strings.Repeat("k", 32)))
	if err != nil {
		t.Fatal(err)
	}
	base := "Value-" + testkit.Entropy(10, 1)
	seen := map[string]string{}
	for name, v := range map[string]string{
		"as it is": base, "upper-cased": strings.ToUpper(base), "trailing space": base + " ",
		"trailing newline": base + "\n", "trailing CRLF": base + "\r\n", "leading space": " " + base,
		"composed é": base + "é", "decomposed é": base + "é", "trailing NUL": base + "\x00",
	} {
		id := m.ID(v)
		if other, dup := seen[id]; dup {
			t.Errorf("%s and %s share an ID", name, other)
		}
		seen[id] = name
		if len(id) != IDLen || id != m.ID(v) {
			t.Errorf("%s: ID %q", name, id)
		}
	}
}
