package fsproj

import (
	"encoding/json"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/testkit"
)

// A value found in a JSON document is in the store without its escapes. Back
// in a line the sandbox changed it has them again: a key's newlines once
// stood raw in the string, and the real file was no JSON any more.
func TestValueInJSONComesBackEscaped(t *testing.T) {
	_, keyPEM, _ := tlsPair(t) // shown as a stand-in, a key of its own
	block := testkit.PrivateKey("RSA", testkit.Entropy(1600, 82)) + "\n"
	pw, plain := `Zx9"q\k7`+testkit.Entropy(14, 83), `Zx9\k7`+testkit.Entropy(14, 84)
	quote := func(s string) string {
		b, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	doc := func(name, value string) string {
		return "{\n  \"type\": \"a\",\n  \"" + name + "\": " + quote(value) + "\n}\n"
	}
	member := func(s string) string { return strings.TrimSuffix(s, "\n}\n") + ",\n  \"n\": 1\n}\n" }
	for name, tc := range map[string]struct {
		file, real string
		edit       func(string) string
	}{
		"a key":                          {"sa.json", doc("private_key", block), member},
		"a key with a stand-in":          {"sa.json", doc("private_key", keyPEM), member},
		"a password":                     {"conf/app.json", doc("password", pw), member},
		"all in one line":                {"app.json", `{"private_key":` + quote(block) + `,"password":` + quote(pw) + `,"n":1}`, func(s string) string { return strings.Replace(s, `"n":1`, `"n":2`, 1) }},
		"a document in a string":         {"call.json", doc("arguments", `{"password":`+quote(pw)+`}`), member},
		"the document broken by the way": {"app.json", doc("password", pw), func(s string) string { return strings.TrimSuffix(member(s), "}\n") }},
		// Written anew in another format, in place: no string, no escapes.
		"no JSON any more": {"app.conf", doc("password", pw), func(s string) string {
			if ms := marker.FindAll(s); len(ms) > 0 {
				return "password = " + s[ms[0].Start:ms[0].End] + "\n"
			}
			return "password = " + pw + "\n"
		}},
		// No JSON document: the store has the value as it stands there.
		"a comment in it": {"app.json", strings.Replace(doc("password", plain), "{\n", "{\n  // for tests\n", 1), member},
		"a program":       {"app.py", "password = " + quote(plain) + "\nn = 1\n", func(s string) string { return strings.Replace(s, "password", "db_password", 1) }},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, false, map[string]string{tc.file: tc.real})
			seen := r.readProj(tc.file)
			testkit.AssertNoLeak(t, seen, "the projection", pw[8:], plain[7:], block[60:100], strings.ReplaceAll(keyPEM, "\n", `\n`)[60:100])
			r.sandboxWrite(tc.file, tc.edit(seen))
			if got, want := r.readReal(tc.file), tc.edit(tc.real); got != want {
				t.Errorf("the real file is\n%.400q, want\n%.400q", got, want)
			}
		})
	}
	// A new secret file gets the value of another one.
	r := newRig(t, false, map[string]string{"tls/app.key": block, "db.env": "DB_PASSWORD=" + pw + "\n"})
	r.sandboxWrite("credentials.json", `{"key": "`+r.marker(strings.TrimSuffix(block, "\n"))+`"}`+"\n")
	if got, want := r.readReal("credentials.json"), `{"key": `+quote(strings.TrimSuffix(block, "\n"))+"}\n"; got != want {
		t.Errorf("credentials.json is\n%.400q, want\n%.400q", got, want)
	}
}
