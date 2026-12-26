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

// A key in a notebook, or in a list of its lines, is hidden line by line. After
// any edit the user's file has it back byte for byte, and nothing else changed:
// not the line breaks, the indent or the lines beside the key.
func TestKeyAsAListOfLinesComesBack(t *testing.T) {
	key := []string{testkit.Entropy(64, 85), testkit.Entropy(64, 86), testkit.Entropy(64, 87), testkit.Entropy(10, 88) + "=="}
	pem := testkit.PrivateKey("RSA", strings.Join(key, "\n"))
	pw := testkit.Entropy(16, 89)
	type object = map[string]any
	encode := func(v any, indent string) string {
		var b strings.Builder
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", indent)
		if err := enc.Encode(v); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	cell := func(source, printed string) object {
		return object{"cell_type": "code", "execution_count": 1, "metadata": object{}, "source": strings.SplitAfter(source, "\n"),
			"outputs": []any{object{"name": "stdout", "output_type": "stream", "text": strings.SplitAfter(printed, "\n")}}}
	}
	code := "key = \"\"\"\\\n" + pem + "\"\"\"\npassword = \\\n    \"" + pw + "\"\nconnect(key, password)"
	notebook := encode(object{"cells": []any{cell("import os\nn = 1", ""), cell(code, "connected"), cell("!cat deploy.pem", pem)},
		"metadata": object{}, "nbformat": 4, "nbformat_minor": 5}, " ")
	list := encode(object{"name": "n = 1", "private_key": strings.Split(pem, "\n"), "type": "connect(key, password)"}, "  ")
	replace := func(old, new string) func(string) string {
		return func(s string) string { return strings.ReplaceAll(s, old, new) }
	}
	for file, real := range map[string]string{"train.ipynb": notebook, "conf/service.json": list} {
		for name, edit := range map[string]func(string) string{
			"another line":                 replace("n = 1", "n = 2"),
			"the line beside the key":      replace("connect(key, password)", "connect(key, password, n)"),
			"the armor line above the key": replace("BEGIN RSA PRIVATE KEY", "BEGIN PRIVATE KEY"),
			"written anew by a program": func(s string) string {
				var v any
				if err := json.Unmarshal([]byte(s), &v); err != nil {
					t.Fatal(err)
				}
				return encode(v, "\t")
			},
		} {
			t.Run(file+", "+name, func(t *testing.T) {
				r := newRig(t, false, map[string]string{file: real})
				seen := r.readProj(file)
				testkit.AssertNoLeak(t, seen, "the projection", append(key, pw)...)
				if !json.Valid([]byte(seen)) {
					t.Fatalf("the projection is no JSON: %s", seen)
				}
				r.sandboxWrite(file, edit(seen))
				if got, want := r.readReal(file), edit(real); got != want {
					t.Errorf("the real file is\n%s\nwant\n%s", got, want)
				}
				testkit.AssertNoLeak(t, r.readProj(file), "the projection after the edit", append(key, pw)...)
			})
		}
	}
}
