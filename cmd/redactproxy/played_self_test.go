package main

import (
	"encoding/base64"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/launch"
	"redactproxy/internal/testkit"
)

// The comparison itself, which has to fail where something is wrong.

func TestPlayedCompares(t *testing.T) {
	const m1, m2 = "__redacted_password_0123456789abcdef0123456789abcdef__", "__redacted_password_00000000000000000000000000000000__"
	secret := testkit.Entropy(20, 1)
	head := `{"alg":"HS256","typ":"JWT"}`
	jwt, standin := testkit.JWT(head, `{"sub":"ada"}`, testkit.Entropy(43, 2)), testkit.JWT(head, `{"sub":"ada"}`, testkit.Entropy(43, 3))
	key, other := testkit.PrivateKey("RSA", testkit.Entropy(64, 4)), testkit.PrivateKey("RSA", testkit.Entropy(64, 5))
	for _, c := range []struct {
		name, users, got string
		wrong            bool
	}{
		{"the same", "a=1\n", "a=1\n", false},
		{"hidden", "a=" + secret + "\n", "a=" + m1 + "\n", false},
		{"hidden twice", secret + " " + secret, m1 + " " + m1, false},
		{"shown", "a=" + secret + "\n", "a=" + secret + "\n", true},
		{"half of it shown", "a=" + secret + "\n", "a=" + m1 + secret[10:] + "\n", true},
		{"two markers for one secret", secret + " " + secret, m1 + " " + m2, true},
		{"an ordinary word hidden", "a=1\n", "a=" + m1 + "\n", true},
		{"a byte changed before it", "a:" + secret, "a=" + m1, true},
		{"a byte changed after it", secret + "\n", m1 + "\r\n", true},
		{"more", "a", "ab", true},
		{"less", "ab", "a", true},
		{"a JWT for a JWT", "t: " + jwt + "\n", "t: " + standin + "\n", false},
		{"the JWT itself", "t: " + jwt + "\n", "t: " + jwt + "\n", true},
		{"a key for a key", key + "\n", other + "\n", false},
		{"the key itself", key + "\n", key + "\n", true},
	} {
		p := &played{secrets: []string{secret, jwt, key}, forms: map[string]string{}}
		if d := p.differs(c.users, c.got); (d != "") != c.wrong {
			t.Errorf("%s: %q", c.name, d)
		}
	}
}

// One thing at a time goes wrong behind the proxy's back, and is named.
func TestPlayedSees(t *testing.T) {
	secret := testkit.Entropy(20, 2)
	p := newPlayed(t, map[string]string{".env": "A_PASSWORD=" + secret + "\n", "a.txt": "one\n", "run.sh": "#!/bin/sh\n", "l": "-> a.txt"}, secret)
	p.launch()
	p.end() // nothing mends it now
	if wrong := p.wrong(); len(wrong) > 0 {
		t.Fatalf("before anything is spoiled: %q", wrong)
	}
	at := func(name string) string { return filepath.Join(p.view, name) }
	for _, c := range []struct {
		name, file string
		spoil      func() error
	}{
		{"a secret in clear", ".env", func() error { return os.WriteFile(at(".env"), []byte("A_PASSWORD="+secret+"\n"), 0o644) }},
		{"a byte", "a.txt", func() error { return os.WriteFile(at("a.txt"), []byte("one \n"), 0o644) }},
		{"a mode", "run.sh", func() error { return os.Chmod(at("run.sh"), 0o644) }},
		{"a file gone", "a.txt", func() error { return os.Remove(at("a.txt")) }},
		{"a file more", "b.txt", func() error { return os.WriteFile(at("b.txt"), nil, 0o644) }},
		{"a link", "l", func() error { os.Remove(at("l")); return os.Symlink("run.sh", at("l")) }},
	} {
		was := entries(t, p.view)[c.file]
		if err := c.spoil(); err != nil {
			t.Fatal(err)
		}
		if wrong := p.wrong(); len(wrong) != 1 || wrong[c.file] == "" {
			t.Errorf("%s: %q", c.name, wrong)
		}
		os.Remove(at(c.file))
		switch was.kind {
		case "a file":
			putFiles(t, p.view, map[string]string{c.file: was.text})
		case "a link":
			putFiles(t, p.view, map[string]string{c.file: "-> " + was.text})
		}
	}
}

// A secret is found in all that the sandbox gets, however it is spelled, and what only
// looks like one isn't.
func TestPlayedFindsSecrets(t *testing.T) {
	password, long := `p@ss/w+rd "20`, testkit.Entropy(32, 6)
	head := `{"alg":"HS256","typ":"JWT"}`
	jwt, standin := testkit.JWT(head, `{"sub":"ada"}`, testkit.Entropy(43, 7)), testkit.JWT(head, `{"sub":"ada"}`, testkit.Entropy(43, 8))
	p := &played{t: t, view: t.TempDir(), secrets: []string{password, long, jwt, "s3cr3t"}, forms: map[string]string{jwt: standin}, got: map[string]string{}, hears: map[*said]string{}}
	encoded := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	for _, c := range []struct {
		name, text string
		found      bool
	}{
		{"nothing", "a=1\n", false},
		{"as it is", "a=" + long, true},
		{"eight characters of it", "…" + long[11:19] + "…", true},
		{"seven characters of it", "…" + long[11:18] + "…", false},
		{"a short one", "a=s3cr3t", true},
		{"in base64, behind nothing", encoded(long), true},
		{"in base64, behind one byte", encoded(":" + long), true},
		{"in base64, behind a name", encoded("ab:" + long), true},
		{"in a URL", "postgres://app:p%40ss%2Fw%2Brd%20%2220@db/app", true},
		{"in a form", "password=p%40ss%2Fw%2Brd+%2220", true},
		{"a JWT's stand-in", standin, false},
		{"another JWT", testkit.JWT(head, `{"sub":"bob"}`, testkit.Entropy(43, 9)), false},
		{"the JWT's signature", jwt[len(jwt)-20:], true},
	} {
		p.given(c.name, c.text)
		if got := p.secretsGot(); (len(got) == 1) != c.found {
			t.Errorf("%s: %q", c.name, got)
		}
	}
	putFiles(t, p.view, map[string]string{"notes/" + long + ".txt": "x\n"})
	if got := p.secretsGot(); len(got) != 1 {
		t.Errorf("in a file's name: %q", got)
	}
}

// What a program in the sandbox reads from a server is looked through too, and what git
// prints.
func TestPlayedHears(t *testing.T) {
	const answer = "an answer over HTTPS"
	p := newPlayed(t, map[string]string{"a.txt": "one\n"})
	users(t, p.ws, "init", "-q", "-b", "a-branch-of-mine")
	p.serve("api.partner.example", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, answer) }))
	p.launch()
	p.run.Command("allow api.partner.example")
	resp, err := p.client().Get("https://api.partner.example/")
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	c, err := p.dial(t.Context(), "tcp", launch.ServiceAddr+":8080") // the model's address: no TLS
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(c, "GET / HTTP/1.0\r\n\r\n")
	clear, _ := io.ReadAll(c)
	c.Close()
	p.git("status")

	p.secrets = []string{answer, string(clear), "a-branch-of-mine"}
	got := strings.Join(p.secretsGot(), "\n")
	for _, from := range []string{"an answer of api.partner.example:", "a connection to " + launch.ServiceAddr + ":8080:", "git status:"} {
		if !strings.Contains(got, from) {
			t.Errorf("not looked through: %s\n%s", from, got)
		}
	}
	p.secrets = nil
}
