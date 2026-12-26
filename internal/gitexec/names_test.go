package gitexec

import (
	"strings"
	"testing"

	"redactproxy/internal/detect"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// In paranoid mode a password that the project certainly has as a name is hidden where
// it is a password, and stays the name elsewhere: as a part of a longer one, as what is
// called or imported, a package, the key of an object, an address's host and a file's
// name. Where nothing of that is certain it is hidden everywhere.
func TestPasswordThatIsANameInTheProject(t *testing.T) {
	defer func() { readers = detect.Config{} }()
	const elsewhere = "it is %s here\n"
	for _, c := range []struct{ name, word, file, text string }{
		{"a part of a longer name", "sommer", "a.go", "package a\n\nvar initialsommerCount = 1\n"},
		{"with a sign of the language", "sommer,", "a.c", "int f(int sommer, int b);\n"},
		{"in capitals", "POLICIES", "a.py", "from a import DEFAULT_POLICIES\n"},
		{"called", "base64_encode", "a.php", "<?php\n$x = base64_encode($y);\n"},
		{"imported", "sommer-wind", "a.js", "import { x } from './lib/sommer-wind';\n"},
		{"a package in package.json", "base64url", "package.json", "{\"dependencies\": {\"base64url\": \"^3.0.1\"}}\n"},
		{"a part of a package's name", "sommer", "composer.json", "{\"require\": {\"laravel/sommer\": \"^4.0\"}}\n"},
		{"a package in a lock file", "sommer-wind", "package-lock.json", "{\"packages\": {\"node_modules/sommer-wind\": {\"version\": \"3.0.1\"}}}\n"},
		{"a requirement", "mypy-extra", "requirements.txt", "mypy-extra==0.971\nflask==2.0.1\n"},
		{"a module", "sommer-go", "go.mod", "module a\n\nrequire (\n\tgithub.com/acme/sommer-go v1.17.2\n)\n"},
		{"the key of an object", "base_url", "a.json", "{\"a\": {\"base_url\": 1}}\n"},
		{"the key of an array", "sommer_wind", "a.php", "<?php\n$a = ['x' => 1, 'sommer_wind' => 2];\n"},
		{"the key of a block", "sommer-wind", "a.yml", "services:\n  sommer-wind:\n    image: x\n"},
		{"a host", "sommerwind", "README.md", "See https://sommerwind.org/docs and more\n"},
		{"a file's name", "sommer-wind", "src/sommer-wind.txt", "nothing\n"},
	} {
		readers = detect.Config{Paranoid: true}
		tree := map[string]string{".env": "DB_PASSWORD=" + c.word + "\n", c.file: c.text, "notes.txt": strings.ReplaceAll(elsewhere, "%s", c.word)}
		p := newProjected(t, tree, foundAtStart)
		if got := p.read(p.proj, c.file); got != c.text {
			t.Errorf("%s: %s is %q in the sandbox", c.name, c.file, got)
		}
		testkit.AssertNoLeak(t, p.read(p.proj, ".env"), c.name+", .env", c.word)
		if got := p.read(p.proj, "notes.txt"); got != tree["notes.txt"] {
			t.Errorf("%s: elsewhere it is %q", c.name, got)
		}
		res, err := detect.New(p.st, readers).Redact("password: "+c.word+"\n", detect.ProfileDefault, store.Origin{Source: store.SourceSandbox})
		if err != nil {
			t.Fatal(err)
		}
		testkit.AssertNoLeak(t, res.Text, c.name+", behind its name in an output", c.word)
	}

	for _, c := range []struct{ name, word, file, text string }{
		{"in a text", "sommerwind", "README.md", "The sommerwind blows\n"},
		{"a string", "sommer-wind", "a.js", "f('sommer-wind');\n"},
		{"the value of a key", "sommer-wind", "a.json", "{\"a\": \"sommer-wind\"}\n"},
		{"the login of an address", "sommerwind", "README.md", "See https://sommerwind@acme.org and https://anna:sommerwind@acme.org\n"},
		{"the path of an address", "sommerwind", "README.md", "See https://acme.org/sommerwind\n"},
		{"called, and no word", "Sommer" + "2024", "a.js", "x = {'Sommer" + "2024': 1};\n"},
		{"a random key", "xk7qz9vbn2lmrt4w", "a.json", "{\"xk7qz9vbn2lmrt4w\": 1}\n"},
	} {
		p := newProjected(t, map[string]string{".env": "DB_PASSWORD=" + c.word + "\n", c.file: c.text, "notes.txt": strings.ReplaceAll(elsewhere, "%s", c.word)}, foundAtStart)
		for _, f := range []string{".env", c.file, "notes.txt"} {
			testkit.AssertNoLeak(t, p.read(p.proj, f), c.name+", "+f, c.word)
		}
	}
}

// A name under a token's key in a JSON file that is no settings file is hidden there, and
// stays elsewhere. A password is hidden everywhere, and so is a token with a digit in it.
func TestNameUnderATokenInJSON(t *testing.T) {
	defer func() { readers = detect.Config{} }()
	readers = detect.Config{Paranoid: true}
	const name, text = "    \"name\": \"large-request\",\n", "commandlog reset large-request\n"
	random := testkit.Entropy(24, 9622)
	p := newProjected(t, map[string]string{
		"get.json":   "{\n" + name + "    \"token\": \"large-request\"\n}\n",
		"other.json": "{\n    \"password\": \"sommer-wind\",\n    \"token\": \"" + random + "\"\n}\n",
		"notes.txt":  text, "more.txt": "it is sommer-wind and " + random + "\n",
	}, foundAtStart)
	if got := p.read(p.proj, "get.json"); !strings.Contains(got, name) || strings.Count(got, "large-request") != 1 {
		t.Errorf("get.json is %q", got)
	}
	if got := p.read(p.proj, "notes.txt"); got != text {
		t.Errorf("elsewhere it is %q", got)
	}
	for _, f := range []string{"other.json", "more.txt"} {
		testkit.AssertNoLeak(t, p.read(p.proj, f), f, "sommer-wind", random)
	}
}
