package main

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// What the sandbox has for a value: a marker, or for what looks like a key one that does too.
var (
	markerRE = regexp.MustCompile(`__redacted_([a-z]+)_[0-9a-f]{32}__`)
	keyRE    = regexp.MustCompile(`facade[0-9A-Za-z]+`)
)

// folder makes a folder with these files: their paths and texts.
func folder(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "shop")
	for name, text := range files {
		name = filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// tree returns what is in dir: each path, and the text of each file.
func tree(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	err := filepath.WalkDir(dir, func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.Name() == ".git" {
			return filepath.SkipDir
		}
		b.WriteString(name + "\n")
		if d.Type().IsRegular() {
			text, err := os.ReadFile(name)
			b.Write(text)
			return err
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// said is what the tool writes for dir, each marker as its type alone. It is the same each
// time, and the project isn't changed by it.
func said(t *testing.T, dir string, paranoid bool) string {
	t.Helper()
	before, all := tree(t, dir), [2]string{}
	for i := range all {
		out := filepath.Join(t.TempDir(), "out.tsv")
		if err := run(dir, out, paranoid); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		all[i] = string(b)
	}
	if all[0] != all[1] {
		t.Errorf("another time\n%s\nthan\n%s", all[1], all[0])
	}
	if tree(t, dir) != before {
		t.Error("the project isn't as it was")
	}
	return keyRE.ReplaceAllString(markerRE.ReplaceAllString(all[0], "<$1>"), "<key>")
}

// want fails the test unless got has these lines and no other.
func want(t *testing.T, got string, lines ...string) {
	t.Helper()
	if all := "what\tfile\tline\ttype\trule\tlearned\tvalue\tproject\tsandbox\n" + strings.Join(append(lines, ""), "\n"); got != all {
		t.Errorf("got\n%s\nwant\n%s", got, all)
	}
}

// Of a project with a password in its settings and a secret in a file of variables there is a
// line for each place where one of them is hidden. It says where the value was learned, if
// nothing says it at that place, and why a file isn't there at all. Of what stands beside
// them nothing is said.
func TestCensus(t *testing.T) {
	pw, key := "Kx7mQ2v"+"Lp9sZt4wRb6nHd3fGj5kYc8r", "q8Wz5Tn"+"1Yc7Vb0Xe"
	part := pw[8:]
	dir := folder(t, map[string]string{
		".env.test":             "# It was " + key + " at first.\nAPP_NAME=shop\nAPP_SECRET=" + key + "\n",
		"backup.zip":            "PK\x03\x04 " + pw,
		"config/app.yml":        "host: example.com\npassword: " + pw + "\nport: 8080\nagain: " + pw + "\n",
		"config/app.json":       "{\"title\": \"caf\\u00e9\", \"password\": \"Zt4wR\\\"b6nHd3f\", \"port\": 1}\n",
		"data.bin":              "\x00\x01\x02 " + pw + " \x00" + key + "\x00",
		"docs/notes.txt":        "Ask for the code.\nIt was\t" + pw + " in May,\nand " + part + " before.\n",
		"docs/plain.txt":        "Ask for the code.\n",
		"other.bin":             "\x00\x01\x02",
		"seeds/" + pw + "/a.md": "a\n",
		"seeds/" + pw + "/b.md": "b\n",
		"src/main.go":           "package main\n\nconst key = \"" + key + "\"\n",
	})
	if err := os.Symlink("seeds/"+pw, filepath.Join(dir, "latest")); err != nil {
		t.Fatal(err)
	}
	learned := "assignment\tconfig/app.yml:2\t" + pw + "\t"
	want(t, said(t, dir, false),
		"line\t.env.test\t1\tdeclared\tsecret-heavy-env\t.env.test:3\t"+key+"\t# It was "+key+" at first.\t# It was <key> at first.",
		"line\t.env.test\t3\tdeclared\tsecret-heavy-env\t\t"+key+"\tAPP_SECRET="+key+"\tAPP_SECRET=<key>",
		"left out\tbackup.zip\t\t\t\t\t\t\tzip archive: a scrubber can't see into it",
		`line	config/app.json	1	password	key-context		Zt4wR\"b6nHd3f	{"title": "caf\u00e9", "password": "Zt4wR\"b6nHd3f", "port": 1}	{"title": "caf\u00e9", "password": "<password>", "port": 1}`,
		"line\tconfig/app.yml\t2\tpassword\tassignment\t\t"+pw+"\tpassword: "+pw+"\tpassword: <password>",
		"line\tconfig/app.yml\t4\tpassword\t"+learned+"again: "+pw+"\tagain: <password>",
		"left out\tdata.bin\t\tdeclared\tdiscover\t.env.test:3 (APP_SECRET)\t"+key+"\t\tbinary file holding a known value",
		"left out\tdata.bin\t\tpassword\t"+learned+"\tbinary file holding a known value",
		"line\tdocs/notes.txt\t2\tpassword\t"+learned+"It was\\t"+pw+" in May,\tIt was\\t<password> in May,",
		"line\tdocs/notes.txt\t3\tpassword\tknown-value-partial of assignment\tconfig/app.yml:2\t"+part+"\tand "+part+" before.\tand <password> before.",
		"link\tlatest\t\tpassword\t"+learned+"seeds/"+pw+"\tseeds/<password>",
		"name\tseeds/"+pw+"\t\tpassword\t"+learned+pw+"\t<password>",
		"line\tsrc/main.go\t3\tdeclared\tdiscover\t.env.test:3 (APP_SECRET)\t"+key+"\tconst key = \""+key+"\"\tconst key = \"<key>\"",
	)
}

// The files that git ignores aren't in the sandbox, nor folders of packages. An empty
// folder isn't either.
func TestCensusOfRepository(t *testing.T) {
	dir := folder(t, map[string]string{
		".gitignore":              "*.log\n/out/\n",
		"main.go":                 "package main\n",
		"debug.log":               "x\n",
		"out/a.txt":               "x\n",
		"out/b/c.txt":             "x\n",
		"node_modules/x/index.js": "x\n",
	})
	if err := os.Mkdir(filepath.Join(dir, "tmp"), 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("git", "init", "-q", dir).CombinedOutput(); err != nil {
		t.Skipf("no git here: %v: %s", err, out)
	}
	const folder = "a folder of packages or of a cache, or git ignores it (files in it: "
	want(t, said(t, dir, false),
		"left out\tdebug.log\t\t\t\t\t\t\tgit ignores it",
		"left out\tnode_modules/\t\t\t\t\t\t\t"+folder+"1)",
		"left out\tout/\t\t\t\t\t\t\t"+folder+"2)",
		"left out\ttmp/\t\t\t\t\t\t\tan empty folder",
	)
}

// A word found as a password is hidden in its place alone, and in paranoid mode everywhere.
func TestCensusParanoid(t *testing.T) {
	dir := folder(t, map[string]string{"app.yml": "password: sunshine\n", "notes.txt": "A day of sunshine.\n"})
	there := "line\tapp.yml\t1\tpassword\tassignment\t\tsunshine\tpassword: sunshine\tpassword: <password>"
	want(t, said(t, dir, false), there)
	want(t, said(t, dir, true), there,
		"line\tnotes.txt\t1\tpassword\tassignment\tapp.yml:1\tsunshine\tA day of sunshine.\tA day of <password>.")
}
