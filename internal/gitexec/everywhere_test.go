package gitexec

import (
	"encoding/base64"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

// Whether a rule finds a secret is decided by its name, by how it is made and by where
// it stands, all three together. So TestSecretsEverywhere has one of each kind under each
// name in each form of a file, and looks for it on each way out. A leak that is not in
// openSecrets fails, and so does a line there that is closed: then it goes.

// secretNames are what a file calls a credential, by the key that testkit.Kinds gives it.
// The other kinds, such as addresses, are found by their form, and have that key alone.
var secretNames = map[string][]string{
	"password":  {"DB_PASSWORD", "dbPassword", "password", "şifre", "DB_PASSWORD_2"},
	"api_token": {"API_KEY", "clientSecret", "auth_token", "STRIPE_KEY"},
	"token":     {"SESSION_TOKEN"},
	"key":       {"PRIVATE_KEY"},
	"url":       {"DATABASE_URL"},
}

// secretForms are how a file says that NAME is VALUE.
var secretForms = []struct{ name, file, text string }{
	{".env", ".env", "MODE=a\nNAME=VALUE\n"},
	{"properties", "app.properties", "mode=a\nNAME=VALUE\n"},
	{"yaml", "app.yml", "app:\n  NAME: VALUE\n"},
	{"json", "app.json", `{"app": {"NAME": "VALUE"}}` + "\n"},
	{"go", "app.go", "package app\n\nvar NAME = \"VALUE\"\n"},
	{"python", "app.py", "connect(\"app\", NAME=\"VALUE\")\n"},
	{"comment", "app.js", "// NAME: VALUE\nrun()\n"},
	{"export", "app.sh", "export NAME='VALUE'\n"},
	{"option", "run.sh", "./app --user app --NAME 'VALUE'\n"},
}

// secretWays are how the sandbox reads a file, and how it gets out: from the sandbox's
// disk, as git log -p and git show print an old commit that alone has it, and with a push,
// which asks the user about each credential in what it sends.
var secretWays = []string{"disk", "log", "show", "push"}

// openSecrets are the cases that show the secret today, or some of it. A line is each of
// its kinds under each of its names, in each of its forms, on each of its ways. "" is all
// that there are, and "-x" all but x.
var openSecrets = []struct{ kinds, names, forms, ways, why string }{
	{"", "DB_PASSWORD_2", "-.env", "", "a number ends the name"},
	{"token, token of hex digits, UUID", "STRIPE_KEY", "-.env", "", "a key can be anything, and so can the value"},
	{"password with signs", "", "properties, yaml, comment", "", "$ is a sign of code where no quotes are"},
	{"passphrase", "", "properties, yaml, comment", "-push", "there it ends at the first blank"},
	{"key of few digits", "", "-.env", "", "16 hex digits look random only if most differ: one key in seven is shown"},
}

// secretKinds are those of testkit, and some that it leaves out: the proxy treats them
// like one of the others, but a rule has to find them in another way.
func secretKinds(seed int) []testkit.Kind {
	s := uint64(seed)
	e := func(n int, more uint64) string { return testkit.Entropy(n, more+s) }
	r := rand.New(rand.NewPCG(s, 1))
	a, d := r.Perm(6), r.Perm(10)
	return append(testkit.Kinds(seed),
		testkit.Kind{Name: "password with signs", Key: "password", Value: e(6, 100000) + "$" + e(5, 110000) + "&" + e(3, 120000)},
		testkit.Kind{Name: "passphrase", Key: "password", Value: testkit.Word(s+10000) + " " + testkit.Word(s+20000) + " " + testkit.Word(s+30000)},
		testkit.Kind{Name: "password in a URL", Key: "url", Value: "postgres://app:" + e(14, 130000) + "@db.example.com/app"},
		testkit.Kind{Name: "key in base64", Key: "api_token", Value: base64.StdEncoding.EncodeToString([]byte(e(32, 140000)))},
		testkit.Kind{Name: "UUID", Key: "api_token", Value: fmt.Sprintf("%08x-%04x-4%03x-a%03x-%012x", r.Uint32(), r.Uint32()>>16, r.Uint32()>>20, r.Uint32()>>20, r.Uint64()>>16)},
		testkit.Kind{Name: "key of few digits", Key: "api_token", Value: fmt.Sprintf("%[1]x%[4]x%[2]x%[5]x%[3]x%[6]x%[4]x%[2]x%[1]x%[5]x%[6]x%[3]x%[2]x%[4]x%[5]x%[1]x",
			10+a[0], 10+a[1], 10+a[2], d[0], d[1], d[2])},
		testkit.Kind{Name: "provider's token", Key: "api_token", Value: testkit.GitHub(s + 150000)})
}

// secretParts are what nobody may read of k, each by itself: not what others of its kind
// have too.
func secretParts(k testkit.Kind) []string {
	switch v := k.Value; k.Name {
	case "JWT":
		return []string{v[strings.LastIndexByte(v, '.')+1:]}
	case "private key":
		return strings.Split(v, "\n")[1:3]
	case "password in a URL":
		return []string{strings.TrimPrefix(v[:strings.IndexByte(v, '@')], "postgres://app:")}
	default:
		return strings.Fields(v)
	}
}

// secretCase is a secret of one kind under one name, in one form and on one way.
type secretCase struct {
	testkit.Kind
	name, form, way string
	file            string
	text            string // what its form and its value make
	seen            string // what the sandbox reads of it
}

func (s *secretCase) String() string {
	return fmt.Sprintf("a %s as %s in %s (%s)", s.Kind.Name, s.name, s.form, s.way)
}

func secretCases() (all []*secretCase) {
	seed := 0 // each has a value of its own: one that is known is hidden everywhere
	for _, way := range secretWays {
		for _, f := range secretForms {
			for i := range secretNames["password"] {
				seed++
				for _, k := range secretKinds(seed) {
					names := secretNames[k.Key]
					if names == nil && way != "push" {
						names = []string{k.Key}
					}
					if i < len(names) {
						v := strings.ReplaceAll(k.Value, "\n", `\n`)
						all = append(all, &secretCase{Kind: k, name: names[i], form: f.name, way: way,
							file: fmt.Sprintf("%s/%d/%s", way, len(all), f.file), text: strings.NewReplacer("NAME", names[i], "VALUE", v).Replace(f.text)})
					}
				}
			}
		}
	}
	return all
}

func TestSecretsEverywhere(t *testing.T) {
	t.Parallel()
	o := newOrigin(t, httpsRemote, nil)
	all := secretCases()
	show := map[string][]*secretCase{} // by form
	for _, s := range all {
		o.write(o.real, s.file, s.text)
		if s.way == "show" {
			show[s.form] = append(show[s.form], s)
		}
	}
	o.host("add", "-A")
	o.host("commit", "-q", "-m", "settings")
	o.host("rm", "-q", "-r", "log", "show", "push")
	o.host("commit", "-q", "-m", "without them")

	patches := map[string]string{}
	for _, p := range strings.Split(o.git("log", "-p", "-U0", "--", "log").Stdout, "diff --git a/")[1:] {
		file, _, _ := strings.Cut(p, " ")
		patches[file] += p
	}
	for _, ss := range show {
		args := []string{"show"}
		for _, s := range ss {
			args = append(args, "HEAD~1:"+s.file)
		}
		rest := o.git(args...).Stdout
		for _, s := range ss { // one behind the other, and a marker has no line break
			for range strings.Count(s.text, "\n") {
				line, more, _ := strings.Cut(rest, "\n")
				s.seen, rest = s.seen+line+"\n", more
			}
		}
	}
	if r := o.run("push", "origin", "main"); r.Code != refused {
		t.Fatalf("the push: %+v", r)
	}
	asked := map[string]bool{} // the numbers of the markers
	for _, p := range o.st.Pending() {
		asked[p.ID] = true
	}

	hides := func(s *secretCase) bool {
		parts := secretParts(s.Kind)
		if s.way == "push" {
			whole := strings.ReplaceAll(s.Value, "\n", `\n`)
			return slices.ContainsFunc(append(parts, whole), func(v string) bool { return asked[o.register(v)] })
		}
		return !slices.ContainsFunc(parts, func(v string) bool {
			_, leaks := testkit.FindLeak(testkit.LegacyView(s.seen), v)
			return leaks
		})
	}
	open, closed := make([]int, len(openSecrets)), make([]string, len(openSecrets))
	for _, s := range all {
		switch s.way {
		case "disk":
			s.seen = o.read(o.proj, s.file)
		case "log":
			s.seen = patches[s.file]
		}
		if s.way != "push" && !strings.Contains(s.seen, s.name) {
			t.Fatalf("%s: not even its name is there: %q", s, s.seen)
		}
		hidden, known := hides(s), false
		for i, g := range openSecrets {
			if !lists(g.kinds, s.Kind.Name) || !lists(g.names, s.name) || !lists(g.forms, s.form) || !lists(g.ways, s.way) {
				continue
			}
			known = true
			if hidden {
				closed[i] = s.String()
			} else {
				open[i]++
			}
		}
		if !hidden && !known {
			t.Errorf("%s is shown: %q", s, s.text)
		}
	}
	for i, g := range openSecrets {
		if testkit.Check(t, testkit.Leak, closed[i] != "", "%s: %d cases", g.why, open[i]); closed[i] != "" {
			t.Errorf("%q: hidden now is %s, %d cases of the line are open", g.why, closed[i], open[i])
		} else if open[i] == 0 {
			t.Errorf("%q: there is no such case", g.why)
		}
	}
}

// lists reports whether list, names with commas between them, has name: an empty one has
// each, and one behind a minus each that it doesn't name.
func lists(list, name string) bool {
	if but, ok := strings.CutPrefix(list, "-"); ok {
		return !lists(but, name)
	}
	return list == "" || slices.Contains(strings.Split(list, ", "), name)
}
