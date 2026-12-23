package detect

import (
	"fmt"
	"math/rand/v2"
	"regexp/syntax"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// keyNames say that a value is a key, and not of what: keyType knows none of
// them. (GPG_KEY is what the images of Python have a public fingerprint in.)
var keyNames = []string{"GPG_KEY", "STRIPE_KEY", "SSH_KEY", "MAPS_KEY", "CACHE_KEY", "PRIMARY_KEY", "key", "SENTRY_DSN", "SALT", "PIN", "x", "DB_PASSWORD", "API_TOKEN"}

// Whatever a rule finds has a type: the store registers nothing without one, and
// the text it is in could not be shown at all, nor the project be opened.
func TestEveryFindingHasAType(t *testing.T) {
	// Every rule with a regular expression, on texts made from it.
	r := rand.New(rand.NewPCG(9, 9))
	e, _ := newEngine(t, Config{})
	found := map[string]bool{}
	for i := range e.rules {
		rule := &e.rules[i]
		if rule.re == nil {
			continue
		}
		tree, err := syntax.Parse(rule.re.String(), syntax.Perl)
		if err != nil {
			t.Fatal(err)
		}
		for range 100 {
			var b strings.Builder
			sample(r, tree, &b)
			text := b.String()
			for _, p := range []Profile{ProfileDefault, ProfileSecretHeavy} {
				for _, f := range rule.apply(text, strings.ToLower(text), p, nil, nil) {
					if found[rule.name] = true; !f.Type.Valid() {
						t.Fatalf("%s finds %q without a type in %q", rule.name, text[f.Start:f.End], text)
					}
				}
			}
		}
	}
	t.Logf("%d of %d rules found something", len(found), len(e.rules))
	if len(found) < 240 { // the others ask for a checksum or an entropy
		t.Errorf("only %d rules found something in a text of their own", len(found))
	}

	// And every reader written by hand, on what people write.
	readers := []func(text string) []Finding{keyBlocks, urlPasswords, dsnPasswords, jwkMembers, optionSecrets, secretHeavy,
		func(text string) []Finding { return namedPairs(text, nil) }, func(text string) []Finding { return namedLines(text, nil) },
		func(text string) []Finding { return pairedSecrets(text, true) }, func(text string) []Finding { return pairedSecrets(text, false) }}
	for _, form := range []string{
		"NAME=VALUE", "NAME: VALUE", `"NAME": "VALUE"`, `{\"NAME\": \"VALUE\"}`, "`NAME=VALUE`", "NAME: `VALUE`", "export NAME='VALUE'", "NAME => 'VALUE'", "NAME: |\n  VALUE\n",
		"ENV NAME VALUE", "setenv NAME VALUE", "setx NAME VALUE", "set -gx NAME VALUE", "heroku config set NAME VALUE", "gcloud config set NAME VALUE",
		"npm config set registry.npmjs.org/:NAME VALUE", "aws configure set NAME VALUE", "fly secrets set NAME=VALUE",
		"deploy --NAME VALUE", "deploy --NAME=VALUE", `["--NAME", "VALUE"]`, "put --name NAME --value VALUE", "gh secret set NAME --body VALUE",
		"mysql -u root -pVALUE", "docker login -u NAME -p VALUE", "requirepass VALUE", "machine h login NAME password VALUE",
		"- name: NAME\n  value: VALUE\n", `{"name": "NAME", "value": "VALUE"}`, `<add key="NAME" value="VALUE"/>`, "<NAME>VALUE</NAME>", `<string name="NAME">VALUE</string>`,
		`os.getenv("NAME", "VALUE")`, `env("NAME", "VALUE")`, `x["NAME"] = "VALUE"`, `define('NAME', 'VALUE');`, `Map.of("NAME", "VALUE")`,
		"NAME: Bearer VALUE", "Authorization: Bearer VALUE", "X-Api-Key: VALUE", "Cookie: NAME=VALUE", "https://NAME:VALUE@example.com/", "https://example.com/?NAME=VALUE",
		"ALTER USER NAME WITH PASSWORD 'VALUE'", "Server=h;NAME=VALUE;Database=d",
	} {
		for _, name := range keyNames {
			e, _ := newEngine(t, Config{})
			for i, v := range []string{testkit.Entropy(32, 9350), fmt.Sprintf("%X", testkit.Entropy(20, 9351)), "user-sessions-cache"} {
				text := strings.NewReplacer("NAME", name, "VALUE", v).Replace(form)
				file := []string{"Dockerfile", "a.py", "a.json"}[i]
				if _, err := e.RedactFile(file, text, ProfileDefault, fromFile); err != nil {
					t.Fatalf("%s: %q: %v", file, text, err)
				}
				if _, err := e.RedactFile(".env", text, ProfileSecretHeavy, fromFile); err != nil {
					t.Fatalf(".env: %q: %v", text, err)
				}
				for _, read := range readers {
					for _, f := range read(text) {
						if !f.Type.Valid() {
							t.Fatalf("%s finds %q without a type in %q", f.Rule, text[f.Start:f.End], text)
						}
					}
				}
			}
		}
	}
}

// A rule that forgets the type all the same doesn't close the project: what it
// found is hidden, as a key.
func TestRuleThatGivesNoType(t *testing.T) {
	e, _ := newEngine(t, Config{})
	v := testkit.Entropy(20, 9360)
	e.rules = append(e.rules, rule{name: "untyped", prio: 99, re: re(`zz-(\w+)`), match: func(_ string, m []int) (int, int, marker.Type, bool) {
		return m[2], m[3], "", true
	}})
	for _, text := range []string{"a zz-" + v + " b", "password: zz-" + v, `{"a": "zz-` + v + `"}`, "eno6" + strings.TrimRight(encStd("zz-"+v+" and more of it"), "=")} {
		res, err := e.RedactFile("a.txt", text, ProfileDefault, store.Origin{Source: store.SourceFile})
		if err != nil || strings.Contains(res.Text, v) || testkit.Markers(res.Text) == 0 {
			t.Errorf("%q: %q %v", text, res.Text, err)
		}
	}
}

// sample writes a text that tree matches, made by chance: where a name can
// stand, often that of a key.
func sample(r *rand.Rand, tree *syntax.Regexp, b *strings.Builder) {
	times := func(least, most int) {
		if most < 0 {
			most = least + 24
		}
		if class := tree.Sub[0]; class.Op == syntax.OpCharClass && r.IntN(3) == 0 {
			name := keyNames[r.IntN(len(keyNames))]
			if len(name) >= least && len(name) <= most && !strings.ContainsFunc(name, func(c rune) bool { return !inClass(class.Rune, c) }) {
				b.WriteString(name)
				return
			}
		}
		for range least + r.IntN(most-least+1) {
			sample(r, tree.Sub[0], b)
		}
	}
	switch tree.Op {
	case syntax.OpLiteral:
		b.WriteString(string(tree.Rune))
	case syntax.OpCharClass:
		// One of ASCII that can be seen, where there is one.
		for range 200 {
			i := 2 * r.IntN(len(tree.Rune)/2)
			if c := tree.Rune[i] + rune(r.IntN(int(min(tree.Rune[i+1]-tree.Rune[i], 200))+1)); c > ' ' && c < 0x7f {
				b.WriteRune(c)
				return
			}
		}
		b.WriteRune(tree.Rune[0])
	case syntax.OpAnyCharNotNL, syntax.OpAnyChar:
		b.WriteByte(byte('!' + r.IntN(90)))
	case syntax.OpCapture:
		sample(r, tree.Sub[0], b)
	case syntax.OpStar:
		times(0, -1)
	case syntax.OpPlus:
		times(1, -1)
	case syntax.OpQuest:
		times(0, 1)
	case syntax.OpRepeat:
		times(tree.Min, tree.Max)
	case syntax.OpConcat:
		for _, sub := range tree.Sub {
			sample(r, sub, b)
		}
	case syntax.OpAlternate:
		sample(r, tree.Sub[r.IntN(len(tree.Sub))], b)
	}
}

func inClass(ranges []rune, c rune) bool {
	for i := 0; i < len(ranges); i += 2 {
		if ranges[i] <= c && c <= ranges[i+1] {
			return true
		}
	}
	return false
}
