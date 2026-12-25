package detect

import (
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
)

// gitleaks' own test cases for each rule, recorded by the import
// (tools/gitleaks/update.sh).
type glCase struct {
	TPs     []string          `json:"tps"`
	FPs     []string          `json:"fps"`
	TPPaths map[string]string `json:"tpPaths"`
	FPPaths map[string]string `json:"fpPaths"`
}

func gitleaksData(t *testing.T) (glRuleset, map[string]glCase) {
	t.Helper()
	var set glRuleset
	if err := json.Unmarshal(gitleaksJSON, &set); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile("testdata/gitleaks-cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases map[string]glCase
	if err := json.Unmarshal(b, &cases); err != nil {
		t.Fatal(err)
	}
	return set, cases
}

func gitleaksRule(id string) *rule {
	rs := gitleaksRules()
	for i := range rs {
		if rs[i].name == "gitleaks:"+id {
			return &rs[i]
		}
	}
	return nil
}

// ruleFinds runs one rule alone.
func ruleFinds(r *rule, text string) []Finding {
	return r.apply(text, strings.ToLower(text), ProfileDefault, nil, nil)
}

// Every imported rule is either in use, excluded with a reason, or a
// path-only rule (text has no path).
func TestGitleaksImport(t *testing.T) {
	set, _ := gitleaksData(t)
	if set.Version == "" {
		t.Fatal("no version recorded")
	}
	used, pathOnly := 0, 0
	for _, g := range set.Rules {
		switch {
		case gitleaksExcluded[g.ID] != "":
			if gitleaksRule(g.ID) != nil {
				t.Errorf("excluded rule %s is in use", g.ID)
			}
		case g.Regex == "":
			pathOnly++
		case gitleaksRule(g.ID) == nil:
			t.Errorf("rule %s is not in use", g.ID)
		default:
			used++
		}
	}
	for id := range gitleaksExcluded {
		if !slices.ContainsFunc(set.Rules, func(g glRule) bool { return g.ID == id }) {
			t.Errorf("exclusion of %s names no imported rule", id)
		}
	}
	if used < 200 || used != len(gitleaksRules()) {
		t.Fatalf("%d rules in use of %d imported (%d path-only)", used, len(set.Rules), pathOnly)
	}
	// Every engine runs them.
	e, _ := newEngine(t, Config{})
	n := 0
	for _, r := range e.rules {
		if strings.HasPrefix(r.name, "gitleaks:") {
			n++
		}
	}
	if n != used {
		t.Fatalf("the engine runs %d of %d gitleaks rules", n, used)
	}
}

// Each rule finds its own true positives, as it does in gitleaks, and the
// engine redacts what it found.
func TestGitleaksTruePositives(t *testing.T) {
	set, cases := gitleaksData(t)
	checked := 0
	for _, g := range set.Rules {
		r := gitleaksRule(g.ID)
		if r == nil {
			continue
		}
		// One engine per rule: the known-value set is rebuilt as the
		// store grows, and thousands of values make that slow.
		e, _ := newEngine(t, Config{})
		c := cases[g.ID]
		texts := append(slices.Clone(c.TPs), mapValues(c.TPPaths)...)
		for _, tp := range texts {
			fs := ruleFinds(r, tp)
			if len(fs) == 0 {
				t.Errorf("%s misses its own true positive %q", g.ID, tp)
				continue
			}
			res, err := e.Redact(tp, ProfileDefault, store.Origin{Source: store.SourceSandbox, InSandbox: true})
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range fs {
				// "browser:" in base64 is a user's name without a password (defaultBasic).
				if v := tp[f.Start:f.End]; v != "YnJvd3Nlcjo=" && strings.Contains(res.Text, v) {
					t.Errorf("%s: %q survives redaction: %q", g.ID, v, res.Text)
				}
			}
			checked++
		}
	}
	if checked < 5000 {
		t.Fatalf("only %d true positives checked", checked)
	}
}

// No rule finds its own false positives, except where gitleaks relies on
// a file path: text has none, and the rule applies to all of it.
func TestGitleaksFalsePositives(t *testing.T) {
	set, cases := gitleaksData(t)
	checked := 0
	for _, g := range set.Rules {
		r := gitleaksRule(g.ID)
		if r == nil {
			continue
		}
		c := cases[g.ID]
		texts := slices.Clone(c.FPs)
		for path, fp := range c.FPPaths {
			if g.Path == "" || regexp.MustCompile(g.Path).MatchString(path) {
				texts = append(texts, fp)
			}
		}
		for _, fp := range texts {
			if fs := ruleFinds(r, fp); len(fs) > 0 {
				t.Errorf("%s finds its own false positive %q: %s", g.ID, fp, describe(fs))
			}
			checked++
		}
	}
	if checked < 250 {
		t.Fatalf("only %d false positives checked", checked)
	}
}

func mapValues(m map[string]string) []string {
	var out []string
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

// gitleaks skips lines marked "gitleaks:allow"; the sandbox writes the
// text, so the mark is ignored.
func TestGitleaksAllowCommentIgnored(t *testing.T) {
	_, cases := gitleaksData(t)
	tp := cases["linear-api-key"].TPs[0]
	if fs := ruleFinds(gitleaksRule("linear-api-key"), tp+" # gitleaks:allow"); len(fs) == 0 {
		t.Fatal("a gitleaks:allow comment hides a secret")
	}
}

// A path-bound rule applies to text without a path.
func TestGitleaksPathRuleAppliesEverywhere(t *testing.T) {
	_, cases := gitleaksData(t)
	for path, tp := range cases["kubernetes-secret-yaml"].TPPaths {
		if fs := ruleFinds(gitleaksRule("kubernetes-secret-yaml"), tp); len(fs) == 0 {
			t.Fatalf("%s: missed without its path", path)
		}
	}
}

func TestGitleaksSecretSpan(t *testing.T) {
	r := func(re string, group int, entropy float64) *rule {
		set := glRuleset{Rules: []glRule{{ID: "x", Regex: re, SecretGroup: group, Entropy: entropy}}}
		b, _ := json.Marshal(set)
		return &compileGitleaks(b)[0]
	}
	for _, c := range []struct {
		name, re   string
		group      int
		entropy    float64
		text, want string
	}{
		{"whole match", `tok_[a-z0-9]{8}`, 0, 0, "a tok_ab12cd34 b", "tok_ab12cd34"},
		{"first non-empty group", `(?:(x+)|(tok_[a-z0-9]{8}))`, 0, 0, "tok_ab12cd34", "tok_ab12cd34"},
		{"secret group", `(key)=(\w+)`, 2, 0, "key=ab12cd34", "ab12cd34"},
		{"quotes dropped", `password = ("\w+")`, 0, 0, `password = "ab12cd34"`, "ab12cd34"},
		{"newlines trimmed", `\n?tok_[a-z0-9]{8}\n?`, 0, 0, "a\ntok_ab12cd34\nb", "tok_ab12cd34"},
		{"entropy above the bar", `tok_\w+`, 0, 3, "tok_ab12cd34", "tok_ab12cd34"},
		{"entropy at the bar", `tok_(\w+)`, 0, 2, "tok_abcd", ""},
		{"entropy below the bar", `tok_(\w+)`, 0, 2, "tok_abab", ""},
		{"missing group", `(a)|(tok_\w+)`, 1, 0, "tok_ab12", ""},
		{"no such group", `(a)|(tok_\w+)`, 3, 0, "tok_ab12", ""},
	} {
		var got string
		if fs := ruleFinds(r(c.re, c.group, c.entropy), c.text); len(fs) > 0 {
			got = c.text[fs[0].Start:fs[0].End]
		}
		if got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

// Allowlist semantics follow gitleaks' checkFindingAllowed, for text that
// has no path and no commit.
func TestGitleaksAllowlists(t *testing.T) {
	const secret, match, line = "Ab12CD34", "token = Ab12CD34", "x: token = Ab12CD34 # test"
	for _, c := range []struct {
		name string
		l    glAllowlist
		want bool
	}{
		{"regex on the secret", glAllowlist{Regexes: []string{`^Ab12`}}, true},
		{"regex misses", glAllowlist{Regexes: []string{`^token`}}, false},
		{"regex on the match", glAllowlist{Target: "match", Regexes: []string{`^token`}}, true},
		{"regex on the line", glAllowlist{Target: "line", Regexes: []string{`# test$`}}, true},
		{"stopword in the secret, any case", glAllowlist{Stopwords: []string{"cD3"}}, true},
		{"stopword outside the secret", glAllowlist{Target: "line", Stopwords: []string{"test"}}, false},
		{"OR: either", glAllowlist{Regexes: []string{`^zz`}, Stopwords: []string{"cd3"}}, true},
		{"AND: both", glAllowlist{Condition: "AND", Regexes: []string{`^Ab`}, Stopwords: []string{"cd3"}}, true},
		{"AND: one missing", glAllowlist{Condition: "AND", Regexes: []string{`^zz`}, Stopwords: []string{"cd3"}}, false},
		{"AND: regexes only", glAllowlist{Condition: "AND", Regexes: []string{`^Ab`}}, true},
		{"AND: stopwords only", glAllowlist{Condition: "AND", Stopwords: []string{"cd3"}}, true},
		{"AND with a path", glAllowlist{Condition: "AND", Paths: []string{`\.go$`}, Regexes: []string{`^Ab`}}, false},
		{"AND with a commit", glAllowlist{Condition: "AND", Commits: []string{"abc"}, Regexes: []string{`^Ab`}}, false},
		{"OR with a path", glAllowlist{Paths: []string{`\.go$`}, Regexes: []string{`^Ab`}}, true},
	} {
		ls := compileAllowlists([]glAllowlist{c.l})
		got := len(ls) == 1 && ls[0].allows(secret, match, line)
		if got != c.want {
			t.Errorf("%s: allowed=%v, want %v", c.name, got, c.want)
		}
	}
	if ls := compileAllowlists([]glAllowlist{{Paths: []string{`\.go$`}}}); len(ls) != 0 {
		t.Error("a path-only allowlist applies to text")
	}
}

// A "line" allowlist sees the whole lines the match touches.
func TestGitleaksAllowlistLine(t *testing.T) {
	set := glRuleset{Rules: []glRule{{ID: "x", Regex: `key=(\w+)`,
		Allowlists: []glAllowlist{{Target: "line", Regexes: []string{`^# example: key=\w+ # test$`}}}}}}
	b, _ := json.Marshal(set)
	r := &compileGitleaks(b)[0]
	if fs := ruleFinds(r, "a\n# example: key=ab12cd34 # test\nb"); len(fs) != 0 {
		t.Fatalf("line allowlist missed: %s", describe(fs))
	}
	if fs := ruleFinds(r, "a\nkey=ab12cd34 # test\nb"); len(fs) != 1 {
		t.Fatalf("other lines allowed: %s", describe(fs))
	}
}

// The rule and the global allowlists both apply.
func TestGitleaksAllowlistsApply(t *testing.T) {
	text := "AKIA" + "ABCDEFGHIJKLMNOP " + "AKIA" + "ABCDEFGHIEXAMPLE"
	if fs := ruleFinds(gitleaksRule("aws-access-token"), text); len(fs) != 1 || text[fs[0].Start:fs[0].End] != "AKIAABCDEFGHIJKLMNOP" {
		t.Fatalf("rule allowlist: %s", describe(fs))
	}
	// The global allowlist holds variable references such as ${TOKEN}.
	set := glRuleset{
		Allowlist: []glAllowlist{{Regexes: []string{`^\$\{\w+\}$`}}},
		Rules:     []glRule{{ID: "x", Regex: `key=(\S+)`}},
	}
	b, _ := json.Marshal(set)
	r := &compileGitleaks(b)[0]
	if fs := ruleFinds(r, "key=${TOKEN}"); len(fs) != 0 {
		t.Fatalf("global allowlist: %s", describe(fs))
	}
	if fs := ruleFinds(r, "key=ab12cd34"); len(fs) != 1 {
		t.Fatal("rule lost")
	}
}

func TestGitleaksType(t *testing.T) {
	for id, want := range map[string]marker.Type{
		"github-pat": marker.Token, "slack-bot-token": marker.Token, "jwt-base64": marker.JWT,
		"hashicorp-tf-password": marker.Password, "stripe-access-token": marker.Token,
		"twilio-api-key": marker.APIKey, "age-secret-key": marker.APIKey,
	} {
		if got := gitleaksType(id); got != want {
			t.Errorf("%s: %s, want %s", id, got, want)
		}
	}
}

// Where a built-in rule and a gitleaks rule find the same value, the
// built-in rule names it: egress binds provider secrets to their hosts by
// built-in rule names (D-53).
func TestGitleaksBuiltinRuleNamesTheFinding(t *testing.T) {
	e, _ := newEngine(t, Config{})
	gh := "ghp_" + "aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5"
	if fs := ruleFinds(gitleaksRule("github-pat"), gh); len(fs) != 1 {
		t.Fatal("gitleaks misses the token")
	}
	if fs := e.Scan("token "+gh, ProfileDefault); len(fs) != 1 || fs[0].Rule != "github-token" {
		t.Fatalf("finding %s", describe(fs))
	}
}

// A rule that goes by a service's name and a length takes a name in the code
// for a token (inCode, named). One whose token has a form of its own doesn't.
func TestServiceRules(t *testing.T) {
	m := serviceRules()
	for id, want := range map[string]bool{
		"dropbox-api-token": true, "linkedin-client-id": true, "atlassian-api-token": true, "netlify-access-token": true,
		"dropbox-short-lived-api-token": false, "dropbox-long-lived-api-token": false, "beamer-api-token": false, "mapbox-api-token": false,
		"heroku-api-key": false, "github-pat": false,
	} {
		if gitleaksRule(id) == nil {
			t.Errorf("no rule %s", id)
		}
		if m["gitleaks:"+id] != want {
			t.Errorf("%s goes by a service's name: %v, want %v", id, !want, want)
		}
	}
	if len(m) < 50 {
		t.Errorf("only %d rules: do they look different now?", len(m))
	}
}

// Constants in code are not secrets. hashicorp-tf-password is bound to
// .tf and .hcl files in gitleaks; applied to all text it took these for
// passwords (found scanning this repository).
func TestGitleaksCodeConstantsKept(t *testing.T) {
	e, _ := newEngine(t, Config{})
	code := "const (\n\tPassword     Type = \"password\"\n\tPasswordHash Type = \"passwordhash\"\n)\n"
	if fs := e.Scan(code, ProfileDefault); len(fs) != 0 {
		t.Fatalf("findings in constants: %s", describe(fs))
	}
}
