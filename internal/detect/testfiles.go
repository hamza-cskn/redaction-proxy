package detect

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"redactproxy/internal/anycase"
	"redactproxy/internal/store"
)

// Unredacted says in which files of a workspace a value stands as it is, though a rule
// takes it for a secret (store.AsIs): the project's tests, which are known by their names,
// and the paths that the user said yes to. With none, nothing is left anywhere: that is
// paranoid mode, proxied mode, and an engine that nobody gave one.
//
// What it opens is narrow on purpose. Only what a rule alone finds is left: a value that
// the store knows from a settings file, a declaration or an earlier place is hidden in
// these files like in all others, from the moment it is known (Engine.leaves). So nothing
// is gained by moving a file there.
type Unredacted struct {
	approved []shownPath
}

// shownPath is one path that the user approved, cut at its slashes and in one case.
type shownPath struct {
	parts  []string
	folder bool // with all below it
	exact  bool // no * in it: it names one file, or one folder
}

// MaxShownPaths is how many paths a project can have approved.
const MaxShownPaths = 64

// ShownPrice says what a yes to a path costs, for whoever asks the user.
const ShownPrice = "A password or a key in one of these files that stands nowhere in your .env or settings " +
	"goes to the sandbox and to the model's maker as it is. Leave out a file that holds anything real."

// CheckShownPath reports what is wrong with p as a path whose files are shown as they are.
// It is counted from the workspace's root: tests/data/ is the folder with all below it,
// e2e/seeds/users.sql one file, and a * stands for any part of one name (e2e/*/seeds/*.sql).
// Nothing else has a meaning, so that a list written for another tool is refused and not
// misread: such lists name what is kept from an agent.
func CheckShownPath(p string) error {
	_, err := readShownPath(p)
	return err
}

func readShownPath(p string) (shownPath, error) {
	bad := func(why string) (shownPath, error) {
		return shownPath{}, fmt.Errorf("%q: %s", strings.ToValidUTF8(p, "?"), why)
	}
	switch {
	case p == "":
		return shownPath{}, errors.New("an empty path")
	case len(p) > 200:
		return shownPath{}, errors.New("a path of more than 200 characters")
	case strings.ContainsFunc(p, func(r rune) bool { return unicode.IsControl(r) || r == unicode.ReplacementChar }):
		return shownPath{}, errors.New("a path with a sign that can't be printed")
	case strings.HasPrefix(p, "/") || strings.Contains(p, `\`) || strings.Contains(p, ":"):
		return bad("a path is counted from the project's root, with / between its names")
	case strings.HasPrefix(p, "!") || strings.HasPrefix(p, "#"):
		return bad("this is a list of files that are shown as they are: there is no exception and no comment in it")
	case strings.ContainsAny(p, "?[]{}") || strings.Contains(p, "**"):
		return bad("only * has a meaning, inside one name")
	}
	sp := shownPath{folder: strings.HasSuffix(p, "/"), exact: !strings.Contains(p, "*")}
	sp.parts = strings.Split(anycase.Fold(strings.TrimSuffix(p, "/")), "/")
	every := true
	for _, part := range sp.parts {
		if part == "" || part == "." || part == ".." {
			return bad("a path is counted from the project's root down, name by name")
		}
		every = every && strings.Trim(part, "*") == ""
	}
	if every {
		return bad("this names everything")
	}
	return sp, nil
}

// NewUnredacted returns what is shown as it is in a project whose user approved paths:
// the tests by their names, and those. It fails if one of them has no meaning
// (CheckShownPath), or they are too many.
func NewUnredacted(paths []string) (*Unredacted, error) {
	if len(paths) > MaxShownPaths {
		return nil, fmt.Errorf("%d paths of files to show as they are: at most %d", len(paths), MaxShownPaths)
	}
	u := &Unredacted{}
	for _, p := range paths {
		sp, err := readShownPath(p)
		if err != nil {
			return nil, err
		}
		u.approved = append(u.approved, sp)
	}
	return u, nil
}

// ShownBy reports whether the approved path p names the file name, a path from the
// workspace's root, as CheckShownPath reads p. A path that doesn't pass names none.
func ShownBy(p, name string) bool {
	sp, err := readShownPath(p)
	return err == nil && sp.names(strings.Split(anycase.Fold(cleanName(name)), "/"))
}

func (sp shownPath) names(file []string) bool {
	if sp.folder && len(file) <= len(sp.parts) || !sp.folder && len(file) != len(sp.parts) {
		return false
	}
	for i, part := range sp.parts {
		if ok, _ := path.Match(part, file[i]); !ok {
			return false
		}
	}
	return true
}

func cleanName(name string) string {
	return strings.TrimPrefix(path.Clean("/"+strings.ReplaceAll(name, `\`, "/")), "/")
}

// oneKeyRE is a file that is one key or certificate. Tools log in with what the other
// secret files hold (.env, .npmrc, credentials.json); with these, tests sign and verify.
var oneKeyRE = regexp.MustCompile(`(?i)(?:^|/)(?:id_(?:rsa|dsa|ecdsa|ed25519)|[^/]+\.(?:key|pem|p12|pfx|jks|keystore))$`)

// of returns what the file name shows as it is, read by profile p. ignored says that git
// ignores it.
//
// A secret file by its name (the caller's stricter profile) is shown only if it is a key
// or a certificate, or if the user approved it by its own path: no * and no folder opens a
// file that tools log in with. A file that git ignores is somebody's own, whatever folder
// it is in, and only an approved path opens it.
func (u *Unredacted) of(name string, p Profile, ignored bool) store.AsIs {
	if u == nil {
		return store.AsIsNothing
	}
	name = cleanName(name)
	login := p == ProfileSecretHeavy && !oneKeyRE.MatchString(name)
	file := strings.Split(anycase.Fold(name), "/")
	for _, sp := range u.approved {
		if (!login || sp.exact && !sp.folder) && sp.names(file) {
			return store.AsIsAll
		}
	}
	switch {
	case login || ignored:
		return store.AsIsNothing
	case TestFile(name):
		return store.AsIsTests
	case strings.HasSuffix(file[len(file)-1], ".rs"):
		return store.AsIsParts
	}
	return store.AsIsNothing
}

// rustTests returns the parts of a Rust source file that are its tests: from
//
//	#[cfg(test)]
//	mod tests {
//
// at the start of two lines to the next line that is just "}". Rust keeps a file's unit
// tests so, and the compiler leaves them out of the program.
//
// Nothing is guessed: no brace is counted, since a string or a comment can hold one.
// Between the two every line is indented or empty, as rustfmt writes it. If one is not,
// it can't be told from the text where the tests end, and the file has no such part. A
// part that ends early by this leaves more hidden, never less.
func rustTests(text string) [][2]int {
	var parts [][2]int
	start, state := 0, 0 // state: 0 outside, 1 after #[cfg(test)], 2 inside
	for at := 0; at < len(text); {
		end := strings.IndexByte(text[at:], '\n')
		if end < 0 {
			end = len(text) - at
		}
		line := strings.TrimRight(text[at:at+end], " \t\r")
		switch {
		case state == 2 && line == "}":
			parts, state = append(parts, [2]int{start, at}), 0
		case state == 2 && line != "" && line[0] != ' ' && line[0] != '\t':
			state = 0
		case state == 1 && rustModRE.MatchString(line):
			start, state = at+end, 2
		case state == 1 && strings.HasPrefix(line, "#["): // another attribute of the module
		case state != 2:
			state = 0
		}
		if state == 0 && line == "#[cfg(test)]" {
			state = 1
		}
		at += end + 1
	}
	return parts
}

var rustModRE = regexp.MustCompile(`^(pub(\([a-z]+\))? )?mod [A-Za-z_][A-Za-z0-9_]* \{$`)

// AsIs returns what the file name shows as it is when e reads it with profile p
// (RedactFile). ignored says that git ignores it.
func (e *Engine) AsIs(name string, p Profile, ignored bool) store.AsIs {
	return e.unredacted.of(name, p, ignored)
}

// The names that tests go by. A name is read as its words: cut at every sign and digit and
// where a capital begins one (UserServiceTest, test_login, Shop.UnitTests).
var (
	// testWords make a folder one of tests as its first or its last word, and a file of
	// source code too, but for "testing": ab_testing.rb is a feature.
	testWords = words("test tests testing unittest unittests")
	// testFolders are one by their whole name. "fixtures", "mocks" and "examples" are not
	// here: a project keeps the data of its seeds, demos and documentation under them as
	// well. Below a folder of tests they count with it.
	testFolders = words("spec specs e2e testdata __mocks__ __fixtures__ __snapshots__")
	// environments are folders whose subfolders are named after where something runs, and
	// "test" is such a place, with servers and passwords of its own: deploy/test/,
	// k8s/overlays/testing/. Below one of them a folder called just that is no folder of
	// tests. One with a longer name is (deploy/smoke-tests/).
	environments = words("environments environment envs env overlays inventories inventory clusters stages stacks " +
		"deploy deployment deployments k8s kubernetes helm charts terraform ansible infra infrastructure ops .github .gitlab .circleci")
	// testFiles are one by their whole name: they can be nothing else.
	testFiles = words("conftest.py phpunit.xml phpunit.xml.dist")
	// specLanguages have tests called spec (user_spec.rb, cart.spec.ts), and the second
	// ones Cypress's too (login.cy.js).
	specLanguages    = words("rb js mjs cjs jsx ts mts cts tsx")
	cypressLanguages = words("js mjs cjs jsx ts mts cts tsx")
	// integrationRE is Maven's name for a test that runs late: OrderIT.java.
	integrationRE = regexp.MustCompile(`[a-z0-9]IT\.(?:java|kt)$`)
)

// TestFile reports whether the file name, a path from the workspace's root, is one of the
// project's tests by its name or by a folder that it is in: the code of a test, or its
// data.
//
// By its own name only a file of source code is one. "Test" is also the name of a place
// where a program runs, with real servers and passwords: application-test.yml,
// appsettings.Test.json, group_vars/test.yml. Such a file of settings or data counts only
// through its folder, and a folder called just "test" doesn't below one that holds a
// folder for each such place (environments).
func TestFile(name string) bool {
	parts := strings.Split(cleanName(name), "/")
	above := false // an environments folder
	for _, d := range parts[:len(parts)-1] {
		fold := strings.ToLower(d)
		if testFolders[fold] || !(above && (fold == "test" || fold == "testing")) && firstOrLast(wordsOfName(d), testWords) {
			return true
		}
		above = above || environments[fold]
	}
	base := parts[len(parts)-1]
	fold := strings.ToLower(base)
	ext := strings.TrimPrefix(path.Ext(fold), ".")
	if testFiles[fold] || ext == "snap" || ext == "phpt" {
		return true
	}
	if languageOf(base) == nil {
		return false
	}
	ws := wordsOfName(base[:len(base)-len(path.Ext(base))])
	if len(ws) == 0 {
		return false
	}
	first, last := ws[0], ws[len(ws)-1]
	return first != "testing" && testWords[first] || last != "testing" && testWords[last] ||
		last == "spec" && specLanguages[ext] || last == "cy" && cypressLanguages[ext] || integrationRE.MatchString(base)
}

func firstOrLast(ws []string, in map[string]bool) bool {
	return len(ws) > 0 && (in[ws[0]] || in[ws[len(ws)-1]])
}

// wordsOfName returns the words of a file's or a folder's name, in small letters.
func wordsOfName(name string) (ws []string) {
	rs := []rune(name)
	start := -1
	end := func(i int) {
		if start >= 0 {
			ws = append(ws, strings.ToLower(string(rs[start:i])))
		}
		start = -1
	}
	for i, r := range rs {
		switch {
		case !unicode.IsLetter(r):
			end(i)
			continue
		case start >= 0 && unicode.IsUpper(r) && (unicode.IsLower(rs[i-1]) || i+1 < len(rs) && unicode.IsLower(rs[i+1])):
			end(i) // userTest, and HTTPTest before its last capital
		}
		if start < 0 {
			start = i
		}
	}
	end(len(rs))
	return ws
}

// issuerRules are the built-in rules for a token whose form names who issued it. Such a
// token is hidden in a test too, unless the user approved the file: it is rarely made up,
// and one that is real opens an account.
var issuerRules = words("github-token gitlab-token slack-token slack-webhook teams-webhook discord-webhook stripe-key " +
	"anthropic-key openai-key google-api-key google-oauth-token google-oauth-secret huggingface-token aws-access-key-id " +
	"npm-token pypi-token sendgrid-key notion-token supabase-key braintree-token doppler-token mapbox-token azure-devops-token")

// formRules are those of gitleaks' rules with a form of their own (not serviceRules) that
// name no issuer: any token, key or password can stand there.
var formRules = words("gitleaks:jwt gitleaks:jwt-base64 gitleaks:curl-auth-header gitleaks:curl-auth-user " +
	"gitleaks:kubernetes-secret-yaml gitleaks:nuget-config-password gitleaks:sidekiq-sensitive-url gitleaks:age-secret-key")

// byIssuer reports whether rule finds a token by the form that its issuer gave it.
func byIssuer(rule string) bool {
	rule = strings.TrimPrefix(rule, "decoded/")
	return issuerRules[rule] || strings.HasPrefix(rule, "gitleaks:") && !serviceRules()[rule] && !formRules[rule]
}

// byKeyName reports whether rule takes a value for a secret by the name in front of it.
func byKeyName(rule string) bool { return keyRules[rule] || serviceRules()[rule] }

// leaves reports whether f, found in text of origin o, is no finding because a file shows
// its value as it is.
//
// In such a file (Origin.AsIs) that is what only a rule finds. A value that the store
// matches in all text is found by that too, and stays hidden. One whose marker the sandbox
// took to another place is left nowhere, so a secret can't be read by moving its file here
// (fsproj's stayHidden asks the same through Hidden, and keeps the place hidden for good).
// A value that is cut, or that holds a known one in another form, is nobody's to judge.
//
// A Rust file's tests are such a file inside one of the program (parts, from rustTests).
//
// In any other file nothing is left, and what is found there is a known value from then on,
// in the tests too. In a text that is no file (what git prints, a host's answer, what the
// user types) a value is left that a file shows: else that text would make it a known one.
func (e *Engine) leaves(text string, f Finding, o store.Origin, parts [][2]int) bool {
	if f.of != nil || f.cut || f.has || strings.Contains(f.Rule, "known-value") || f.Rule == "moved-value" {
		return false
	}
	s, end := trimSpace(text, f.Start, f.End)
	v := text[s:end]
	kind := o.AsIs
	if kind == store.AsIsParts {
		kind = store.AsIsNothing
		if slices.ContainsFunc(parts, func(p [2]int) bool { return p[0] <= f.Start && f.End <= p[1] }) {
			kind = store.AsIsTests
		}
	}
	switch kind {
	case store.AsIsNothing:
		return !o.InFile && e.store.Left(v)
	case store.AsIsNamed:
		if !byKeyName(f.Rule) {
			return false
		}
	case store.AsIsTests:
		if byIssuer(f.Rule) {
			return false
		}
	}
	if en, ok := e.store.Find(v); ok && (matched(en) || e.store.Carries(en.ID)) {
		return false
	}
	if !e.dry {
		e.store.Leave(v)
	}
	return true
}
