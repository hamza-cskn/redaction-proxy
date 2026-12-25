package detect

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
)

// Words that are no secret wherever they stand. This is the one list:
// the key rules, the matcher of known values and discover all go by it.
//
// A value that was found once is matched from then on wherever it occurs
// (known.go). For a word that code, configuration and documentation are
// full of, that turns the user's own source into markers: a README's
// postgres://user:password@host made every "password" one. So a word on
// the list is hidden where a rule finds it as a password (the password of
// a URL) and matched nowhere else. What that costs: a real password that
// is one of these words is in clear outside the place it was found in.
//
// The list holds what is both ordinary in text and a typical example or
// default password. It is no dictionary: a word that is only ordinary
// (blue) or only a bad password (hunter2) is not on it.

// stopwords stand where a secret would, and say there is none: words for
// a secret, literals, type names and keywords. A key rule takes none of
// them for a value (password: null, token: string).
var stopwords = words(
	"password passwd pass secret token",
	"null none nil true false undefined",
	"string str required optional example redacted hidden empty default value",
	"await async new this self function lambda return not and var let const",
	"bool int any object bytes number boolean unknown",
	// How a value is kept: Laravel's 'password' => 'hashed'.
	"hashed encrypted",
)

// defaults are the passwords of examples and fresh installs that are
// words of their own: a key rule hides one where it is a value
// (DB_PASSWORD=admin), and it is matched nowhere else.
var defaults = words(
	// More words for a secret, and what examples put in its place.
	"passphrase passwords secrets tokens credentials apikey api_key key auth login",
	"changeme change-me change_me changeit replaceme placeholder sample dummy fake foobar",
	// What GitHub takes for the password where the user is a token.
	"x-oauth-basic",
	// Accounts and roles: the default password is the account's name.
	"root admin administrator superuser sysadmin user username guest anonymous nobody",
	"test tests testing tester demo temp local dev development staging prod production",
	"app application service server database master public private",
	// Products whose default password is their name.
	"postgres postgresql mysql mariadb redis mongo mongodb rabbitmq elastic kafka minio",
	"oracle docker vagrant ubuntu jenkins tomcat grafana",
	// Runs of the keyboard and the alphabet. Shorter runs of digits are
	// covered by the rule on short numbers (known.go).
	"123456 1234567 12345678 123456789 1234567890 abcd abcde abcdef qwerty asdf asdfgh",
)

func words(groups ...string) map[string]bool {
	m := map[string]bool{}
	for _, g := range groups {
		for _, w := range strings.Fields(g) {
			m[w] = true
		}
	}
	return m
}

// keywords are the words that a language has for itself, of those whose source files are
// read here (languages). As the name of a variable most of them can't stand.
var keywords = words(
	"abstract alias and as assert async await base begin bool boolean break byte case catch chan char checked class clone const constructor continue",
	"crate debugger declare def default defer del delegate delete do double dyn echo elif else elseif elsif empty end endif endforeach endfor endwhile enum",
	"ensure event except exit explicit export extends extern fallthrough false final finally fixed float fn for foreach from func function get global go goto",
	"guard if impl implements implicit import in include inline instanceof insteadof int interface internal is isset keyof lambda let lock long loop",
	"match mod module mut namespace native new next nil none nonlocal not null number object operator or out override package params parent pass print",
	"private protected public raise range readonly redo ref register require rescue retry return sealed self set short signed sizeof stackalloc",
	"static strictfp string struct super switch symbol synchronized template then this throw throws trait transient true try type typedef typeof",
	"undef undefined union unless unknown unsafe unset unsigned until use using val var virtual void volatile when where while with xor yield",
)

// CommonWord reports whether v is on the list, whatever its case, is one
// character repeated (xxxx, ****, 0000), or the name of an algorithm: the
// docstring of "hashed_password: Argon2 hash for …" tells how it is made, and
// the code beside it calls an Argon2PasswordHasher. So is a word that a language
// has for itself (keywords): code can't do without it.
func CommonWord(v string) bool {
	return everyones(v) || keywords[strings.ToLower(strings.TrimSpace(v))]
}

// everyones is CommonWord without the words of the languages.
func everyones(v string) bool {
	lv := strings.ToLower(strings.TrimSpace(v))
	return lv != "" && (allSame(lv) || stopwords[lv] || defaults[lv] || algorithms[lv])
}

// CodeWord reports whether v can be a name in code, and nothing says that it is more:
// words of letters, joined as names are (sunshine, tigerCount, cf_auth_type,
// time.Local). One with a digit in it is none, nor is a random one: Tiger2024 is
// hidden in the code as well.
func CodeWord(v string) bool {
	letters := strings.IndexFunc(v, func(r rune) bool { return !unicode.IsLetter(r) && r != '_' && r != '.' }) < 0
	return letters && len(v) <= maxTextLike && !slices.ContainsFunc(strings.FieldsFunc(v, func(r rune) bool { return !unicode.IsLetter(r) }), func(w string) bool { return !wordLike(w) }) &&
		(len(v) < 8 || textLike(v))
}

// wordOnly reports whether v is letters and nothing else, and can be
// words (wordLike).
func wordOnly(v string) bool {
	return wordLike(v) && strings.IndexFunc(v, func(r rune) bool { return !unicode.IsLetter(r) }) < 0
}

// keyRules are the rules that take a value for a secret by the name of
// its key alone, whatever the value looks like.
var keyRules = words("assignment key-context xml-element env-pair option-pair env-statement login-password-flag api-key-header authorization-header argument header-statement curl-key")

// plainWord reports whether v, found by rule as a secret of type t, is a
// plain word: a password by its key's name alone that is letters and
// nothing else, and can be words (wordLike): sunshine, TestScalar, and
// the "want" of "unexpected PWD: want %s". A key's name is weak evidence,
// and after one in code and prose stands any word: 9873 of the 10311
// findings in 500 of Go's own test files were "want". Outside a secret
// file such a word is hidden where it was found and matched nowhere else
// (Engine.plain), unless the mode is paranoid. What that costs: a real
// password that is letters only, in a file that is no secret file, is in
// clear outside the place it was found in.
//
// One digit or sign makes it a password like any other (hunter2, kedi12,
// correct-horse; a hyphen at its end only says that more comes: pypi-), and so
// does a run of six consonants (qkzjvhrmxwpt). Of eight
// letters and more it has to read as text as well (textLike): more than a third
// of all random strings of 16 letters, an app's password, have no such run.
// Tokens and keys are none: a rule takes only a random-looking value for
// one, and what of those reads as a name is hidden the same way (named).
// Neither is the password of a URL, or what another rule finds by
// the shape around it: that says more than a name. The password of an
// SQL statement (IDENTIFIED BY 'petclinic') is one all the same: in a
// project's own scripts it is the application's name, which is its
// database, its user and its package too.
func plainWord(rule string, t marker.Type, v string) bool {
	v = strings.TrimRight(v, "-_")
	return t == marker.Password && (keyRules[rule] || rule == "sql-identified-by" || rule == "sql-password" || rule == "gitleaks:curl-auth-user") && wordOnly(v) &&
		(len(v) < 8 || textLike(v) || strings.IndexFunc(v, func(r rune) bool { return r >= utf8.RuneSelf }) >= 0)
}

// isPlaceholder reports values that stand in for a secret instead of being one:
// template variables (={{ is n8n's), a style sheet's too, masks, type names, words
// that say it was removed, a key that everybody has, and an address's stand-in the
// store no longer knows.
func isPlaceholder(v string) bool {
	lv := strings.TrimRight(strings.ToLower(strings.TrimSpace(v)), ".,;:")
	if lv == "" {
		return true
	}
	if in := strings.Trim(lv, `'"`); in != lv && verbRE.FindString(in) == in && in != "" {
		return true // '%s', in a shell's quotes inside of a format
	}
	for _, p := range []string{"$", "%", "<", "{{", "#{", "={{", "var(--"} {
		if strings.HasPrefix(lv, p) {
			return !signFirst(v)
		}
	}
	return allSame(lv) || stopwords[lv] || exampleIDs[lv] || howItLooksRE.MatchString(v) || gitlabWords(lv) || saysRemoved(lv) || saysNothing(lv) || standin.EmailForm(lv) ||
		slices.ContainsFunc(emulatorKeys, func(k string) bool { return strings.HasPrefix(lv, k) })
}

// howItLooksRE is a regular expression that says how a secret looks, as a test of an answer has
// one in its place: ([a-zA-Z0-9-_.]{115}), [^{}\s]+. It is one class of characters, with a
// range, a kind of them or a "^" in it, and how many there may be.
var howItLooksRE = re(`^\^?\(?(?:\?:)?\[(?:\^|[^\[\]]*(?:a-z|A-Z|0-9|a-f|A-F|\\[wdsWDS]))[^\[\]]*\](?:[+*]|\{[0-9]+(?:,[0-9]*)?\})\??\)?\$?$`)

// exampleIDs are the UUIDs of the standard (RFC 9562's predecessors) and of Wikipedia.
// Documentation and tests have them in place of one.
var exampleIDs = words("550e8400-e29b-41d4-a716-446655440000 123e4567-e89b-12d3-a456-426614174000 123e4567-e89b-12d3-a456-426655440000")

// emulatorKeys are how the keys begin that Azurite and the emulator of Cosmos DB
// have built in, in lower case. Everybody has them, and what signs with a marker
// instead can't reach its emulator.
var emulatorKeys = []string{"eby8vdm02xnocqflquwjpllmetlcdxj1ouzft50u", "c2y6ydjf5/r+ob0n8a7cgv30vrdjiwehlm+4qdu5"}
