package detect

import "strings"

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
	"await new this self function lambda return not and var let const",
	"bool int any object bytes number boolean unknown",
)

// defaults are the passwords of examples and fresh installs that are
// words of their own: a key rule hides one where it is a value
// (DB_PASSWORD=admin), and it is matched nowhere else.
var defaults = words(
	// More words for a secret, and what examples put in its place.
	"passphrase passwords secrets tokens credentials apikey api_key key auth login",
	"changeme change-me change_me changeit replaceme placeholder sample dummy foobar",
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

// CommonWord reports whether v is on the list, whatever its case, or is
// one character repeated (xxxx, ****, 0000).
func CommonWord(v string) bool {
	lv := strings.ToLower(strings.TrimSpace(v))
	return lv != "" && (allSame(lv) || stopwords[lv] || defaults[lv])
}

// isPlaceholder reports values that stand in for a secret instead of being one:
// template variables, masks and type names.
func isPlaceholder(v string) bool {
	lv := strings.ToLower(strings.TrimSpace(v))
	if lv == "" {
		return true
	}
	for _, p := range []string{"$", "%", "<", "{{", "#{"} {
		if strings.HasPrefix(lv, p) {
			return true
		}
	}
	return allSame(lv) || stopwords[lv]
}
