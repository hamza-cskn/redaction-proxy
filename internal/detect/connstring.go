package detect

import (
	"regexp"
	"slices"
	"strings"

	"redactproxy/internal/marker"
)

// A connection string says in one value where a program connects to and as whom. Its
// passwords and keys are secrets, and nothing else in it is: hidden as a whole, the
// program knows no host, and who answers "no secret" for the whole gives the password
// away. Three forms are read.

var (
	// connPairRE is one "name=value;" of an ADO.NET, ODBC or Azure connection
	// string; a value may be quoted.
	connPairRE = re(`\s*([A-Za-z][A-Za-z0-9 _]*?)\s*=\s*('[^']*'|"[^"]*"|[^;]*?)\s*(?:;|$)`)
	// libpqPairRE is one of PostgreSQL's (host=db user=app password='a b'), with a
	// blank behind it.
	libpqPairRE = re(`\s*([a-z][a-z_]*)\s*=\s*('(?:[^'\\]|\\.)*'|[^\s';][^\s;]*)(?:\s+|$)`)
	// redisPairRE is one of what StackExchange.Redis takes behind its hosts, and
	// redisHostsRE is these: cache:6379,replica:6379,password=…,ssl=True.
	redisPairRE  = re(`\s*([A-Za-z]+)\s*=\s*([^,]*?)\s*(?:,|$)`)
	redisHostsRE = re(`^(?:\s*(?:[A-Za-z0-9._\-\x00]+|\[[0-9A-Fa-f:]+\])(?::[0-9]{1,5})?\s*,)+`)
)

// connPair is one name=value of a connection string: its name in lower case and without
// blanks, and where its value stands, without quotes.
type connPair struct {
	name string
	s, e int
}

// connPairs returns the pairs of v, from at on, if it is nothing but pairs of p's form.
func connPairs(v string, at int, p *regexp.Regexp) []connPair {
	var out []connPair
	end := at
	for _, m := range p.FindAllStringSubmatchIndex(v[at:], -1) {
		if at+m[0] != end {
			return nil
		}
		end = at + m[1]
		s, e := trimQuotes(v, at+m[4], at+m[5])
		out = append(out, connPair{strings.ToLower(strings.ReplaceAll(v[at+m[2]:at+m[3]], " ", "")), s, e})
	}
	if end != len(v) {
		return nil
	}
	return out
}

// connString returns the pairs of v when v is a connection string: one that says where
// to connect to. A Redis that says nothing but a name first (alice,mode=fast) has to
// have a password.
func connString(v string) []connPair {
	if strings.Contains(v, "\n") || !strings.Contains(v, "=") {
		return nil
	}
	named := func(ps []connPair, names map[string]bool) bool {
		return slices.ContainsFunc(ps, func(p connPair) bool { return names[p.name] })
	}
	for _, p := range []*regexp.Regexp{connPairRE, libpqPairRE} {
		if ps := connPairs(v, 0, p); len(ps) > 1 && named(ps, connPlaces) {
			return ps
		}
	}
	hosts := redisHostsRE.FindString(v)
	if hosts == "" {
		return nil
	}
	if ps := connPairs(v, len(hosts), redisPairRE); strings.Contains(hosts, ":") || named(ps, map[string]bool{"password": true}) {
		return ps
	}
	return nil
}

// connPlaces are the names of where to connect to.
var connPlaces = words("server host hostaddr hostname datasource addr address networkaddress endpoint accountname")

// connSecrets returns findings, offset by off, for the secrets of v, when v is a
// connection string. Each password and key is a finding, and so is a random-looking
// value under another name; the server, the database and the options stay. One with
// neither a password nor a key has no secret, unless another name says that it has
// one: then ok is false, and v is judged as a whole.
func connSecrets(v string, off int) (fs []Finding, ok bool) {
	secret, other, user := false, false, ""
	pairs := connString(v)
	for _, p := range pairs {
		if p.name == "user" || p.name == "userid" || p.name == "uid" || p.name == "username" {
			user = v[p.s:p.e]
		}
	}
	for _, p := range pairs {
		val := unmasked(v[p.s:p.e])
		var t marker.Type
		switch {
		case (strings.HasSuffix(p.name, "password") || p.name == "pwd") && defaultPassword(user, val):
			secret = true // postgres' own is postgres, as in a URL
		case strings.HasSuffix(p.name, "password") || p.name == "pwd" || p.name == "pass":
			t, secret = marker.Password, true
		case hasSuffixAny(p.name, "key", "secret", "token", "signature") && !fileForm(val):
			t, secret = marker.APIKey, true
		case p.name == "driver": // {ODBC Driver 18 for SQL Server}
		case urlValueRE.MatchString(val):
			fs = append(fs, randomURLParts(v[p.s:p.e], off+p.s)...)
		case slices.ContainsFunc(strings.FieldsFunc(val, func(r rune) bool { return strings.ContainsRune(`,:\/`, r) }),
			func(p string) bool { return len(p) >= 16 && entropy(p) >= 3.5 && !slug(p) }):
			t, other = marker.Token, true
		default:
			other = other || settingSecret(p.name, val)
		}
		if t != "" && val != "" && !variable(val, v) {
			fs = append(fs, Finding{Start: off + p.s, End: off + p.e, Type: t, Rule: "secret-heavy-conn", prio: 65})
		}
	}
	if len(pairs) == 0 || !secret && other {
		return nil, false
	}
	return fs, true
}

// ConnectionSecrets returns where the secrets of v stand, the value of the setting key,
// when that is a connection string, with their types.
func ConnectionSecrets(key, v string) (fs []Finding, ok bool) {
	if _, secret := keyType(EnglishName(key)); secret {
		return nil, false // a password can have any form
	}
	return connSecrets(v, 0)
}

// connectionNamed reports whether toks, the words of a name, say that the value is what
// a program connects with: DB_CONN_STR, ConnectionString, SENTRY_DSN. That is an
// address more often than not, with a password that other rules find.
func connectionNamed(toks []string) bool {
	last, prev := "", ""
	if n := len(toks); n > 0 {
		last = toks[n-1]
		if n > 1 {
			prev = toks[n-2]
		}
	}
	switch last {
	case "dsn", "connstr", "connstring", "connectionstring":
		return true
	case "str", "string":
		return prev == "conn" || prev == "connection"
	}
	return false
}
