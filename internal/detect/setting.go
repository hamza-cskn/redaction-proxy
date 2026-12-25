package detect

import (
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"unicode"

	"redactproxy/internal/marker"
)

// A secret file (.env) holds settings next to its secrets, and the
// application reads them: a marker for a port, a path or a table's name
// stops it, and as a known value the same text is a marker in the code too.
// Under a name that is no secret's (keyType) two things tell a setting: a
// form that no password has by chance (settingName.form), and words under a
// name that says what they are (settingName.what). Words alone say nothing:
// AUTH_ADMIN=sunshine and MY_THING=CorrectHorseBatteryStaple may be
// passwords, and stay hidden.

// nameKind is what a setting's name says about its value.
type nameKind uint8

const (
	nameSilent nameKind = iota // nothing: APP_NAME, REDIS_URL
	nameTopic                  // it has to do with logins or keys: AUTH_ADMIN, SESSION_COOKIE
	nameAbout                  // it is about a secret, and not the secret: TOKEN_TTL, RSA_KEY_SIZE
	nameSecret                 // it is one, or can be: JWT_KEY, DB_PASSWORD_PROD, SIGNING_SALT
)

// settingName is what a setting's name says.
type settingName struct {
	kind   nameKind
	what   bool // its last word says what the value is: a type, a header, a user's name
	host   bool // or that it is a host
	place  bool // or a file or a directory
	number bool // the value can be a number: SESSION_MAX_AGE

	image    bool // the value can be a container image's name
	flags    bool // or a command line's options
	measure  bool // of these, one that ends in what the number counts: IDLE_SECONDS
	password bool // of nameSecret: a password's, where no form tells a setting
	webhook  bool // a webhook's, whose address is the secret
}

var (
	// secretWordRE matches a word of a name that says its value is a
	// secret, on its own or at the end of a compound: key, dbpass.
	secretWordRE = re(`(?:pass(?:word|wd|phrase|code)?|phrase|pwd|secret|token|key|salt|credential|cred|code|pin|otp)s?$`)

	// aboutWords say, after a secret's word, that the value is something
	// about the secret: how long it lasts, how large it is, where it is
	// kept, what it is called. So do the words that end a setting's name
	// (settingWords). "Number" is none: PIN_NUMBER is the PIN.
	aboutWords = words(
		"size length count limit max min maximum minimum quota rate depth cost rounds iterations retries attempts",
		"expiry expires expiration expire duration interval period window age within seconds secs minutes mins hours days",
		"source table column field fields algorithm algorithms alg algo cipher ciphers curve format version scheme protocol policy strategy model class",
		"header headers param params claim claims scope scopes attribute attributes attrs realm region",
		"prefix suffix label title description pattern patterns enabled disabled required optional",
		"types modes methods providers backends drivers adapters policies strategies kind mechanism mechanisms",
		"samesite clientid role roles attr map mapping event events flow prompt guard handler resolver priority security",
		"serializer serialization authenticator hasher authtype authmode authmethod authsource loglevel sslmode tlsmode",
	)
	// hostWords and placeWords are about words too: where something is.
	hostWords  = words("host hosts hostname hostnames domain domains url urls uri uris endpoint endpoints addr address addresses origin origins issuer audience server servers proxy proxies broker brokers registry")
	placeWords = words("path paths file files filename dir directory folder location root store storage")
	// thingWords end a name that says nothing about a secret, and say that
	// the value is what something is called: DATASOURCE_USERNAME, MONGO_DB.
	thingWords = words("user username db dbname database schema bucket queue topic namespace cluster project")
	// flagWords end the name of what a program is started with: NODE_OPTIONS, JAVA_OPTS.
	flagWords = words("options opts args flags")

	// measureWords end a name by what its number counts, and perWords may stand
	// behind one of them: TOKEN_EXPIRES_IN, TOKEN_LIMIT_DAILY.
	measureWords = words(
		"ms millis milliseconds seconds secs minutes mins hours days weeks months years ttl lifetime expiry expires expire expiration",
		"timeout interval period duration age size length bytes limit count max min maximum minimum rounds iterations retries port quota",
	)
	perWords = words("in hourly daily weekly monthly yearly")

	// innocentWords hold a secret's word, and have nothing to do with one.
	innocentWords = words("author authors keyword keywords keyboard webauthn")
)

// choices are the words that a setting can be one of, by the last word of its name:
// SMTP_AUTH=login, SESSION_SECURE_COOKIE=auto, JWT_TOKEN_LOCATION=cookies. That word
// may stand for a secret too, or for a place, which has other forms, so only what is
// on the list is a setting.
var choices = map[string]map[string]bool{
	"auth": loginWays, "authentication": loginWays,
	"secure": words("auto always never"), "cookie": words("auto always never"),
	"location": storeKinds, "storage": storeKinds,
}

// loginWays are how a server lets somebody in, the mechanisms of SMTP, SASL and HTTP,
// and what it asks of a client's certificate. storeKinds are where a program keeps
// or looks for something.
var (
	loginWays = words(
		"none auto automatic plain login cram-md5 crammd5 digest-md5 ntlm gssapi kerberos external xoauth2 oauthbearer",
		"scram-sha-1 scram-sha-256 scram-sha-512 basic digest bearer negotiate oauth oauth2 oidc saml ldap mtls trust peer ident md5",
		"need want require required request requested optional require-and-verify verify-if-given",
	)
	storeKinds = words("cookie cookies header headers json query query-string memory redis memcached database db file files disk filesystem local session localstorage sessionstorage s3")
)

// chosen reports whether v is one of the words that the setting key can be one of, or
// several of them, or the letters that something is chosen from.
func chosen(key, v string) bool {
	toks := splitIdent(key)
	if len(toks) > 0 && lettersWords[toks[len(toks)-1]] && inOrder(v) {
		return true
	}
	if len(toks) == 0 || choices[toks[len(toks)-1]] == nil {
		return false
	}
	its := strings.FieldsFunc(strings.ToLower(v), func(r rune) bool { return r == ' ' || r == ',' })
	return len(its) > 0 && !slices.ContainsFunc(its, func(it string) bool {
		return !choices[toks[len(toks)-1]][strings.ReplaceAll(it, "_", "-")]
	})
}

// lettersWords say that the value is an alphabet: PASSWORD_CHARACTERS.
var lettersWords = words("characters chars charset alphabet letters")

// inOrder reports whether v is letters and digits in their order, some of them left out:
// abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789.
func inOrder(v string) bool {
	n, runs, last := 0, 0, byte(255)
	for i := range len(v) {
		if isAlnum(v[i]) {
			if n++; v[i] <= last {
				runs++
			}
			last = v[i]
		}
	}
	return n >= 20 && 8*runs <= n
}

// about reports whether w, a word of a name, is about a secret or says what the value
// is.
func about(w string) bool { return aboutWords[w] || settingWords[w] || hostWords[w] || placeWords[w] }

func readName(key string) settingName {
	toks := slices.DeleteFunc(splitIdent(key), func(t string) bool { return innocentWords[t] })
	if len(toks) == 0 {
		return settingName{number: true}
	}
	if i := len(toks) - 2; i >= 0 && aboutWords[toks[i]+toks[i+1]] {
		toks = append(toks[:i], toks[i]+toks[i+1]) // SAME_SITE, CLIENT_ID
	}
	last := toks[len(toks)-1]
	n := settingName{host: hostWords[last], place: placeWords[last]}
	unit := last
	if len(toks) > 1 && perWords[last] {
		unit = toks[len(toks)-2]
	}
	n.measure = measureWords[unit]
	n.image, n.flags = last == "image", flagWords[last]
	n.what = about(last) && !n.host && !n.place
	if !secretish.MatchString(strings.Join(toks, "_")) {
		n.what, n.number = n.what || thingWords[last], true // MAX_CONN, REDIS_DB=0
		return n
	}
	n.kind, n.number = nameTopic, slices.ContainsFunc(toks, about)
	n.webhook = slices.Contains(toks, "webhook") || slices.Contains(toks, "webhooks")
	for i := len(toks) - 1; i >= 0; i-- {
		switch {
		case secretWordRE.MatchString(toks[i]):
			n.kind, n.password = nameSecret, passwordWord.MatchString(toks[i])
			n.number = n.number && last == "tokens" // how many there may be: MODEL_MAX_TOKENS
			return n
		case about(toks[i]) && slices.ContainsFunc(toks[:i], secretWordRE.MatchString):
			n.kind = nameAbout
			return n
		}
	}
	return n
}

// settingSecret reports whether v, the value of key in a secret file, is a
// secret, where key is no secret's name (keyType). A name that ends in a
// setting's word (settingKey) or says nothing makes it one when it looks
// random, and one that has to do with secrets always, unless it can only be
// a setting (setting). Under a name that can be a secret's only a file's
// name is none, and how many tokens there may be, and under a password's
// everything is one.
func settingSecret(key, v string) bool {
	n := readName(key)
	switch {
	case n.kind == nameSecret:
		return n.password || !fileForm(v) && !(n.number && isNumber(v))
	case (n.kind == nameSilent || settingKey(key)) && (!Random(v) || nameList(key, v) || dottedName(v)):
		return false
	}
	return !n.setting(v)
}

// dottedName reports whether v is the name of a module or a namespace, three words or more
// with dots between them: DatabaseOptions__MigrationsAssembly=FSH.Starter.Migrations.PostgreSQL.
func dottedName(v string) bool {
	return strings.Count(v, ".") > 1 && !strings.ContainsAny(v, "0123456789") && plainWords(v, ".", 0, 0)
}

// nameList reports whether v is a list of names under a name for several things, as a
// program is told what to show or to load: APP_SWITCHER_APPS=sfu,p2p,c2c,cloud. Each is one
// as in a slug, or as short as p2p.
func nameList(key, v string) bool {
	toks, its := splitIdent(key), strings.Split(v, ",")
	return len(toks) > 0 && strings.HasSuffix(toks[len(toks)-1], "s") && len(its) > 2 && !slices.ContainsFunc(its, func(it string) bool {
		it = strings.TrimSpace(it)
		return !shortNameRE.MatchString(it) && !slug("x-"+it)
	})
}

var shortNameRE = re(`^[a-z][a-z0-9]{1,2}$`)

const (
	// maxNumber is the most digits a setting's number has. A longer one can
	// be a PIN or a birthday too, and one from a secret file is matched in
	// the code as well (D-64), which a shorter one never is. So a week in
	// seconds (AUTH_REFRESH=604800) stays hidden in both until that is decided,
	// unless its name says that it is seconds (maxMeasure).
	maxNumber = 5
	// maxMeasure is the most digits a number has under a name that ends in what it
	// counts (IDLE_SECONDS=604800): some months in milliseconds, or terabytes. No
	// PIN has such a name.
	maxMeasure = 13
	// maxDuration is the most digits a time or a size has under a name that
	// says nothing about it.
	maxDuration = 6
	// shortWord is the longest word that textLike can't judge: oidc and
	// saml are two tokens each, as four random letters are. One longer than
	// longWord has room for four letters a token (distinguishedname), which
	// a random one of that length does not reach.
	shortWord = 4
	longWord  = 12
)

var (
	// plainNumberRE is a number, unitRE one with the unit that makes it a size
	// or a time (720h, 1.5GB, 6.hours), and periodRE a time of several parts
	// (1h30m, PT15M).
	plainNumberRE = re(`^[-+]?[0-9][0-9_]*(?:\.[0-9]+)?$`)
	unitRE        = re(`(?i)^[0-9]+(?:\.[0-9]+)?[ .]?(?:ns|us|ms|s|secs?|seconds?|m|mins?|minutes?|h|hrs?|hours?|d|days?|w|weeks?|months?|y|years?|b|[kmgt]i?b?|%)$`)
	periodRE      = re(`^(?:P(?:[0-9]+[YMWD])*(?:T(?:[0-9]+[HMS])+)?|(?:[0-9]+(?:ms|[smhdw])){2,})$`)
	digitsRE      = re(`[0-9_]+`)
	// productRE is a number written as a product: 1000 * 60 * 15.
	productRE = re(`^[0-9_ ()]+(?:[*+][0-9_ ()]+)+$`)
	// schemeRE is the start of an address that is no URL with an
	// authority: file:./data.db, stun:stun.example.com:19302.
	schemeRE = re(`^[a-z][a-z0-9+.\-]*:`)
	// variableRE is what names a variable in a value, and holds nothing:
	// ${HOME}, $HOME, {{ .Host }}, {tenant}, %kernel.project_dir%.
	variableRE = re(`\$?\{\{? ?\.?[A-Za-z_][A-Za-z0-9_.]* ?\}?\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_.]*%`)
	// fileNameRE is the name of a file that can hold a key or settings.
	fileNameRE = re(`^[A-Za-z0-9_.\-]+\.(?:key|pem|crt|cer|cert|der|p8|p12|pfx|jks|keystore|asc|gpg|pub|json|ya?ml|toml|ini|conf|cfg|env|txt|xml|properties|db|sqlite3?)$`)
	// fileEndRE is the end of any file's name.
	fileEndRE = re(`[A-Za-z0-9]\.[a-z][a-z0-9]{0,7}$`)
	// secretInRE matches a word for a secret in a value: a name that holds
	// one (mysecretvalue) is what people choose as a password.
	secretInRE = re(`(?i)passw|passphrase|secret|pwd|token|credential`)

	switches = words("true false yes no on off enabled disabled")
)

// isNumber reports whether v is a number or a product of numbers, none of
// them longer than a setting's.
func isNumber(v string) bool {
	return (plainNumberRE.MatchString(v) || productRE.MatchString(v)) &&
		!slices.ContainsFunc(digitsRE.FindAllString(v, -1), func(n string) bool { return len(digitsOnly(n)) > maxNumber })
}

// itemRE is one item of a list, or a part of a structured value: a value in
// quotes (groups 3 and 4) or bare (5), maybe with a name before it, in quotes
// and before ":" (1) or before "=" (2).
var itemRE = re(`(?:"([^"]*)"[ \t]*:[ \t]*|([A-Za-z_][A-Za-z0-9_.:\-]*)[ \t]*=[ \t]*)?(?:"([^"]*)"|'([^']*)'|([^ \t,;"'\[\]{}()]+))`)

// setting reports whether v, under the name n, can only be a setting: it
// has the form of one, reads as words where the name says what they are, or
// is a list of these.
func (n settingName) setting(v string) bool {
	if n.form(v) || n.number && isNumber(v) || n.measure && plainNumberRE.MatchString(v) && len(digitsOnly(v)) <= maxMeasure || hostPattern(v) || n.image && plainImage(v) || n.flags && plainFlags(v) {
		return true
	}
	// Between two items is a comma, a semicolon or a blank, and around the
	// list may be brackets.
	items, end := itemRE.FindAllStringSubmatch(v, -1), 0
	for _, m := range itemRE.FindAllStringIndex(v, -1) {
		gap := v[end:m[0]]
		if strings.Trim(gap, " \t,;[]{}()") != "" || end > 0 && !strings.ContainsAny(gap, " \t,;") {
			return false
		}
		end = m[1]
	}
	// A single name that holds a word for a secret is none, but where the
	// name is about one: AUTH_PASSWORD_RESET_TOKEN_TABLE=password_resets.
	named := n.what && (len(items) > 1 || n.kind == nameAbout || !secretInRE.MatchString(v))
	return len(items) > 0 && !slices.ContainsFunc(items, func(m []string) bool {
		name, it := m[1]+m[2], m[3]+m[4]+m[5]
		if secretName(name) {
			return it != "" && !fileForm(it)
		}
		if plainNumberRE.MatchString(it) {
			return !n.number || !isNumber(it)
		}
		return it != "" && !n.form(it) && !(named && plainWords(it, `-_.:\`, 4, 8))
	}) && strings.Trim(v[end:], " \t,;[]{}()") == ""
}

// imageNameRE is a container image's name with its tag (group 1), and maybe its digest.
var imageNameRE = re(`^([a-z0-9][a-z0-9._\-]*(?::[0-9]{1,5}/|/|:)[A-Za-z0-9._:/\-]+)(?:@sha256:[0-9a-f]{64})?$`)

// plainImage reports whether v is an image's name in words and short numbers:
// postgres:16-alpine.
func plainImage(v string) bool {
	m := imageNameRE.FindStringSubmatch(v)
	return m != nil && !secretInRE.MatchString(m[1]) && plainWords(m[1], "-_.:/", 4, 8)
}

// flagRE is one option of a command line: --max-old-space-size=4096, -Xmx2g.
var flagRE = re(`^--?([A-Za-z][A-Za-z0-9_.:+\-]*)(?:=(.+))?$`)

// plainFlags reports whether v is options of a command line whose names and values are
// words, short numbers, paths and the like, and none is a secret's.
func plainFlags(v string) bool {
	fs := strings.Fields(v)
	return len(fs) > 0 && !slices.ContainsFunc(fs, func(f string) bool {
		m := flagRE.FindStringSubmatch(f)
		return m == nil || secretInRE.MatchString(m[1]) || secretName(m[1]) || !plainWords(m[1], "-_.:+", 4, 8) ||
			m[2] != "" && !(settingName{}).form(m[2]) && (secretInRE.MatchString(m[2]) || !plainWords(m[2], "-_.:,", 4, 8))
	})
}

// secretName reports whether key, a name inside of a value (a parameter of
// a URL, an item of a list), is a secret's, or can be one.
func secretName(key string) bool {
	_, ok := keyType(key)
	return ok || slices.ContainsFunc(splitIdent(key), func(t string) bool {
		return secretWordRE.MatchString(t) || t == "pw" || t == "auth" || t == "sig" || t == "signature"
	})
}

// form reports whether v has a form that no password has by chance: a URL
// without credentials, a host with its port, a path, a time with its unit
// or a switch. The name may help: under one that says host, a host needs
// no port, and under one that says file a path no root and no ending. An
// e-mail address is none of these: it is hidden like any other.
func (n settingName) form(v string) bool {
	if urlValueRE.MatchString(v) {
		return n.plainURL(v)
	}
	if switches[strings.ToLower(v)] || pathForm(v, n.place) || n.address(v) ||
		(unitRE.MatchString(v) || periodRE.MatchString(v)) && (n.number || len(digitsOnly(v)) <= maxDuration) {
		return true
	}
	// A scheme before a path or an address, maybe with a query behind it.
	rest, query, _ := strings.Cut(v, "?")
	for s := schemeRE.FindString(rest); s != ""; s = schemeRE.FindString(rest) {
		rest = rest[len(s):]
		if pathForm(rest, false) || n.address(rest) {
			return query == "" || plainURL("x://x?"+query)
		}
	}
	return false
}

// address reports whether v is a host with a port, an IP address, or
// localhost, or, where the name says host, any host's name in lower case.
// One with a domain may have a path behind it, as an image's name does
// (ghcr.io/org/app), but no word for a secret in it.
func (n settingName) address(v string) bool {
	host, path, _ := strings.Cut(v, "/")
	if _, err := netip.ParsePrefix(v); err == nil {
		return true
	}
	if path != "" {
		return strings.Contains(host, ".") && plainHost(host) && pathForm("/"+path, true) && !secretInRE.MatchString(path)
	}
	if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return true
	}
	name, port, _ := strings.Cut(host, ":")
	if _, err := netip.ParseAddrPort(host); err == nil || name == "localhost" && (port == "" || portRE.MatchString(port)) {
		return true
	}
	return (n.host && host == strings.ToLower(host) || strings.Contains(name, ".") && port != "") && plainHost(host)
}

var portRE = re(`^[0-9]{1,5}$`)

// plainHost reports whether host, maybe with a port, is a host's name whose
// labels are words: a service's address can have its secret there.
func plainHost(host string) bool {
	host, port, _ := strings.Cut(host, ":")
	if host == "" || port != "" && !portRE.MatchString(port) {
		return port == ""
	}
	labels := strings.Split(strings.TrimPrefix(host, "*."), ".")
	for i, l := range labels {
		if i > 0 && i == len(labels)-1 && strings.Trim(l, "abcdefghijklmnopqrstuvwxyz") != "" || !plainWords(l, "-_", 4, 8) {
			return false
		}
	}
	return true
}

// hostPattern reports whether v is a regular expression for hosts or
// origins, as frameworks take one: anchored at both ends, with something of
// a pattern in it, and words between.
func hostPattern(v string) bool {
	return len(v) > 2 && v[0] == '^' && v[len(v)-1] == '$' && strings.ContainsAny(v, `\|[(`) && plainWords(v, `^$\|[](){}?*+.:/-_,`, 4, 4)
}

// plainURL reports whether the URL v, under the name n, holds no secret
// (plainURL below) and is none: whoever knows a webhook's address can use
// it, unless it leads nowhere else than to this machine or its network.
func (n settingName) plainURL(v string) bool {
	return plainURL(v) && (!n.webhook || localURL(v))
}

// localURL reports whether the host of the URL v is localhost, a service's
// name without a domain, or a private address.
func localURL(v string) bool {
	u, err := url.Parse(v)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(u.Hostname())
	return err == nil && (ip.IsLoopback() || ip.IsPrivate()) || err != nil && !strings.Contains(u.Hostname(), ".")
}

// plainURL reports whether v is a URL in which nothing can be a secret: no
// password, and in its host, path, query and fragment only plain names,
// short numbers and variables (http://localhost:3000/login).
func plainURL(v string) bool {
	if !urlValueRE.MatchString(v) {
		return false
	}
	v = variableRE.ReplaceAllString(v, "x")
	auth := v[strings.Index(v, "://")+3:]
	if i := strings.IndexAny(auth, "/?#"); i >= 0 {
		auth = auth[:i]
	}
	if i := strings.LastIndexByte(auth, '@'); i >= 0 {
		if user, pw, ok := strings.Cut(auth[:i], ":"); ok && pw != "x" && !defaultPassword(user, pw) {
			return false
		}
		auth = auth[i+1:]
	}
	for _, h := range strings.Split(auth, ",") {
		h = strings.TrimSuffix(h, ":x")
		if _, err := netip.ParseAddrPort(h); err != nil && !strings.HasPrefix(h, "[") && !plainHost(h) {
			return false
		}
	}
	return !slices.ContainsFunc(urlParts(v), func(sp [2]int) bool { return !plainPart(v, sp, 2, 4) })
}

// plainPart reports whether the part v[sp[0]:sp[1]] of the URL v is a plain
// name or number (plainWords), or names a variable. As a user without a
// password, and as the value of a parameter with a secret's name, words are
// a secret all the same.
func plainPart(v string, sp [2]int, after, digits int) bool {
	part := v[sp[0]:sp[1]]
	if part == "x" || variableRE.FindString(part) == part {
		return true
	}
	if byteAt(v, sp[1]) == '@' && strings.HasSuffix(v[:sp[0]], "://") {
		return everyones(part) // Sentry's DSN: https://key@host/1
	}
	if name, ok := strings.CutSuffix(v[:sp[0]], "="); ok && secretName(name[strings.LastIndexAny(name, "?&")+1:]) {
		return fileForm(part)
	}
	return plainWords(part, `-_./\:+,~`, after, digits)
}

// webRE is an address that a program calls.
var webRE = re(`^(?i:https?|wss?)://[^/?#]`)

// spelledPart reports whether the part v[sp[0]:sp[1]] of the URL v, which doesn't
// look random, is a secret all the same: what a parameter with a secret's name is
// given (named), as behind that name on a line of its own, or a passphrase in
// the path of an address. That is weak evidence: a page's title has its form.
func spelledPart(v string, sp [2]int) (ok, named bool) {
	part := unmasked(v[sp[0]:sp[1]])
	if len(part) < 4 || isPlaceholder(part) || variable(part, "") {
		return false, false
	}
	name, given := strings.CutSuffix(v[:sp[0]], "=")
	if !given {
		return len(part) >= 16 && len(strings.Fields(part)) > 2 && webRE.MatchString(v) && !fileEndRE.MatchString(part), false
	}
	name = name[strings.LastIndexAny(name, "?&")+1:]
	t, ok := keyType(name)
	return (ok || strings.EqualFold(name, "key")) && (t == marker.Password || !fileForm(part)), true
}

// fileForm reports whether v says where a secret is, and is none: a path,
// or the name of a file that holds keys or settings (/etc/ssl/tls.key,
// file://./gcs_key.json).
func fileForm(v string) bool {
	p := strings.TrimPrefix(strings.TrimPrefix(v, "file:"), "//")
	return pathForm(p, false) && (strings.Count(p, "/")+strings.Count(p, `\`) > 1 || fileEndRE.MatchString(p))
}

// pathForm reports whether v is a path of plain names: one that starts at
// the root, at home or here, one with a directory and a file's ending in
// it, or, where the name says that it is a place, one with a directory. The
// name of a file that can hold a key or settings needs no directory.
func pathForm(v string, place bool) bool {
	v = variableRE.ReplaceAllString(v, "x")
	if !isPathLike(v) && !fileNameRE.MatchString(v) && !(strings.ContainsAny(v, `/\`) && (place || fileEndRE.MatchString(v))) {
		return false
	}
	if len(v) > 2 && v[1] == ':' {
		v = v[2:] // C:\Users
	}
	return plainWords(v, `/\-_.@+~ `, 5, 8)
}

var shortRE = re(`^[A-Za-z0-9]{1,3}$`)

// algorithms are names with numbers in them, as nothing but a random value has.
var algorithms = words(
	"argon2 argon2i argon2d argon2id pbkdf2 ed25519 ed448 x25519 x448 secp256k1 secp256r1 secp384r1 secp521r1 prime256v1 tlsv1",
	"aes128gcm aes256gcm aes128cbc aes256cbc chacha20poly1305 xchacha20poly1305 a128gcm a192gcm a256gcm a128gcmkw a192gcmkw a256gcmkw",
)

// plainWords reports whether v is words and short numbers, joined by the
// characters of seps or by their capitals (GeoLite2-City, LocalAdapter,
// v1.2). A word may have after digits at its end, and a number digits; a
// piece of up to three characters may mix them (t4g, 4o). A random value has
// a piece that is none of these. Its letters can fall like a word's, though:
// a word with others beside it needs a vowel, or a longer one to every
// acronym without (X-CSRF-Token), and any other has to read as text
// (textLike), a long one clearly.
func plainWords(v, seps string, after, digits int) bool {
	ws := strings.FieldsFunc(v, func(r rune) bool { return strings.ContainsRune(seps, r) })
	long, acronyms := 0, 0
	for _, w := range ws {
		letters := strings.TrimRight(w, "0123456789")
		n := len(w) - len(letters)
		switch {
		case letters == "":
			if n > digits {
				return false
			}
		case shortRE.MatchString(w):
		case algorithms[strings.ToLower(w)]:
			long++
		case n > after || !wordChunks(letters):
			return false
		case len(ws) == 1 && len(letters) <= shortWord:
		case len(ws) > 1 && slugWord.MatchString(letters) && strings.ContainsAny(strings.ToLower(letters), "aeiouy"):
			if len(letters) > shortWord {
				long++
			}
		case len(letters) <= shortWord:
			acronyms++
		case !textLike(letters) || len(letters) > longWord && len(letters) < 4*tokenCount(letters):
			return false
		default:
			long++
		}
	}
	return len(ws) > 0 && acronyms <= long
}

// wordChunks reports whether letters, a piece of a name, is words joined by
// their capitals (LocalAdapter, getHTTPResponse, OpenLDAP): each can be a
// word (wordLike), and one letter stands alone at most once. A random piece
// has many such letters, or a digit among them.
func wordChunks(letters string) bool {
	if strings.IndexFunc(letters, func(r rune) bool { return !unicode.IsLetter(r) }) >= 0 {
		return false
	}
	single := 0
	for _, w := range splitIdent(letters) {
		if len(w) == 1 {
			single++
		}
		if !wordLike(w) {
			return false
		}
	}
	return single <= 1
}

// SettingValue returns the value of an env file's line that starts at
// line[at:], after the "=": without its quotes and its comment.
func SettingValue(line string, at int) string {
	s, e := settingSpan(line, skipHSpace(line, at), len(line))
	return line[s:e]
}

// SettingSecrets returns what is secret in v, the value of key in a file of
// settings: the random parts of a URL, else the whole value or nothing. It
// is what the secret-heavy profile hides in such a line, but for passwords
// in URLs and connection strings and for default credentials
// (DefaultCredential).
func SettingSecrets(key, v string) []string {
	key = EnglishName(key)
	t, ok := keyType(key)
	switch {
	case chosen(key, v):
		return nil
	case published(key, v):
		return nil
	case ok && (t == marker.Password || !fileForm(v)):
		return []string{v}
	case ok:
		return nil
	}
	if fs, ok := urlSecrets(key, v, 0); ok {
		var parts []string
		for _, f := range fs {
			parts = append(parts, v[f.Start:f.End])
		}
		return parts
	}
	if fs, ok := connSecrets(v, 0); ok {
		var parts []string
		for _, f := range fs {
			parts = append(parts, v[f.Start:f.End])
		}
		return parts
	}
	if !settingSecret(key, v) {
		return nil
	}
	return []string{v}
}

// urlSecrets returns findings, offset by off, for what is secret in v, the
// value of key, when v is a URL: its password and its random parts. ok is
// false for any other value, and for a URL with none of these under a name
// that has to do with secrets (a webhook, a DSN): there the whole value is
// one, unless nothing in it can be (plainURL). Under a password's name it is
// one in any case.
func urlSecrets(key, v string, off int) (fs []Finding, ok bool) {
	n := readName(key)
	if n.password || !urlValueRE.MatchString(v) {
		return nil, false
	}
	fs = randomURLParts(v, off)
	return fs, len(fs) > 0 || n.kind == nameSilent || n.plainURL(v)
}

// DefaultCredential reports whether value, the password under the key
// text[ks:ke], is the name of its service or of its user: no secret, and as
// a known value a marker in every name that holds the word.
func DefaultCredential(text string, ks, ke int, value string) bool {
	from := max(0, ks-2*userWindow)
	if r := inEnglish(text[from:min(len(text), ke+2*userWindow)]); r != nil {
		text, ks, ke = r.text, r.other(0, ks-from, false), r.other(0, ke-from, true)
	}
	t, ok := keyType(text[ks:ke])
	return ok && t == marker.Password && (namedInKey(text[ks:ke], value) || userNamed(text, ks, ke, value))
}

// DefaultPassword reports whether pw, the password of user in a URL, is a
// default credential, or names a variable (defaultPassword).
func DefaultPassword(user, pw string) bool { return defaultPassword(user, pw) }

// commentRE is the start of a comment after a value.
var commentRE = re(`[ \t]+#(?:[ \t]|$)`)

// settingSpan returns the span of a setting's value in text[s:e], what
// stands after its "=" to the end of the line: without its quotes, and
// without the comment after it, which is no part of the value. A comment is
// a "#" between blanks. Any other "#" may belong to the value.
func settingSpan(text string, s, e int) (int, int) {
	if s < e && s > 0 && text[s] == '#' && isHSpace(text[s-1]) && (e == s+1 || isHSpace(text[s+1])) {
		return s, s // KEY= # a comment
	}
	if qs, qe := trimQuotes(text, s, e); qs != s {
		return qs, qe
	}
	if s < e && (text[s] == '"' || text[s] == '\'') { // KEY="value" # comment
		for i := s + 1; i < e; i++ {
			if text[i] == '\\' {
				i++
			} else if text[i] == text[s] {
				if m := commentRE.FindStringIndex(text[i+1 : e]); m != nil && m[0] == 0 {
					return s + 1, i
				}
				break
			}
		}
	} else if m := commentRE.FindStringIndex(text[s:e]); m != nil {
		return s, s + m[0]
	}
	return trimQuotes(text, s, e)
}

// settingsFileRE is the name of a file of settings, or of a copy of one. A Dockerfile
// is one too: what ENV and ARG give is a value, and no code.
var settingsFileRE = re(`(?i)\.(?:ini|conf|config|cfg|cnf|properties|toml|ya?ml|env)(?:\.(?:bak|backup|old|orig|save|local|prod|production|dev|development|staging|test|example|sample|dist))?$|` +
	`(?:^|[/.])(?:Dockerfile|Containerfile)(?:\.[A-Za-z0-9_\-]+)?$`)

// barePasswords finds the passwords in text, what a file of settings holds, that
// read as a name in code: db.password=sunshineState, password: tiger.moon. In code
// and in a sentence such a value without quotes is a variable (plausibleValue).
func barePasswords(text string) []Finding {
	var out []Finding
	for _, m := range assignments(text, 0, len(text)) {
		if m[8] < 0 {
			continue
		}
		name := text[m[2]:m[3]]
		s, e := bareValue(text, m[8], m[9], "")
		v := unmasked(text[s:e])
		if t, ok := keyType(name); ok && t == marker.Password && (camelIdentifier(v) || dottedIdent.MatchString(v)) &&
			keyedValueOK(name, v, true, t) && !userNamed(text, m[2], m[3], v) {
			out = append(out, Finding{Start: s, End: e, Type: t, Rule: "assignment", prio: 60})
		}
	}
	return out
}
