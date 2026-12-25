package detect

import (
	"path"
	"strings"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
)

// Secrets that no name of their own stands in front of, but whose place says what
// they are: an argument of a call (new PDO(dsn, "app", "V")), the value of a
// header that a server is told to set, the only word of a file that is called
// what it holds.

// placedRules are the rules for a secret in a line of code or of settings. The
// calls of the first group take a user and a password, those of the second one
// something before them, and those of the third a text and the key to sign it,
// or a key's number and the key.
func placedRules() []rule {
	argument := func(at int, name, calls string, keywords ...string) rule {
		return rule{name: "argument", prio: 70, keywords: keywords, match: matchArgument(at, name), re: re(calls)}
	}
	return []rule{
		argument(2, "password", `(?i:\b\w{0,12}basic_?auth)(?:\(\s*|[ \t]+)|(?:DigestAuth|NtlmAuth|NetworkCredential|UsernamePasswordCredentials|PasswordAuthentication|Credentials\.basic|\.auth)\(\s*|\bauth=[(\[]\s*`,
			"basicauth", "basic_auth", "digestauth(", "ntlmauth(", "networkcredential(", "passwordcredentials(", "passwordauthentication(", "credentials.basic(", ".auth(", "auth=(", "auth=["),
		argument(3, "password", `\b(?:PDO|mysqli(?:_connect)?|mysql_p?connect|getConnection|PlainAuth|ftp_login|ssh2_auth_password|imap_open|ldap_bind|Sequelize|(?:MySQLdb|pymysql)\.connect)\(\s*`,
			"pdo(", "mysql", "getconnection(", "plainauth(", "ftp_login(", "ssh2_auth", "imap_open(", "ldap_bind(", "sequelize("),
		argument(2, "secret", `(?i:\bjwt(?:\.|::)(?:sign|verify|encode|decode)(?:Sync|Async)?)(?:\(\s*|[ \t]+)|\b(?:createHmac|OpenSSL::HMAC\.\w+)\(\s*`, "jwt.sign", "jwt.verify", "jwt.encode", "jwt.decode", "jwt::", "createhmac(", "openssl::hmac"),
		argument(2, "secret", `\b(?:NewStaticCredentials(?:Provider)?|NewStaticV[24]|Basic(?:AWS|Session)Credentials|Aws(?:Basic|Session)Credentials\.create|Aws::Credentials\.new)\(\s*`, "newstaticcredentials", "newstaticv", "basicawscredentials(", "sessioncredentials", "awsbasiccredentials", "aws::credentials"),
		argument(3, "secret", `\bhash_hmac\(\s*`, "hash_hmac("),
		argument(1, "secret", `\bHMAC(?:256|384|512)\(\s*`, "hmac256(", "hmac384(", "hmac512("),

		// A key that curl gives as the user: -u KEY:, -u KEY:PW, "{KEY}":"PW".
		// What stands behind it is curlLogin's.
		{name: "curl-key", typ: marker.APIKey, prio: 80, commands: []string{"curl"}, group: 1,
			check: func(text string, s, e int) bool { return Random(text[s:e]) },
			re:    re(`\bcurl\b` + restOfCommand + `\s(?:-u|--user)(?:=|[ \t]*)["'{]{0,2}([\w.~+/=\-]{16,})["'}]{0,2}:`)},
		// nginx, Apache, Caddy, HAProxy.
		{name: "header-statement", prio: 75, keywords: []string{"_set_header", "i_param", "header set", "header add", "header always", "header append", "header merge", "requestheader", "header_up", "header_down", "set-header", "add-header", "add_header", "more_set_", "setenv"}, match: matchHeaderStatement,
			re: re(`\b(?:(?:proxy|grpc|uwsgi|scgi)_set_header|(?:fastcgi|uwsgi|scgi)_param|(?:Request)?Header[ \t]+(?:always[ \t]+)?(?:set|add|append|merge|setifempty)|header_up|header_down|(?:set|add)-header|add_header|more_set_(?:input_)?headers|SetEnv)` +
				`[ \t]+["']?([\w\-]+)["']?[ \t]+(\S+)`)},
	}
}

// matchArgument takes the argument number at, counted from one, of the call whose
// arguments start behind the match. The name says what it is.
func matchArgument(at int, name string) func(string, []int) (int, int, marker.Type, bool) {
	return func(text string, m []int) (int, int, marker.Type, bool) {
		s, e := argument(text, m[1], at, strings.IndexAny(text[m[0]:m[1]], "([") >= 0)
		if s == e {
			return 0, 0, "", false
		}
		t, ok := formValue(name, text[s:e])
		return s, e, t, ok
	}
}

// What a call takes before its secret may be long, a token's payload of any length. So
// that is no limit, but a call in a call in a call: each is read by all around it.
const (
	maxDeep     = 32   // brackets in brackets
	maxCallLine = 2048 // bytes of a call without brackets
)

// stringStartRE is what may stand before a string that is an argument: b"V", $"V",
// []byte("V").
var stringStartRE = re(`^\s*(?:new\s+Key\(|\[\]byte\(|[bruf@$])?`)

// argument returns the inside of the string that is argument number n of the call
// whose arguments start at i of text, or nothing. Without brackets they end with
// their line.
func argument(text string, i, n int, brackets bool) (s, e int) {
	end := len(text)
	if !brackets {
		end = min(end, i+maxCallLine)
	}
	for depth := 0; i < end && depth <= maxDeep; {
		if depth == 0 && n == 1 {
			s = i + len(stringStartRE.FindString(text[i:end]))
			if q := byteAt(text, s); q == '"' || q == '\'' || q == '`' {
				if e, _ = quoteEnd(text, s+1, q, true); byteAt(text, e) == q {
					return s + 1, e
				}
			}
			return 0, 0
		}
		switch c := text[i]; c {
		case '"', '\'', '`':
			if i, _ = quoteEnd(text, i+1, c, true); byteAt(text, i) != c {
				return 0, 0
			}
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth--; depth < 0 {
				return 0, 0
			}
		case ',':
			if depth == 0 {
				n--
			}
		case '\n':
			if !brackets {
				return 0, 0
			}
		}
		i++
	}
	return 0, 0
}

// matchHeaderStatement takes the value, group 2, that a server's statement gives
// the header or the variable in group 1: proxy_set_header Authorization "Bearer V";
func matchHeaderStatement(text string, m []int) (int, int, marker.Type, bool) {
	name := text[m[2]:m[3]]
	if n, ok := strings.CutPrefix(name, "HTTP_"); ok { // as CGI has it
		name = strings.ReplaceAll(n, "_", "-")
	}
	header := headerRE.MatchString(name)
	if !header && !secretKey(name) {
		return 0, 0, "", false
	}
	run := 0
	s, e, _, ok := commandWord(text, m[4], &run)
	if !ok {
		return 0, 0, "", false
	}
	n, t := 0, marker.Type("")
	if header {
		n, t, ok = headerValue(name, text[s:e])
	} else {
		t, ok = formValue(name, text[s:e])
	}
	return s + n, e, t, ok
}

// stressEndRE is a mark-up's sign that something ends which was stressed.
var stressEndRE = re(`^(\*{1,3}|__|</(?:b|strong|em|i|u|s|mark|span|font|big|small|label)>)(?:[ \t"'<]|` + "`)")

// pastStress returns where the value starts at v of text, behind the end of what is
// stressed from in front of its name on: **Password:** V. The name ends at k.
func pastStress(text string, k, v int) int {
	m := stressEndRE.FindStringSubmatch(text[v:min(len(text), v+16)])
	if m == nil {
		return v
	}
	line := text[max(0, k-maxSpanLine):k]
	line = line[strings.LastIndexByte(line, '\n')+1:]
	if !strings.Contains(line, strings.TrimSuffix(strings.Replace(m[1], "</", "<", 1), ">")) {
		return v
	}
	return v + len(m[1])
}

// belowRE is one word, or a string, on a line of its own.
var belowRE = re(`^\r?\n([+\-]?[ \t]+)([^\s"'*&!|>#{\[-]\S*|"[^"\r\n]*"|'[^'\r\n]*'|-[^\s\-]\S*)[ \t]*(?:\r?\n([+\-]?[ \t]*)|$)`)

// valueBelow returns where the value starts that stands alone on the line below
// its name, further in, or 0. The name starts at k of text, and nothing but a
// comment is left of its line at i.
func valueBelow(text string, k, i int) int {
	if byteAt(text, i) == '#' { // password: # the old one
		i += max(0, strings.IndexAny(text[i:min(len(text), i+maxValueLine)], "\r\n"))
	}
	m := belowRE.FindStringSubmatchIndex(text[i:min(len(text), i+maxValueLine)])
	if m == nil || m[6] >= 0 && m[7]-m[6] >= m[3]-m[2] || text[i+m[5]-1] == ':' {
		return 0
	}
	line := text[max(0, k-maxSpanLine):k]
	line = line[strings.LastIndexByte(line, '\n')+1:]
	if m[3]-m[2] <= len(line) || strings.Trim(line, " \t+-\"'") != "" { // if password:
		return 0
	}
	return i + m[4]
}

// namedByFile returns the name of the secret that text, what the file called name
// holds, is by itself, and its type: secrets/db_password.txt. What is encrypted, as
// Rails' credentials.yml.enc, is none.
func namedByFile(name, text string) (key, value string, t marker.Type) {
	value = strings.TrimRight(strings.TrimPrefix(text, byteOrderMark), " \t\r\n")
	if value == "" || longText(value) || strings.ContainsAny(value, " \t\r\n") || strings.HasSuffix(name, ".enc") {
		return "", "", ""
	}
	key, _, _ = strings.Cut(bareName(name), ".")
	key, judged := inKeysEnglish(key, value)
	t, ok := formValue(key, judged)
	if !ok || !secretKey(key) || loginsFile(name) && len(loginLines(value)) > 0 {
		return "", "", ""
	}
	return key, value, t
}

// loginsFile reports whether the file called name is a list of logins by its name:
// auth.txt, .htpasswd, proxy_passwd, credentials.
func loginsFile(name string) bool {
	base, ext, _ := strings.Cut(bareName(name), ".")
	ws := splitIdent(base)
	return (ext == "" || ext == "txt") && len(ws) > 0 && loginsWords[ws[len(ws)-1]]
}

var (
	loginsWords = words("auth htpasswd passwd credential credentials creds")
	// loginLineRE is a line of such a file: a name, a colon and the password, as
	// htpasswd, Squid and memcached (-Y) read it. A system's own list, /etc/passwd or
	// /etc/shadow, has six colons and more.
	loginLineRE = re(`(?m)^[ \t]*([A-Za-z0-9_][A-Za-z0-9_.@\-]{0,63}):([^\s:]+(?::[^\s:]*){0,3})[ \t]*\r?$`)
)

// loginLines returns the passwords in text, the content of a list of logins. With the
// name before it as one marker, the server said that the entry is malformed.
func loginLines(text string) (out []Finding) {
	for _, m := range loginLineRE.FindAllStringSubmatchIndex(text, -1) {
		if _, ok := formValue("password", text[m[4]:m[5]]); ok && !randomValue(text[m[2]:m[3]]) {
			out = append(out, Finding{Start: m[4], End: m[5], Type: marker.Password, Rule: "key-context", prio: 60})
		}
	}
	return out
}

// loginNames returns the users' names in text, the content of a list of logins: only
// paranoid mode hides them.
func loginNames(text string) (out []Finding) {
	for _, m := range loginLineRE.FindAllStringSubmatchIndex(text, -1) {
		out = append(out, Finding{Start: m[2], End: m[3], Type: marker.Token, Rule: "wary-login", prio: 30})
	}
	return out
}

// soleLine is what namedByFile finds in the parts of text that somebody adds to the
// file name. One line can be all that is new in a long file (@endcomponent, in
// password-reset.blade.php). Only a name with no ending, or with .txt, says that
// there is no other.
func soleLine(name, text string, added [][2]int) []Finding {
	if ext := path.Ext(bareName(name)); len(added) == 0 || ext != "" && ext != ".txt" {
		return nil
	}
	var lines strings.Builder
	for _, a := range added {
		lines.WriteString(text[a[0]:a[1]])
	}
	key, value, t := namedByFile(name, lines.String())
	if key == "" {
		return nil
	}
	s := added[0][0]
	s += strings.Index(text[s:], value)
	return []Finding{{Start: s, End: s + len(value), Type: t, Rule: "key-context", prio: 60}}
}

// bareName is a file's name without its directories and the dots in front.
func bareName(name string) string {
	return strings.TrimLeft(name[strings.LastIndexAny(name, `/\`)+1:], ".")
}

// redactNamedFile is RedactFile for a file that is the secret value as a whole.
func (e *Engine) redactNamedFile(key, value, text string, p Profile, o store.Origin) (Result, error) {
	res, err := e.RedactField(key, value, p, o)
	i := strings.Index(text, value) // behind a byte order mark
	for n := range res.Spans {
		res.Spans[n].Start += i
		res.Spans[n].End += i
	}
	res.Text = text[:i] + res.Text + text[i+len(value):]
	return res, err
}
