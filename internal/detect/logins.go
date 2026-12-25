package detect

import (
	"net/netip"
	"path"
	"slices"
	"strings"
)

// A password and the address of the server it is for often stand on lines of their
// own: DB_HOST and DB_PASSWORD, or host and password in one object. Whoever wrote them
// there side by side has said where the password goes. Logins reads such pairs, for a
// login to a database.
//
// A pair that is read wrongly sends a password to the wrong server, and one that isn't
// read costs a question. So a pair counts only if it can mean one thing: in one object
// or section and none around it, one host for the name, written out, and nothing that
// says that it is another service's. In any doubt there is no pair.

// Login is a password and the host of the server that it stands beside. Port is the one
// that the file gives it, "" for none, and By says of which kind of database it is, if
// anything does: both for LocalPorts.
type Login struct{ Password, Host, Port, By string }

// loginPart is what of a login a setting holds.
type loginPart byte

const (
	noPart loginPart = iota
	loginPassword
	loginHost
	loginURL
	loginPort
)

// loginWords are the words that a name says it with, at the end of one of its parts
// too where names are written without a "_": DBPASS, PGHOST.
var loginWords = []struct {
	word  string
	part  loginPart
	glued bool
}{
	{"password", loginPassword, true}, {"passwd", loginPassword, true}, {"pass", loginPassword, true}, {"pwd", loginPassword, true},
	{"hostname", loginHost, true}, {"host", loginHost, true}, {"server", loginHost, true}, {"address", loginHost, false}, {"addr", loginHost, false}, {"endpoint", loginHost, false},
	{"url", loginURL, true}, {"uri", loginURL, true}, {"dsn", loginURL, false},
	{"port", loginPort, true},
}

var (
	// otherServiceRE is in a name that says that the login is to no database.
	otherServiceRE = re(`(?i)mail|smtp|imap|pop3|ldap|ftp|ssh|http|proxy|amqp|rabbit|mqtt|kafka|(?:^|[^a-z])api(?:[^a-z]|$)`)

	// otherServerRE is a host that says so itself: smtp.example.com.
	otherServerRE = re(`(?i)^(?:smtp|mail|webmail|mx|imap|pop|pop3|ldap|ldaps|ftp|sftp)[0-9]*\.`)

	// databaseURLRE is the URL of a server whose logins the proxy does, as programs write
	// it and as Java's and its loggers do: jdbc:p6spy:mysql://. Its group is what stands
	// between the "//" and the path.
	databaseURLRE = re(`(?i)^(?:(?:jdbc|r2dbc):(?:[a-z0-9]+:)*)?(?:postgres(?:ql)?|mysql|mariadb|rediss?)(?:\+[a-z0-9_]+)?://([^\s/?#]*)`)

	// urlPasswordRE is a password behind such a URL's path.
	urlPasswordRE = re(`(?i)[?&;](?:password|pwd)=`)

	// hostNameRE is a name that is written out: no variable, no template, no path, no list.
	hostNameRE = re(`^[A-Za-z0-9](?:[A-Za-z0-9_.\-]*[A-Za-z0-9])?\.?$`)

	// portValueRE is a port as a value, in quotes or not. portBehindRE is what stands behind a
	// host for one.
	portValueRE  = re("^[\"'`]?([0-9]{1,5})(?:[\"'`,;)}\\]\\s]|$)")
	portBehindRE = re(`(?:^[^:]*|\]):([^:]*)$`)

	// listedSettingRE begins an item of a list that is a setting: - DB_HOST=db.
	listedSettingRE = re(`^[A-Za-z_][A-Za-z0-9_]*=`)
)

// notHosts are words that stand where a host could, and are none.
var notHosts = words("true false yes no on off null nil none undefined")

// loginName returns which part of a login the setting called name holds, by the last
// word in it that says one, and what the names of the other parts have in common with
// it: "db*" for DB_HOST and DBHOST, "db*prod" for DB_HOST_PROD.
func loginName(name string) (loginPart, string) {
	if len(name) > maxSaid || !holdsLoginWord(name) {
		return noPart, ""
	}
	toks := splitIdent(name)
	for i := len(toks) - 1; i >= 0; i-- {
		for _, w := range loginWords {
			if before, ok := strings.CutSuffix(toks[i], w.word); ok && (before == "" || w.glued) {
				toks[i] = before + "*"
				return w.part, strings.Join(toks, "")
			}
		}
	}
	return noPart, ""
}

// holdsLoginWord reports whether one of loginWords stands anywhere in name. Most names in
// a file have none, and are read no further.
func holdsLoginWord(name string) bool {
	for i := range len(name) {
		for _, w := range loginWords {
			if n := len(w.word); name[i]|0x20 == w.word[0] && len(name)-i >= n && strings.EqualFold(name[i:i+n], w.word) {
				return true
			}
		}
	}
	return false
}

// tcpScheme says no more than a host with a port does: tcp://db:5432 (Authelia).
const tcpScheme = "tcp://"

// loginHostOf returns the host that v names, with a port or without one, as a request
// to it has it, or "" if v is anything else. It can be the user's own computer.
func loginHostOf(v string) string {
	v = strings.TrimPrefix(v, tcpScheme)
	if a, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(v, "["), "]")); err == nil {
		return strings.ToLower(a.String())
	}
	h, port, ok := strings.Cut(v, ":")
	if in, behind, v6 := strings.Cut(v, "]"); v6 && strings.HasPrefix(v, "[") {
		h, port, ok = in[1:], strings.TrimPrefix(behind, ":"), behind != ""
		if a, err := netip.ParseAddr(h); err != nil || !a.Is6() || ok && behind == port {
			return ""
		}
	} else if !hostNameRE.MatchString(h) || notHosts[strings.ToLower(h)] {
		return ""
	} else if _, err := netip.ParseAddr(h); err != nil && strings.Trim(h, "0123456789.") == "" {
		return "" // a number, or half an address
	}
	if ok && (port == "" || strings.Trim(port, "0123456789") != "") || otherServerRE.MatchString(h) {
		return ""
	}
	return strings.TrimSuffix(strings.ToLower(h), ".")
}

// loginURLOf returns the host of the database's URL v, "" if v is none or its host is a
// variable, and whether it has a password of its own.
func loginURLOf(v string) (host string, own bool) {
	m := databaseURLRE.FindStringSubmatch(v)
	if m == nil {
		return "", false
	}
	at := strings.LastIndexByte(m[1], '@')
	return loginHostOf(m[1][at+1:]), strings.Contains(m[1][:max(at, 0)], ":") || urlPasswordRE.MatchString(v)
}

// portBehind returns what stands behind the host in v, a host with or without a port, as one.
func portBehind(v string) string {
	if m := portBehindRE.FindStringSubmatch(v); m != nil {
		return m[1]
	}
	return ""
}

// loginMember is a member of an object that holds a part of a login.
type loginMember struct {
	part   loginPart
	rest   string   // of its name (loginName)
	values []string // a password, as the rules can have read it
	host   string   // "" for one that can't be told
	port   string   // "" for none
	by     string   // what says the kind of the database: the name, and a URL's scheme
	own    bool     // the URL has its own password: it says where the server is, and not for which password
}

// loginReader is what a pairReader needs to read logins.
type loginReader struct {
	src    *source // of a file with code: there only a string is a value
	yaml   bool    // a word without quotes is a value in {…} too
	strict bool    // brackets pair: an indent ends none
	other  bool    // the file is another service's by its name
	run    int     // bareEnd's
	out    []Login
}

// Logins returns the passwords of text, what the file called name holds, that stand
// beside the address of their server, each with its host.
func Logins(name, text string) []Login {
	src := readSource(name, text)
	if src == nil && languageOf(name) != nil || isDiff(text) {
		return nil
	}
	json := JSONDocument(text)
	ext := strings.ToLower(path.Ext(name))
	r := pairReader{text: text, json: json, logins: &loginReader{src: src, yaml: ext == ".yml" || ext == ".yaml",
		strict: json || src != nil || strings.HasPrefix(ext, ".json"), other: otherServiceRE.MatchString(path.Base(name))}}
	r.read()
	if src == nil && !r.logins.other {
		r.logins.out = append(r.logins.out, redisLogins(text)...)
	}
	if r.logins.out == nil {
		return nil
	}
	told := map[string]bool{} // no host counts that LoginHosts wouldn't say a sandbox wrote
	for _, h := range LoginHosts(text) {
		_, h, _ = strings.Cut(h, "=")
		told[h] = true
	}
	return slices.DeleteFunc(r.logins.out, func(l Login) bool { return !told[l.Host] })
}

// LoginHosts returns the hosts that text names where Logins could find one, each behind
// its setting's name, in the order they stand in. It asks for less than Logins does: here
// are those in a comment too, and those that have no password beside them. What it says of
// a line hangs on that line alone, so a host that it finds in what a sandbox wrote is the
// one that Logins finds there when the user has put a password beside it.
func LoginHosts(text string) []string {
	var out []string
	for i := range len(text) {
		if text[i] != ':' && text[i] != '=' {
			continue
		}
		s, e := keyBefore(text, i)
		v := i + 1
		for v < len(text) && (isSpace(text[v]) || strings.IndexByte("=>\"'`", text[v]) >= 0) {
			v++
		}
		hosts, _ := hostList(text, v)
		for _, h := range hosts {
			if h = loginHostOf(h); h != "" {
				out = append(out, text[s:e]+"="+h)
			}
		}
		if part, _ := loginName(text[s:e]); len(hosts) > 0 || part != loginHost && part != loginURL {
			continue
		}
		value := text[v:min(len(text), v+maxNamed)]
		if n := strings.IndexAny(value, " \t\r\n\"'`,;<>{}()"); n >= 0 {
			value = value[:n]
		}
		h := loginHostOf(value)
		if h == "" {
			h, _ = loginURLOf(value)
		}
		if h != "" {
			out = append(out, text[s:e]+"="+h)
		}
	}
	return out
}

// redisHostRE is one of the hosts that StackExchange.Redis takes, with its port, and what
// stands behind it (group 2).
var redisHostRE = re("^((?:[A-Za-z0-9][A-Za-z0-9_.\\-]*|\\[[0-9A-Fa-f:]+\\]):[0-9]{1,5})(?:([ \t]*,[ \t]*)|[\"'`\\s]|$)")

// hostList returns the hosts with a port that a value begins with that starts at v of
// text, and where what stands behind them starts: cache:6379,password=….
func hostList(text string, v int) (hosts []string, end int) {
	for v < len(text) && (isAlnum(text[v]) || text[v] == '[') {
		m := redisHostRE.FindStringSubmatchIndex(text[v:min(len(text), v+maxNamed)])
		if m == nil {
			break
		}
		hosts = append(hosts, text[v:v+m[3]])
		if m[4] < 0 {
			return hosts, v + m[3]
		}
		v += m[5]
	}
	return hosts, v
}

// redisLogins returns the passwords of text, a file of settings, that stand in one string
// with their server as StackExchange.Redis takes it: Redis=cache:6379,password=…,ssl=True.
// One host, with its port, and in no comment.
func redisLogins(text string) (out []Login) {
	line, comment := 0, false // up to i; read once, however long the line is
	for i := range len(text) {
		if text[i] == '\n' {
			line, comment = i+1, false
		}
		if text[i] != ':' && text[i] != '=' {
			before := text[line : i+1]
			comment = comment || text[i] == '#' || text[i] == ';' || strings.HasSuffix(before, "//") || strings.HasSuffix(before, "<!--")
			continue
		}
		v := skipHSpace(text, i+1)
		if v < len(text) && strings.IndexByte("\"'", text[v]) >= 0 {
			v++
		}
		hosts, at := hostList(text, v)
		if len(hosts) != 1 {
			continue
		}
		s, e := keyBefore(text, i)
		if s == e || comment || otherServiceRE.MatchString(text[s:e]) {
			continue
		}
		value := text[at:restOfLine(text, at)]
		if n := strings.IndexAny(value, " \t\"'"); n >= 0 {
			value = value[:n]
		}
		var passwords []string
		for _, p := range connPairs(value, 0, redisPairRE) {
			if p.name == "password" {
				passwords = append(passwords, value[p.s:p.e])
			}
		}
		if host := loginHostOf(hosts[0]); host != "" && len(passwords) == 1 && passwords[0] != "" {
			out = append(out, Login{Password: passwords[0], Host: host, Port: portBehind(hosts[0]), By: "redis"})
		}
	}
	return out
}

// skip returns where the literal ends that i of a source file is in, or i. A comment
// says nothing, and a string is read from its name.
func (l *loginReader) skip(i int) int {
	if l.src != nil {
		if n := l.src.after(i); n < len(l.src.lits) && l.src.lits[n].s <= i {
			return l.src.lits[n].e
		}
	}
	return i
}

// comment returns where the comment ends that starts at s of text, or s.
func (l *loginReader) comment(text string, s int) int {
	for _, sign := range []string{"#", ";", "//", "/*", "<!--"} {
		switch {
		case !strings.HasPrefix(text[s:], sign):
			continue
		case l.src != nil:
			return l.skip(s)
		}
		if n := strings.IndexByte(text[s:], '\n'); n >= 0 {
			return s + n
		}
		return len(text)
	}
	return s
}

// calledBefore returns the name before the bracket at i on its line: smtp: {,
// createTransport(.
func (r *pairReader) calledBefore(i int) span {
	t, e := r.text, i
	for e > r.line && strings.IndexByte(" \t:=>\"'`", t[e-1]) >= 0 {
		e--
	}
	s := e
	for s > r.line && isKeyByte(t[s-1]) {
		s--
	}
	return span{s, e}
}

// isOther reports whether the last object is another service's: by the name that it
// stands under, or one around it, or the file.
func (r *pairReader) isOther() bool {
	n := len(r.open) - 1
	for n >= 0 && !r.open[n].asked {
		n--
	}
	other := r.logins.other
	if n >= 0 {
		other = r.open[n].other
	}
	for n++; n < len(r.open); n++ {
		o := &r.open[n]
		other = other || otherServiceRE.MatchString(r.text[o.called.s:o.called.e])
		o.asked, o.other = true, other
	}
	return other
}

// login keeps the member of o whose name is t[ks:ke] and whose value starts at v, if it
// is a part of a login.
func (r *pairReader) login(o *pairObject, ks, ke, v int) {
	t, name := r.text, r.text[ks:ke]
	part, rest := loginName(name)
	switch {
	case part == noPart, otherServiceRE.MatchString(name), rest == "*" && r.isOther():
		return
	case v == len(t), isSpace(t[v]), t[v] == '{' && byteAt(t, v+1) != '{': // the name of an object, or no value
		return
	}
	m := loginMember{part: part, rest: rest, by: name}
	if part == loginPort {
		m.rest, m.port = strings.Replace(rest, "host*", "*", 1), notTold // DB_HOST_PORT
		if p := portValueRE.FindStringSubmatch(t[v:min(len(t), v+8)]); p != nil {
			m.port = p[1]
		}
		o.logins = append(o.logins, m)
		return
	}
	s, e, said := r.loginValue(o, v)
	switch value := t[s:e]; {
	case part == loginPassword:
		m.values = []string{value}
		if o.open == 0 && r.logins.src == nil && s == v { // some rules take the rest of the line
			m.values = append(m.values, t[s:restOfLine(t, s)])
		}
	case !said: // a call, or a variable with something behind it
		if part == loginURL {
			return
		}
	case strings.Contains(value, "://") && !(part == loginHost && strings.HasPrefix(value, tcpScheme)):
		if m.host, m.own = loginURLOf(value); m.host == "" && part == loginURL {
			return // a web server's, a file's, or one that is made of the other settings
		}
		if u := databaseURLRE.FindStringSubmatch(value); u != nil {
			m.port = portBehind(u[1][strings.LastIndexByte(u[1], '@')+1:])
			m.by, _, _ = strings.Cut(value, "://")
		}
	case part == loginURL:
		return
	default:
		m.host, m.port = loginHostOf(value), portBehind(strings.TrimPrefix(value, tcpScheme))
	}
	o.logins = append(o.logins, m)
	if words := splitIdent(name); part == loginURL && len(words) > 1 && strings.HasSuffix(words[len(words)-2], "dbc") {
		m.rest = strings.Replace(rest, words[len(words)-2], "", 1) // jdbcUrl, datasource.jdbc.url
		o.logins = append(o.logins, m)
	}
}

// loginValue returns the value at v, and whether nothing else belongs to it. Without
// quotes it is a word in a file of settings, and an expression in code.
func (r *pairReader) loginValue(o *pairObject, v int) (s, e int, said bool) {
	t := r.text
	if src := r.logins.src; src != nil {
		n := src.after(v)
		if n == len(src.lits) || strings.IndexByte("\"'`", t[v]) < 0 || src.lits[n].s != v || src.lits[n].in.s != v+1 {
			return v, v, false
		}
		l := src.lits[n]
		return l.in.s, l.in.e, r.endsInCode(l.e)
	}
	group, s, e := assigned(t, v, &r.logins.run)
	switch {
	case group == 0:
		return v, v, false
	case group != 4:
		return s, e, r.ends(o, e+1)
	case o.open == '{' && r.logins.yaml:
		s, e = bareValue(t, s, e, ",;}")
	case o.open != 0:
		return v, v, false
	}
	return s, e, r.ends(o, e)
}

// ends reports whether a value of o ends at e in a file of settings: nothing stands
// behind it on its line but a comment, or what separates it from the next one.
func (r *pairReader) ends(o *pairObject, e int) bool {
	t, i := r.text, skipHSpace(r.text, e)
	switch {
	case i >= len(t), t[i] == '\n', t[i] == '\r', o.open == '<', i > e && r.logins.comment(t, i) > i:
		return true
	}
	return o.open != 0 && strings.IndexByte(",;)}]", t[i]) >= 0
}

// endsInCode reports whether the expression that a string is ends with it at e: no
// operator goes on with it, on its line or the next.
func (r *pairReader) endsInCode(e int) bool {
	t, below := r.text, false
	for e < len(t) {
		if end := r.logins.comment(t, e); end > e {
			below = below || strings.Contains(t[e:end], "\n")
			e = end
			continue
		}
		if !isSpace(t[e]) {
			return strings.IndexByte(",;)}]", t[e]) >= 0 || below && (isAlnum(t[e]) || strings.IndexByte("_$@", t[e]) >= 0)
		}
		below = below || t[e] == '\n'
		e++
	}
	return true
}

// pairLogins pairs each password of o with the one host that o names for it.
func (r *pairReader) pairLogins(o *pairObject) {
	if len(o.logins) < 2 {
		return
	}
	type service struct {
		host, port  string
		by          string
		sure, doubt bool
		password    []string
	}
	by := map[string]*service{}
	for _, m := range o.logins {
		n := by[m.rest]
		if n == nil {
			n = &service{}
			by[m.rest] = n
		}
		if m.part == loginPassword {
			n.doubt = n.doubt || n.password != nil && !slices.Equal(n.password, m.values)
			n.password = m.values
			continue
		}
		if n.port != "" && m.port != "" && n.port != m.port {
			n.port = notTold
		} else if m.port != "" {
			n.port = m.port
		}
		if kindOf(n.by) == "" {
			n.by = m.by
		}
		if m.part == loginPort {
			continue
		}
		n.doubt = n.doubt || m.host == "" || n.host != "" && n.host != m.host
		n.host, n.sure = m.host, n.sure || !m.own
	}
	own := map[string]bool{} // names with a password that says nobody's
	for _, m := range o.logins {
		own[m.rest] = own[m.rest] || m.part == loginPassword
	}
	for i, m := range o.logins {
		if m.part != loginPassword || by[m.rest].sure {
			continue
		}
		// DATABASE_USER_PASSWORD beside DATABASE_HOST, where no DATABASE_PASSWORD stands.
		before, behind, _ := strings.Cut(m.rest, "*")
		before, ok := strings.CutSuffix(strings.TrimSuffix(before, "name"), "user")
		rest := before + "*" + behind
		n := by[rest]
		if !ok || before == "" || n == nil || own[rest] {
			continue
		}
		n.doubt = n.doubt || by[m.rest].host != "" || by[m.rest].doubt || n.password != nil && !slices.Equal(n.password, m.values)
		n.password, o.logins[i].rest = m.values, rest
	}
	for _, m := range o.logins {
		n := by[m.rest]
		if m.part != loginPassword || n.doubt || !n.sure {
			continue
		}
		n.doubt = true // once
		for i, v := range n.password {
			if v != "" && !slices.Contains(n.password[:i], v) {
				r.logins.out = append(r.logins.out, Login{Password: v, Host: n.host, Port: n.port, By: n.by})
			}
		}
	}
}
