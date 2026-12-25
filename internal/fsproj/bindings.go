package fsproj

import (
	"net"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"

	"redactproxy/internal/database"
	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
)

// A credential that comes with its destination attached is bound to it
// silently (brief §6): it may then go to that host, in the auth position,
// and nowhere else. These are the forms recognised.
var (
	// scheme://user:password@host — git credentials, DATABASE_URL, .env.
	userinfoRE = regexp.MustCompile(`\b[a-zA-Z][a-zA-Z0-9+.-]*://[^\s:/@'"]*:([^\s@/'"]+)@([A-Za-z0-9.-]+|\[[0-9a-fA-F:]+\])(?::([^\s/?#'"` + "`" + `]+))?`)
	// tcp(host:port), as Go's MySQL driver writes the server behind the
	// "@". A socket or a network that the program dials itself is no host.
	driverAddrRE = regexp.MustCompile(`^@(?:tcp[46]?)?\(([A-Za-z0-9.-]+|\[[0-9a-fA-F:]+\])(?::([0-9]+))?\)`)
	// Host=db;Port=5432;Username=app;Password=secret — a connection string
	// of name=value pairs between semicolons (appsettings.json, .env); see
	// connBindings. A value stands bare, or between double or single
	// quotes with a quote inside doubled, as .NET writes one that holds a
	// semicolon; in a JSON string the double quotes come escaped. Pwd is
	// the password's name in MySQL's .NET and ODBC strings.
	connKeyRE = regexp.MustCompile(`(?im)(?:^|[;"'=])[ \t]*(host|server|port|password|pwd)=[ \t]*(` + connValue + `)`)
	// What stands between two pairs of one string: its other pairs.
	connGapRE  = regexp.MustCompile(`^[ \t]*(?:;[ \t]*[A-Za-z][A-Za-z0-9 _]*=[ \t]*(?:` + connValue + `)[ \t]*)*;[ \t]*$`)
	connHostRE = regexp.MustCompile(`^(?:[a-z0-9.-]+|\[[0-9a-f:]+\])$`)
	// .netrc: machine host login user password secret
	netrcRE = regexp.MustCompile(`(?m)\bmachine\s+(\S+)(?:\s+login\s+\S+)?\s+password\s+(\S+)`)
	// .npmrc: //registry.host/:_authToken=secret
	npmrcRE = regexp.MustCompile(`(?m)^//([^/:\s]+)[^\s]*:_(?:authToken|password|auth)\s*=\s*(\S+)`)
	// kubeconfig: a user's credentials (see kubeBindings).
	// A value folded over lines (a block scalar, a wrapped plain value) is
	// taken with the lines of base64 below it: detection registers it so if it
	// knows its form, and else each of its lines.
	kubeCredRE = regexp.MustCompile(`(?m)^\s*(?:token|client-key-data|password):[ \t]*(?:[|>][+\-0-9]*[ \t]*\n)?\s*["']?([^\s"']+(?:[ \t]*\n[ \t]+[A-Za-z0-9+/]+={0,2}[ \t]*$)*)`)
	// docker config.json: "host": {"auth": "secret"}
	dockerRE = regexp.MustCompile(`"([^"]+)"\s*:\s*\{\s*"auth"\s*:\s*"([^"]+)"`)
	// AWS shared credentials, or the same names in an env file: a signing
	// key's parts, one key per [profile] (see awsKeys).
	awsSectionRE = regexp.MustCompile(`(?m)^[ \t]*\[[^\]\n]*\]`)
	awsKeyRE     = regexp.MustCompile(`(?im)^[ \t]*(?:export[ \t]+)?(aws_access_key_id|aws_secret_access_key|aws_session_token)[ \t]*[=:][ \t]*["']?([^\s"'#;]+)`)
	// kubeconfig: the cluster an exec plugin asks a token for ("aws eks
	// get-token --cluster-name", "aws-iam-authenticator token -i"), in
	// block or flow style.
	eksClusterRE = regexp.MustCompile(`["']?(?:--cluster-name|--cluster-id|-i)["']?[ \t]*(?:,|\n[ \t]*-)[ \t]*["']?([^\s"',\]]+)`)
)

const connValue = `"(?:[^"\n]|"")*"|'(?:[^'\n]|'')*'|\\"(?:[^"\\\n]|\\"\\")*\\"|[^;"'\\\s]*`

type binding struct {
	value, host string
	// port is the one of a database on the user's own computer, where one host is many
	// servers. "" for any other host, and where the file doesn't say it.
	port string
	// usual is the file that says no port, where port is the usual one of its database.
	usual string
	// login: they stand beside each other and in no string of both. That is
	// enough for a login to a database (store.Login), the user's decision, and
	// for nothing else.
	login bool
	// names are the settings by which the file has the password, where it doesn't stand
	// there itself, with blanks between them (references.go).
	names string
}

// inferBindings finds credentials with their destinations in a real file.
func inferBindings(real, text string) []binding {
	var out []binding
	localPort := detect.LocalPorts(text)
	add := func(b binding, port, by string) {
		b.port = ""
		if database.IsLocal(b.host) {
			b.port = localPort(port, by)
			if port == "" && b.port != "" {
				b.usual = real
			}
		}
		out = append(out, b)
	}
	hostname := func(h string) string { return strings.ToLower(strings.Trim(h, "[]")) }
	for _, m := range userinfoRE.FindAllStringSubmatchIndex(text, -1) {
		v, err := url.PathUnescape(text[m[2]:m[3]])
		host, port, ok := urlServer(text, m)
		if err != nil || !ok {
			continue
		}
		scheme, _, _ := strings.Cut(text[m[0]:m[1]], "://")
		if b := (binding{value: v, host: hostname(host)}); detect.IsDatabase(scheme) {
			add(b, port, scheme)
		} else {
			out = append(out, b)
		}
	}
	for _, sp := range detect.DSNPasswords(text) {
		if a := driverAddrRE.FindStringSubmatch(text[sp[1]:]); a != nil {
			add(binding{value: text[sp[0]:sp[1]], host: hostname(a[1])}, a[2], string(database.MySQL))
		}
	}
	low := strings.ToLower(text)
	if strings.Contains(low, "password=") || strings.Contains(low, "pwd=") {
		for _, b := range connBindings(text) {
			add(b, b.port, detect.ConnString)
		}
	}
	if strings.Contains(low, "pass") || strings.Contains(low, "pwd") {
		for _, l := range detect.Logins(real, text) {
			add(binding{value: l.Password, host: l.Host, login: true}, l.Port, l.By)
		}
	}
	base := path.Base(real)
	if base == ".netrc" || base == "_netrc" {
		for _, m := range netrcRE.FindAllStringSubmatch(text, -1) {
			out = append(out, binding{value: m[2], host: strings.ToLower(m[1])})
		}
	}
	if base == ".npmrc" {
		for _, m := range npmrcRE.FindAllStringSubmatch(text, -1) {
			out = append(out, binding{value: strings.Trim(m[2], `"'`), host: strings.ToLower(m[1])})
		}
	}
	if strings.Contains(text, "clusters:") && strings.Contains(text, "server:") {
		out = append(out, kubeBindings(text)...)
	}
	if base == "config.json" && strings.Contains(text, `"auths"`) {
		for _, m := range dockerRE.FindAllStringSubmatch(text, -1) {
			out = append(out, binding{value: m[2], host: dockerHost(m[1])})
		}
	}
	return out
}

// urlServer returns the host and the port in m, a match of userinfoRE in text. It reports
// false if no server stands there.
func urlServer(text string, m []int) (host, port string, ok bool) {
	if strings.HasPrefix(text[m[5]:], "(") { // mysql://user:password@tcp(host:port)/db: golang-migrate
		a := driverAddrRE.FindStringSubmatch(text[m[3]:])
		if a == nil {
			return "", "", false
		}
		return a[1], a[2], true
	}
	if m[6] >= 0 {
		port = text[m[6]:m[7]]
	}
	return text[m[4]:m[5]], port, true
}

// dockerHost is the host of a registry as docker's config.json names it: with its port, and
// often as a URL.
func dockerHost(name string) string {
	if u, err := url.Parse(name); err == nil && u.Host != "" {
		name = u.Host
	}
	return strings.ToLower(name)
}

// connBindings binds the password of a semicolon connection string to the
// host the same string names, under Host or Server. A string that names
// several hosts, none, or one that reads as no host binds nothing.
func connBindings(text string) []binding {
	var out []binding
	var hosts, passwords []string
	port := ""
	flush := func() {
		if len(hosts) == 1 && hosts[0] != "" {
			for _, v := range passwords {
				out = append(out, binding{value: v, host: hosts[0], port: port})
			}
		}
		hosts, passwords, port = nil, nil, ""
	}
	end := 0
	for _, m := range connKeyRE.FindAllStringSubmatchIndex(text, -1) {
		// Pairs are of one string when only its other pairs lie between.
		if !connGapRE.MatchString(text[end:m[2]]) {
			flush()
		}
		end = m[5]
		v := text[m[4]:m[5]]
		switch strings.ToLower(text[m[2]:m[3]]) {
		case "password", "pwd":
			passwords = append(passwords, connText(v))
		case "port":
			port = connText(v)
		default:
			hosts = append(hosts, connHost(v))
		}
	}
	flush()
	return out
}

// connText is what a value of a connection string says, without its quotes.
func connText(v string) string {
	switch {
	case strings.HasPrefix(v, `\"`):
		return strings.ReplaceAll(v[2:len(v)-2], `\"\"`, `"`)
	case strings.HasPrefix(v, `"`):
		return strings.ReplaceAll(v[1:len(v)-1], `""`, `"`)
	case strings.HasPrefix(v, `'`):
		return strings.ReplaceAll(v[1:len(v)-1], `''`, `'`)
	}
	return v
}

// connHost is the one host that a connection string's Host or Server names, or "".
func connHost(v string) string {
	// SQL Server's form: tcp:host,port. Any other comma is a list of hosts.
	h, port, _ := strings.Cut(strings.TrimPrefix(strings.ToLower(connText(v)), "tcp:"), ",")
	if !connHostRE.MatchString(h) || strings.Trim(port, "0123456789") != "" {
		return ""
	}
	return strings.Trim(h, "[]")
}

// KubeServers returns the hosts of a kubeconfig's clusters' servers, in
// lower case and in order, each once.
func KubeServers(text string) []string {
	var out []string
	seen := map[string]bool{"": true}
	for _, b := range kubeItems(text, "clusters") {
		if h := kubeHost(b); !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	return out
}

// kubeHost is the host of the server of a cluster in a kubeconfig, "" if it has none.
func kubeHost(cluster string) string {
	u, err := url.Parse(kubeField(cluster, "server"))
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// kubeHosts returns the hosts of a kubeconfig's clusters by the clusters' names.
func kubeHosts(text string) map[string]string {
	hosts := map[string]string{}
	for _, b := range kubeItems(text, "clusters") {
		if h := kubeHost(b); h != "" {
			hosts[kubeField(b, "name")] = h
		}
	}
	return hosts
}

// kubeBindings binds a kubeconfig user's credentials to the servers of the
// clusters a context pairs with that user, and to no other: in a file with
// two clusters, A's token never resolves toward B.
func kubeBindings(text string) []binding {
	servers := kubeHosts(text)
	creds, had := map[string][]string{}, map[string]int{}
	for _, b := range kubeItems(text, "users") {
		name := kubeField(b, "name")
		for _, m := range kubeCredRE.FindAllStringSubmatch(b, -1) {
			// A user has a token, a key or a password. Many more are no
			// kubeconfig, and each would go with each of its contexts.
			if had[name]++; had[name] > 16 {
				break
			}
			creds[name] = append(creds[name], m[1])
			if lines := strings.Fields(m[1]); len(lines) > 1 && len(lines) <= 64 {
				creds[name] = append(creds[name], lines...)
			}
		}
	}
	var out []binding
	contexts := kubeItems(text, "contexts")
	if len(contexts) == 0 && len(servers) == 1 {
		// No contexts: one cluster, so whatever credentials there are go
		// with it.
		for _, host := range servers {
			for _, vs := range creds {
				for _, v := range vs {
					out = append(out, binding{value: v, host: host})
				}
			}
		}
	}
	for _, b := range contexts {
		host := servers[kubeField(b, "cluster")]
		if host == "" {
			continue
		}
		for _, v := range creds[kubeField(b, "user")] {
			out = append(out, binding{value: v, host: host})
		}
	}
	return out
}

// awsKey is a signing key as a credential file holds it.
type awsKey struct{ id, secret, token string }

// awsKeys returns the signing keys in text, one per profile that holds a
// key ID and a secret.
func awsKeys(text string) []awsKey {
	var out []awsKey
	cuts := []int{0}
	for _, m := range awsSectionRE.FindAllStringIndex(text, -1) {
		cuts = append(cuts, m[0])
	}
	cuts = append(cuts, len(text))
	for i := 0; i+1 < len(cuts); i++ {
		var k awsKey
		for _, m := range awsKeyRE.FindAllStringSubmatch(text[cuts[i]:cuts[i+1]], -1) {
			switch strings.ToLower(m[1]) {
			case "aws_access_key_id":
				k.id = m[2]
			case "aws_secret_access_key":
				k.secret = m[2]
			default:
				k.token = m[2]
			}
		}
		if k.id != "" && k.secret != "" {
			out = append(out, k)
		}
	}
	return out
}

// eksClusters returns, by the host of a kubeconfig cluster's server, the
// name of the EKS cluster its context's user asks a token for.
func eksClusters(text string) map[string]string {
	servers, names := kubeHosts(text), map[string]string{}
	for _, b := range kubeItems(text, "users") {
		if m := eksClusterRE.FindStringSubmatch(b); m != nil && strings.Contains(b, "exec:") {
			names[kubeField(b, "name")] = m[1]
		}
	}
	out := map[string]string{}
	for _, b := range kubeItems(text, "contexts") {
		host, name := servers[kubeField(b, "cluster")], names[kubeField(b, "user")]
		if host != "" && name != "" {
			out[host] = name
		}
	}
	return out
}

var kubeTopRE = regexp.MustCompile(`^[A-Za-z]`)

// kubeItems returns the list items under a top-level key of a kubeconfig,
// one text block each.
func kubeItems(text, key string) []string {
	var items []*strings.Builder
	in, indent := false, -1
	for line := range strings.SplitSeq(text, "\n") {
		if kubeTopRE.MatchString(line) {
			in = strings.HasPrefix(line, key+":")
			continue
		}
		if !in {
			continue
		}
		trimmed := strings.TrimLeft(line, " ")
		if d := len(line) - len(trimmed); strings.HasPrefix(trimmed, "- ") && (indent < 0 || d == indent) {
			indent = d
			items = append(items, &strings.Builder{})
		}
		if len(items) > 0 {
			items[len(items)-1].WriteString(line + "\n")
		}
	}
	out := make([]string, len(items))
	for i, b := range items {
		out[i] = b.String()
	}
	return out
}

// kubeField is the scalar value of key in a kubeconfig item, block or flow
// style ("cluster: a" or "{cluster: a, user: b}").
func kubeField(block, key string) string {
	m := regexp.MustCompile(`(?m)(?:^|[\s{,])` + regexp.QuoteMeta(key) + `:[ \t]*["']?([^\s,}"']+)`).FindStringSubmatch(block)
	if m == nil {
		return ""
	}
	return m[1]
}

// newBindings is inferBindings for a workspace file, which the sandbox can
// write, before the file is redacted: it leaves out every value the sandbox
// may hold the marker of, alone or as a part of another. With the marker the
// sandbox could have put the value next to any host, so that is the user's
// to approve. A value that it never had can stand with a host that it wrote
// before the user came with the value: such a host doesn't count. After a
// sandbox of an earlier version nobody knows which these are. Then one counts
// only where it did for that version too, in one string with the password.
func (p *Projector) newBindings(real, text string) []binding {
	if len(p.bindingsOf(real, text)) == 0 {
		return nil
	}
	text = p.withMarkers(text)
	told := setOf(stringHosts(text)) // no host counts that stringHosts wouldn't say a sandbox wrote
	return slices.DeleteFunc(p.bindingsOf(real, text), func(x binding) bool {
		switch {
		case p.cfg.Store.Settled(x.value):
			return true
		case x.port != "" && p.cfg.Store.NamedBySandbox(":"+x.port), x.usual != "" && p.cfg.Store.NamedBySandbox(noPort(x.usual)):
			return true
		case x.login:
			return !p.cfg.Store.UsersHost(x.host) || slices.ContainsFunc(strings.Fields(x.names), func(n string) bool { return !p.cfg.Store.UsersHost(kept(n)) })
		}
		return !told[x.host] || p.cfg.Store.NamedBySandbox(x.host)
	})
}

// withMarkers is text with each value replaced of which the sandbox may hold the marker.
func (p *Projector) withMarkers(text string) string {
	var b strings.Builder
	last := 0
	for _, h := range p.cfg.Engine.KnownHits(text) {
		if e, ok := p.cfg.Store.Lookup(h.ID); !ok || !e.Settled || identifier(e.Type) || h.End <= last {
			continue
		}
		b.WriteString(text[last:max(last, h.Start)])
		b.WriteString(marker.Format(h.Type, h.ID))
		last = h.End
	}
	return b.String() + text[last:]
}

// hostsBySandbox tells the store which hosts stand in the text of the file real, is, beside
// a password or where one may come, and did not in the one before, was. The sandbox wrote
// it, or git did for it. All between the first change and the last count: one that only
// moved can stand beside another password now. So it is with what refers to a password
// (references.go). It reports whether one is new, for the store's file to have it before
// the workspace does.
func (p *Projector) hostsBySandbox(real, was, is string) bool {
	hosts := slices.Concat(p.referencesBySandbox(real, was, is),
		hostsOf(between(detect.LoginHosts(was), detect.LoginHosts(is))),
		between(detect.Ports(was), detect.Ports(is)))
	if !slices.Equal(detect.PortSigns(was), detect.PortSigns(is)) {
		hosts = append(hosts, noPort(real))
	}
	return p.cfg.Store.SandboxNamed(append(hosts, between(stringHosts(was), stringHosts(is))...))
}

// noPort is, as the store keeps it, that a sandbox changed what the file real says of its
// databases' ports: it can have taken one out, or have made the database another. Without a
// port that file tells none then. No host can be this.
func noPort(real string) string { return "port:" + real }

// between returns what b has from the first that isn't in a to the last.
func between(a, b []string) []string {
	for len(a) > 0 && len(b) > 0 && a[0] == b[0] {
		a, b = a[1:], b[1:]
	}
	for len(a) > 0 && len(b) > 0 && a[len(a)-1] == b[len(b)-1] {
		a, b = a[:len(a)-1], b[:len(b)-1]
	}
	return b
}

// BindCredentials binds the credentials in a credential file (name is its
// path, text its real content, already redacted once) to their
// destinations. The launcher uses it for the files it mounts.
func BindCredentials(st *store.Store, eng *detect.Engine, name, text string) {
	bindCredentials(st, eng, name, text, inferBindings(name, text), true)
}

// bindCredentials makes the bindings bs of a file, after the file was
// redacted: only a value the detectors took for a secret is bound, so a
// placeholder ("postgres", "password") never becomes a dictionary value.
// The file is one the user mounted or, in the workspace, one the sandbox
// can write: that one's signing keys are paired but sign only when asked,
// and it names no cluster.
func bindCredentials(st *store.Store, eng *detect.Engine, name, text string, bs []binding, mounted bool) {
	known := func(v string) (string, bool) { return knownID(st, eng, v) }
	for _, b := range bs {
		if b.host == "" {
			continue
		}
		if id, ok := known(b.value); ok {
			at := "auth"
			if b.login {
				at = store.Login
			}
			host := b.host
			if b.port != "" {
				host = net.JoinHostPort(database.Local, b.port)
			}
			st.Bind(id, store.Binding{Host: host, Position: at, Ref: name})
		}
	}
	if strings.Contains(strings.ToLower(text), "aws_secret_access_key") {
		for _, k := range awsKeys(text) {
			p := store.KeyPair{KeyID: k.id, Ref: name, Mounted: mounted}
			var ok bool
			if p.Secret, ok = known(k.secret); !ok {
				continue
			}
			if id, ok := known(k.id); ok {
				p.KeyID = id
			}
			p.Token, _ = known(k.token)
			st.AddKeyPair(p)
		}
	}
	if mounted && strings.Contains(text, "clusters:") && strings.Contains(text, "exec:") {
		for host, cluster := range eksClusters(text) {
			st.SetSignedName(host, cluster)
		}
	}
}

// knownID is the marker ID of v, a known value from end to end, or a
// value of the store's that is matched nowhere but where a rule found
// it (a word of detect's list, a short one, a plain word found as a
// password): the file was redacted, so it has its marker there. An
// Unmatched value that is no password is no credential: a rule found
// none (a Secret's namespace or user name). Nothing is registered here.
func knownID(st *store.Store, eng *detect.Engine, v string) (string, bool) {
	for _, h := range eng.KnownHits(v) {
		if h.Start == 0 && h.End == len(v) && !h.Large {
			return h.ID, true
		}
	}
	if e, ok := st.Find(v); ok && !e.Stale && (!e.Unmatched || e.Type == marker.Password) && !detect.Matched(e) {
		return e.ID, true
	}
	return "", false
}
