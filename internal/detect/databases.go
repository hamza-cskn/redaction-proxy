package detect

import (
	"net"
	"slices"
	"strconv"
	"strings"

	"redactproxy/internal/database"
)

// The first launch tells the user which databases the project's files name, with the command
// that opens each. That opens nothing, so Databases reads a file in a simple way: a URL, a
// host with its port, and settings that say host and port near each other. What it misses
// the user can open all the same.

var (
	// databaseInRE is the URL of a database, with what stands behind the login in it.
	databaseInRE = re("(?i)\\b(postgres(?:ql)?|psql|pgsql|postgis|asyncpg|cockroachdb|mysql2?|mariadb|rediss?|valkeys?)(?:\\+[a-z0-9_]+)?://(?:[^\\s\"'`<>/@]*@)?(\\[[0-9a-f:]+\\]|[a-z0-9.\\-]+)(?::([0-9]+))?")

	// localPortRE is a port of the user's own computer, in whatever stands around it.
	localPortRE = re(`(?i)(?:^|[^a-z0-9.\-])(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1?\]|host\.docker\.internal):([0-9]{4,5})(?:[^0-9]|$)`)

	// hostSettingRE and portSettingRE are settings in any notation, the name's beginning
	// first: DB_HOST=…, "host": "…", Server=…;Port=….
	hostSettingRE = re("(?i)([a-z0-9_.\\-]*?)_?(?:hostname|host|server|addr|address)[\"'`]?\\]?[ \\t]*(?:=>|[:=])[ \\t]*[\"'`]?(\\[?[a-z0-9.:\\-]+\\]?)(?:[\"'`;,\\s]|$)")
	portSettingRE = re("(?i)([a-z0-9_.\\-]*?)_?port[\"'`]?\\]?[ \\t]*(?:=>|[:=])[ \\t]*[\"'`]?([0-9]{4,5})(?:[^0-9]|$)")

	// kindRE is what drivers and dialects call the databases.
	kindRE = re(`(?i)(postg|pgsql|psql|psycopg|asyncpg|(?:^|[^a-z])pg)|(mysql|maria)|(redis|valkey)`)
)

// databaseSigns are what a text has one of that names a database. The rest is slow.
var databaseSigns = []string{"sql", "postg", "pghost", "pg_", "'pg'", "\"pg\"", "asyncpg", "cockroach", "maria", "redis", "valkey", "543", "330", "637"}

// near is how far from a host its port and the name of its database can stand.
const near = 400

// Databases returns the databases that text names, as far as it says which one each is.
// What a setting is that it refers to, set says, as for WithReferences.
func Databases(text string, set map[string][]string) (out []database.Named) {
	low := strings.ToLower(text)
	if !slices.ContainsFunc(databaseSigns, func(s string) bool { return strings.Contains(low, s) }) || isDiff(text) {
		return nil
	}
	text = expanded(text, set)
	seen := map[database.Address]bool{}
	add := func(kind database.Kind, host, port string) {
		n, err := strconv.ParseUint(port, 10, 16)
		if port == "" {
			n = uint64(kind.Port())
		}
		if a := (database.Address{Host: database.Host(host), Port: uint16(n)}); err == nil || port == "" {
			if kind != "" && n > 0 && !seen[a] {
				seen[a] = true
				out = append(out, database.Named{Address: a, Kind: kind})
			}
		}
	}
	for _, m := range databaseInRE.FindAllStringSubmatch(text, -1) {
		add(kindOf(m[1]), m[2], m[3])
	}
	for _, m := range localPortRE.FindAllStringSubmatch(text, -1) {
		add(kindByPort(m[1]), database.Local, m[1])
	}
	ports := portSettingRE.FindAllStringSubmatchIndex(text, -1)
	for _, h := range hostSettingRE.FindAllStringSubmatchIndex(text, -1) {
		name, host := text[h[2]:h[3]], text[h[4]:h[5]]
		if strings.Trim(host, "0123456789:") == "" { // localhost:5432 has the word too
			continue
		}
		port, best := "", near
		if h, p, err := net.SplitHostPort(host); err == nil {
			host, port, best = h, p, 0
		}
		for len(ports) > 0 && ports[0][1] < h[0]-near {
			ports = ports[1:]
		}
		for _, p := range ports {
			if p[0] > h[1]+near {
				break
			}
			d := max(p[0]-h[1], h[0]-p[1])
			if d < best && strings.EqualFold(text[p[2]:p[3]], name) && !strings.Contains(text[min(p[0], h[1]):max(p[0], h[1])], "\n\n") {
				port, best = text[p[4]:p[5]], d
			}
		}
		kind := kindOf(name)
		if kind == "" {
			kind = kindByPort(port)
		}
		if kind == "" {
			kind = kindOf(text[max(0, h[0]-near):min(len(text), h[1]+near)])
		}
		add(kind, host, port)
	}
	return out
}

// expanded is text with the settings that it refers to written out, where that can be told
// (references.go).
func expanded(text string, set map[string][]string) string {
	if !strings.Contains(text, "$") && !strings.Contains(text, "%(") {
		return text
	}
	if set == nil {
		set = Settings(text)
	}
	s := settings{text: text, set: set}
	var b strings.Builder
	last := 0
	for _, m := range referenceRE.FindAllStringSubmatchIndex(text, -1) {
		if v, _ := s.value(referenceOf(text, m)); v != "" {
			b.WriteString(text[last:m[2]] + v)
			last = m[3]
		}
	}
	return b.String() + text[last:]
}

// kindByPort is the kind that a port says, its own or one that is chosen after it where that
// is taken: 5433, 15432.
func kindByPort(port string) database.Kind {
	for _, k := range []database.Kind{database.Postgres, database.MySQL, database.Redis} {
		own := strconv.Itoa(int(k.Port()))
		if strings.HasSuffix(port, own) || len(port) == len(own) && port[:3] == own[:3] {
			return k
		}
	}
	return ""
}

// kindOf is the kind that s says, the first if it says more.
func kindOf(s string) database.Kind {
	switch m := kindRE.FindStringSubmatchIndex(s); {
	case m == nil:
		return ""
	case m[2] >= 0:
		return database.Postgres
	case m[4] >= 0:
		return database.MySQL
	}
	return database.Redis
}
