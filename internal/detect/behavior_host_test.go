package detect

import (
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

// Behaviour of hostname detection (D-04): names under the built-in internal
// suffixes and under the user's declared domains are secrets. The last
// suites cover names without a dot, which no suffix rule can see.

func TestBehaviorHostSuffixes(t *testing.T) {
	ipRun(t, []ipCase{
		{name: ".internal in a URL", text: "curl http://build.internal/api", want: []string{"hostname=build.internal"}, keep: []string{"curl http://<hostname>/api"}},
		{name: ".local", text: "ping printer.local", want: []string{"hostname=printer.local"}},
		{name: ".lan", text: "nas.lan", want: []string{"hostname=nas.lan"}},
		{name: ".corp", text: "wiki.corp", want: []string{"hostname=wiki.corp"}},
		{name: ".home.arpa", text: "router.home.arpa", want: []string{"hostname=router.home.arpa"}},
		{name: "svc.cluster.local", text: "api.default.svc.cluster.local", want: []string{"hostname=api.default.svc.cluster.local"}},
		{name: "several labels", text: "db.prod.eu.internal", want: []string{"hostname=db.prod.eu.internal"}},
		{name: "upper case", text: "DB.INTERNAL", want: []string{"hostname=DB.INTERNAL"}},
		{name: "mixed case", text: "Build.Internal", want: []string{"hostname=Build.Internal"}},
		{name: "upper-case suffix", text: "printer.LAN", want: []string{"hostname=printer.LAN"}},
		{name: "trailing dot stays outside", text: "db.internal.", want: []string{"hostname=db.internal"}, keep: []string{"<hostname>."}},
		{name: "end of a sentence", text: "See foo.local. Next", want: []string{"hostname=foo.local"}, keep: []string{"See <hostname>. Next"}},
		{name: "before a port", text: "db.internal:5432", want: []string{"hostname=db.internal"}, keep: []string{"<hostname>:5432"}},
		{name: "before a path", text: "db.internal/path", want: []string{"hostname=db.internal"}, keep: []string{"<hostname>/path"}},
		{name: "URL with port, path and query", text: "https://db.internal:8443/x?y=1", want: []string{"hostname=db.internal"}, keep: []string{"https://<hostname>:8443/x?y=1"}},
		{name: "URL with user", text: "postgres://app@db.internal/app", want: []string{"hostname=db.internal"}, keep: []string{"postgres://app@<hostname>/app"}},
		{name: "comma list", text: "db.internal,cache.internal", want: []string{"hostname=db.internal", "hostname=cache.internal"}},
		{name: "in quotes", text: `"db.internal"`, want: []string{"hostname=db.internal"}},
		{name: "key=value", text: "host=db.internal;", want: []string{"hostname=db.internal"}, keep: []string{"host=<hostname>;"}},
		{name: "env line", text: "HOSTNAME=prod-db-01.corp", want: []string{"hostname=prod-db-01.corp"}, keep: []string{"HOSTNAME=<hostname>"}},
		{name: "JSON value", text: `{"host": "db.internal"}`, want: []string{"hostname=db.internal"}, keep: []string{`{"host": "<hostname>"}`}},
		{name: "hosts file line", text: "10.0.0.5 db.internal", want: []string{"ip=10.0.0.5", "hostname=db.internal"}},
		{name: "ssh config HostName", text: "Host prod\n  HostName prod-db-01.corp\n  User deploy", want: []string{"hostname=prod-db-01.corp"}},
		{name: "numeric label", text: "10.internal", want: []string{"hostname=10.internal"}},
		{name: "punycode label", text: "xn--mnchen-3ya.internal", want: []string{"hostname=xn--mnchen-3ya.internal"}},
		{name: "sixteen labels", text: "a.b.c.d.e.f.g.h.i.j.k.l.m.n.o.p.internal", want: []string{"hostname=a.b.c.d.e.f.g.h.i.j.k.l.m.n.o.p.internal"}},
		{name: "label of 63 characters", text: strings.Repeat("a", 63) + ".internal", want: []string{"hostname=" + strings.Repeat("a", 63) + ".internal"}},
		{name: "label of 82 characters", text: strings.Repeat("a", 82) + ".internal", want: ipNone, note: "accepted: over 63 characters it is not a DNS label"},
		{name: "email at an internal host", text: "mail user@mail.corp", want: []string{"email=user@mail.corp"}, note: "the email marker covers the host"},

		// The field of a format stays, the domain behind it doesn't.
		{name: "field before a domain", text: `Sprintf("%s.payments.internal", n)`, want: []string{"hostname=payments.internal"}, keep: []string{`"%s.<hostname>"`}},
		{name: "field before more of the label", text: `Sprintf("%s-db.payments.internal", n)`, want: []string{"hostname=payments.internal"}, keep: []string{`"%s-db.<hostname>"`}},
		{name: "field in the middle", text: `Sprintf("db.%s.payments.internal", n)`, want: []string{"hostname=payments.internal"}, keep: []string{`"db.%s.<hostname>"`}},
		{name: "percent-escaped slash before it", text: "u=http%3A%2F%2Fdb.internal", hide: []string{"db.internal"}},
		{name: "field before another host", text: `Sprintf("%s db.internal", n)`, want: []string{"hostname=db.internal"}},

		// Shapes the rule misses.
		{name: "underscore in the first label", text: "my_db.internal", hide: []string{"my_db.internal"}, gap: testkit.Leak,
			note: "catchable: real internal names use underscores (Docker, SRV records)"},
		{name: "underscore in an inner name", text: "db_01.prod.internal", hide: []string{"prod.internal"}, gap: testkit.Leak, note: "not even the valid tail is hidden"},
		{name: "service record", text: "_dmarc.mail.corp", hide: []string{"mail.corp"}, gap: testkit.Leak, note: "catchable"},
		{name: "non-ASCII label", text: "münchen.internal", hide: []string{"mü", "nchen"}, gap: testkit.Leak, note: "the name is cut at the first non-ASCII letter: output mü<hostname>"},
		{name: "wildcard name", text: "*.apps.internal", hide: []string{"apps.internal"}, gap: testkit.Leak,
			note: "catchable: the dotfile guard (.env.local) also drops a name after '*.'"},
		{name: "leading-dot suffix", text: "NO_PROXY=.apps.internal", hide: []string{"apps.internal"}, gap: testkit.Leak, note: "debatable: same guard"},
		{name: "ssh user at internal host", text: "ssh deploy@db.internal", want: []string{"hostname=db.internal"}, keep: []string{"ssh deploy@<hostname>"}},
		{name: "scp user at internal host", text: "scp a.txt deploy@db.internal:/tmp", hide: []string{"db.internal"}, keep: []string{"deploy@<hostname>:/tmp"}, gap: testkit.Wrong, note: "debatable"},
	})
}

func TestBehaviorHostNearMisses(t *testing.T) {
	ipRun(t, []ipCase{
		// Reserved for documentation and tests (RFC 2606, RFC 6761): kept.
		{name: ".test", text: "api.test", want: ipNone},
		{name: ".example", text: "api.example", want: ipNone},
		{name: ".invalid", text: "api.invalid", want: ipNone},
		{name: ".localhost", text: "app.localhost", want: ipNone},
		{name: ".int is a real TLD", text: "x.int", want: ipNone},
		// A field of a format, and nothing left that names a machine.
		{name: "field of a format", text: `fmt.Sprintf("node%d.internal", i)`, want: ipNone},
		{name: "field alone", text: `"http://%s.internal:8080", "%[1]s.local", "%(name)s.corp", "%02d.lan"`, want: ipNone},
		{name: "field in a cluster", text: `"%s.%s.svc.cluster.local", "s-master.%s.svc.cluster.local"`, want: ipNone},
		// Too close to code (user.home, foo.private) to be a default suffix.
		{name: ".home", text: "nas.home", want: ipNone, note: "debatable: a common home-router suffix; declare it"},
		{name: ".private", text: "db.private", want: ipNone, note: "debatable; declare it"},
		{name: ".priv", text: "db.priv", want: ipNone, note: "debatable; declare it"},
		// Internal by their very name and rare in code.
		{name: ".intranet", text: "wiki.intranet", hide: []string{"wiki.intranet"}, gap: testkit.Leak, note: "debatable: not in D-04's list"},
		{name: ".localdomain", text: "host01.localdomain", hide: []string{"host01.localdomain"}, gap: testkit.Leak, note: "debatable: not in D-04's list"},
		{name: "declared suffix closes .intranet", text: "http://wiki.intranet/page", domains: []string{"intranet"}, want: []string{"hostname=wiki.intranet"}},
		// The suffix must be the whole last label.
		{name: "longer last label internals", text: "db.internals", want: ipNone},
		{name: "longer last label locale", text: "db.locale", want: ipNone},
		{name: "longer last label landing", text: "db.landing", want: ipNone},
		{name: "longer last label corporate", text: "db.corporate", want: ipNone},
		{name: "last label ends in lan", text: "my.vlan", want: ipNone},
		{name: "suffix alone", text: "the internal network", want: ipNone},
		{name: "dot and suffix alone", text: "*.internal", want: ipNone},
		{name: "empty label", text: "db..internal", want: ipNone},
		{name: "label ending in a dash", text: "db-.internal", want: ipNone},
		// File names and paths.
		{name: "dotfile", text: "cp .env.local .env", want: ipNone},
		{name: "yaml file", text: "config.internal.yaml", want: ipNone},
		{name: "json file", text: "foo.local.json", want: ipNone},
		{name: "python file", text: "settings.local.py", want: ipNone},
		{name: "terraform file", text: "main.local.tf", want: ipNone},
		{name: "compose override", text: "docker-compose.local.yml", want: ipNone},
		{name: "file that ends in .local", text: "edit settings.local", want: ipNone, gap: testkit.FalsePositive,
			note: "debatable: without a file extension list it reads like an mDNS name"},
		{name: "git flag", text: "git config --local", want: ipNone},
		{name: "unix path", text: "/usr/local/bin", want: ipNone},
		{name: "home path", text: "~/.local/share", want: ipNone},
		{name: "Go internal package", text: "import internal/foo", want: ipNone},
		{name: "Go module path", text: `"redactproxy/internal/store"`, want: ipNone},
		// Well-known names that are the same on every machine.
		{name: "Docker Desktop host name", text: "host.docker.internal", want: ipNone, gap: testkit.FalsePositive,
			note: "debatable: a public constant, it tells nothing; hiding it costs only readability"},
		{name: "GCP metadata server", text: "metadata.google.internal", want: ipNone, gap: testkit.FalsePositive, note: "debatable: a public constant"},
	})
}

func TestBehaviorHostCodeLookAlikes(t *testing.T) {
	ipRun(t, []ipCase{
		// Kept: a further member follows the suffix word.
		{name: "Java package with a class", text: "import com.acme.internal.Foo;", want: ipNone},
		{name: "member chain", text: "ctx.local.get()", want: ipNone},
		{name: "package member", text: "pkg.internal.Thing", want: ipNone},
		{name: "reverse-DNS app id", text: "com.corp.app", want: ipNone},
		{name: "camel case", text: "java.lang.ThreadLocal", want: ipNone},
		// Kept: it is called.
		{name: "Python call", text: "_runner_context = threading.local()", want: ipNone}, // fastapi-practices/fastapi_best_architecture
		{name: "Go call", text: "t, now = t.Local(), now.Local()", want: ipNone},         // charmbracelet/crush timestamps.go
		{name: "JS call", text: "moment.local()", want: ipNone},
		{name: "method call with an argument", text: `logger.internal("x")`, want: ipNone},
		{name: "call in a change log", text: "- Added `app.locals(obj)` to compliment `res.local(key, val)`", want: ipNone}, // expressjs/express History.md
		{name: "call of a chain", text: "`Time.zone.local(2019, 7, 1)`", want: ipNone},                                      // chatwoot/chatwoot
		// A host with its address in the bracket, or with more than letters in its name.
		{name: "host and address", text: "connect to mail.corp.local(10.2.3.4)", want: []string{"hostname=mail.corp.local", "ip=10.2.3.4"}},
		{name: "host and IPv6 address", text: "connect to mail.corp.local([fd12:3456::1])", want: []string{"hostname=mail.corp.local", "ip=fd12:3456::1"}},
		{name: "host and its part", text: "db-main.corp.local(primary), db1.corp.local(replica)", want: []string{"hostname=db-main.corp.local", "hostname=db1.corp.local"}},
		{name: "host in a bracket", text: "the database (db.corp.local)", want: []string{"hostname=db.corp.local"}},
		// Redacted: the suffix word is the last member, and the code around
		// it says it is not a name on the network.
		{name: "index", text: "foo.local[0]", want: ipNone, gap: testkit.FalsePositive, note: "catchable: an index bracket follows"},
		{name: "self attribute assignment", text: "self.internal = 1", want: ipNone, gap: testkit.FalsePositive, note: "catchable: the receiver self"},
		{name: "this attribute", text: "return this.local;", want: ipNone, gap: testkit.FalsePositive, note: "catchable: the receiver this"},
		{name: "field assignment", text: "obj.local = 5", want: ipNone, gap: testkit.FalsePositive, note: "debatable"},
		{name: "Go field read", text: "v := cfg.internal", want: ipNone, gap: testkit.FalsePositive, note: "debatable"},
		{name: "Go condition", text: "if node.internal {", want: ipNone, gap: testkit.FalsePositive, note: "debatable"},
		{name: "Java package declaration", text: "package com.acme.internal;", want: ipNone, gap: testkit.FalsePositive, note: "catchable: the package keyword"},
		{name: "Java package prefix", text: "package com.corp;", want: ipNone, gap: testkit.FalsePositive, note: "catchable: the package keyword"},
		// Without any context the safe reading is a hostname.
		{name: "bare identifier thread.local", text: "thread.local", want: []string{"hostname=thread.local"}, note: "accepted: nothing tells it from an mDNS name"},
		{name: "bare identifier x.internal", text: "x.internal", want: []string{"hostname=x.internal"}, note: "accepted"},
	})
}

const hostDeclared = "acme-widgets.dev"

func TestBehaviorHostDeclared(t *testing.T) {
	d := []string{hostDeclared}
	pw := testkit.Entropy(12, 41)
	ipRun(t, []ipCase{
		{name: "apex", text: "visit acme-widgets.dev today", domains: d, want: []string{"hostname=acme-widgets.dev"}, keep: []string{"visit <hostname> today"}},
		{name: "subdomain", text: "api.acme-widgets.dev", domains: d, want: []string{"hostname=api.acme-widgets.dev"}},
		{name: "three levels down", text: "a.b.c.acme-widgets.dev", domains: d, want: []string{"hostname=a.b.c.acme-widgets.dev"}},
		{name: "URL with port, path and query", text: "https://api.acme-widgets.dev:8443/v1?x=1", domains: d, want: []string{"hostname=api.acme-widgets.dev"}, keep: []string{"https://<hostname>:8443/v1?x=1"}},
		{name: "upper case", text: "ACME-WIDGETS.DEV", domains: d, want: []string{"hostname=ACME-WIDGETS.DEV"}},
		{name: "mixed case", text: "Api.Acme-Widgets.Dev", domains: d, want: []string{"hostname=Api.Acme-Widgets.Dev"}},
		{name: "trailing dot stays outside", text: "acme-widgets.dev.", domains: d, want: []string{"hostname=acme-widgets.dev"}, keep: []string{"<hostname>."}},
		{name: "comma list", text: "api.acme-widgets.dev,db.acme-widgets.dev", domains: d, want: []string{"hostname=api.acme-widgets.dev", "hostname=db.acme-widgets.dev"}},
		{name: "bucket URI", text: "s3://backups.acme-widgets.dev/dump.sql", domains: d, want: []string{"hostname=backups.acme-widgets.dev"}, keep: []string{"s3://<hostname>/dump.sql"}},
		{name: "punycode label", text: "xn--mnchen-3ya.acme-widgets.dev", domains: d, want: []string{"hostname=xn--mnchen-3ya.acme-widgets.dev"}},
		{name: "under an internal suffix too", text: "acme-widgets.dev.internal", domains: d, want: []string{"hostname=acme-widgets.dev.internal"}},
		{name: "not declared, nothing found", text: "api.acme-widgets.dev", want: ipNone},

		// Boundaries.
		{name: "ends with the declared string, no dot", text: "notacme-widgets.dev", domains: d, want: ipNone},
		{name: "ends with the declared string after a dash", text: "not-acme-widgets.dev", domains: d, want: ipNone, gap: testkit.FalsePositive,
			note: "debatable: another registrable domain, cut in the middle (not-<hostname>); the safe side"},
		{name: "longer last label", text: "acme-widgets.devs", domains: d, want: ipNone},
		{name: "dot is literal", text: "acme-widgetsxdev", domains: d, want: ipNone},
		{name: "organisation name alone", text: "acme-widgets", domains: d, want: ipNone, note: "accepted: only names under the domain; a bare word needs a declared secret"},
		{name: "declared string in the middle", text: "acme-widgets.dev.evil.org", domains: d, hide: []string{"acme-widgets.dev"}, gap: testkit.Leak,
			note: "debatable: another domain, but the declared name is readable in it; once the name is a known value it IS hidden here"},
		{name: "bucket host named after the domain", text: "acme-widgets.dev.s3.amazonaws.com", domains: d, hide: []string{"acme-widgets.dev"}, gap: testkit.Leak, note: "catchable"},
		{name: "config file named after a host", text: "/etc/nginx/sites/api.acme-widgets.dev.conf", domains: d, hide: []string{"acme-widgets.dev"}, gap: testkit.Leak,
			note: "the file-name guard (settings.local.py) wins over a declared domain; for a declared name there is nothing to guess"},
		{name: "wildcard certificate name", text: "CN=*.acme-widgets.dev", domains: d, hide: []string{"acme-widgets.dev"}, gap: testkit.Leak,
			note: "the dotfile guard drops a declared name after '*.'"},
		{name: "cookie domain", text: "the session cookie is set for .acme-widgets.dev", domains: d, hide: []string{"acme-widgets.dev"}, gap: testkit.Leak, note: "same guard"},
		{name: "underscore label", text: "my_host.acme-widgets.dev", domains: d, hide: []string{"acme-widgets.dev"}, gap: testkit.Leak, note: "not even the declared apex is hidden"},
		{name: "non-ASCII label", text: "münchen.acme-widgets.dev", domains: d, hide: []string{"mü"}, gap: testkit.Leak, note: "the name is cut at the first non-ASCII letter"},

		// Email addresses and userinfo.
		{name: "email at the apex", text: "alice@acme-widgets.dev", domains: d, want: []string{"email=alice@acme-widgets.dev"}, note: "the email wins and nothing is left over"},
		{name: "email at a subdomain", text: "alice@mail.acme-widgets.dev", domains: d, want: []string{"email=alice@mail.acme-widgets.dev"}},
		{name: "email in angle brackets", text: "Alice <alice@acme-widgets.dev>", domains: d, want: []string{"email=alice@acme-widgets.dev"}},
		{name: "mailto", text: "mailto:alice@acme-widgets.dev", domains: d, want: []string{"email=alice@acme-widgets.dev"}, keep: []string{"mailto:<email>"}},
		{name: "email at a declared documentation domain", text: "alice@corp.example", domains: []string{"corp.example"}, hide: []string{"alice", "corp.example"}, gap: testkit.Leak,
			note: "the email rule exempts .example even when the user declared the domain: output alice@<hostname>"},
		{name: "URL with user and password", text: "https://alice:" + pw + "@git.acme-widgets.dev/repo.git", domains: d,
			want: []string{"password=" + pw, "hostname=git.acme-widgets.dev"}, keep: []string{"https://alice:<password>@<hostname>/repo.git"}},
		{name: "URL with user", text: "https://alice@git.acme-widgets.dev/repo.git", domains: d, want: []string{"hostname=git.acme-widgets.dev"}, keep: []string{"https://alice@<hostname>/repo.git"}},
		{name: "git SSH remote", text: "git@git.acme-widgets.dev:team/repo.git", domains: d, want: []string{"hostname=git.acme-widgets.dev"}, keep: []string{"git@<hostname>:team/repo.git"}},
		{name: "ssh user at host", text: "ssh alice@host.acme-widgets.dev", domains: d, want: []string{"hostname=host.acme-widgets.dev"}, keep: []string{"ssh alice@<hostname>"}},
	})
}

// The target of an ssh command is a login, not an email address: when its
// host is an internal or declared name, the host alone is hidden, as a
// host, and the user stays. Anywhere else, and before any other host, the
// address is an email address as before.
func TestBehaviorHostSSHTarget(t *testing.T) {
	host := "bastion.acme.internal"
	mail := "ops@" + host
	target := []string{"hostname=" + host}
	email := []string{"email=" + mail}
	ipRun(t, []ipCase{
		{name: "target", text: "ssh " + mail, want: target, keep: []string{"ssh ops@<hostname>"}},
		{name: "target with options and a command", text: "ssh -i ~/.ssh/id_ed25519 -p 2222 " + mail + " uptime", want: target, keep: []string{"-p 2222 ops@<hostname> uptime"}},
		{name: "target with joined options", text: "ssh -p2222 -oStrictHostKeyChecking=no " + mail, want: target, keep: []string{"ops@<hostname>"}},
		{name: "jump host", text: "ssh -J " + mail + " app01", want: target, keep: []string{"ssh -J ops@<hostname> app01"}},
		{name: "target after a pipe", text: "tar c . | ssh " + mail + " tar x", want: target, keep: []string{"| ssh ops@<hostname> tar x"}},
		{name: "target in a command substitution", text: "echo $(ssh " + mail + " hostname)", want: target, keep: []string{"$(ssh ops@<hostname> hostname)"}},

		// The nearest addresses stay email addresses.
		{name: "address in prose", text: "ask " + mail + " for access", want: email},
		{name: "address alone", text: mail, want: email},
		{name: "prose that names ssh", text: "ssh keys go to " + mail, want: email},
		{name: "argument after the target", text: "ssh app01 mail " + mail, want: email},
		{name: "ssh on the line before", text: "ssh\n" + mail, want: email},
		{name: "word ending in ssh", text: "openssh " + mail, want: email},
		{name: "option value holding the address", text: "ssh -oUser=" + mail + " app01", want: email},
		{name: "target on a public host", text: "ssh ops@build.acme-tools.io", want: []string{"email=ops@build.acme-tools.io"}},
		{name: "target under an internal name that goes on", text: "ssh ops@db.internal.acme-tools.io", want: []string{"email=ops@db.internal.acme-tools.io"}},
	})
}

func TestBehaviorHostDeclaredConfig(t *testing.T) {
	sub := "api." + hostDeclared
	ipRun(t, []ipCase{
		{name: "leading dot", text: sub, domains: []string{"." + hostDeclared}, want: []string{"hostname=" + sub}},
		{name: "leading dot still covers the apex", text: hostDeclared, domains: []string{"." + hostDeclared}, want: []string{"hostname=" + hostDeclared}},
		{name: "trailing dot", text: sub, domains: []string{hostDeclared + "."}, want: []string{"hostname=" + sub}},
		{name: "upper case", text: sub, domains: []string{strings.ToUpper(hostDeclared)}, want: []string{"hostname=" + sub}},
		{name: "spaces around", text: sub, domains: []string{"  " + hostDeclared + " "}, want: []string{"hostname=" + sub}},
		{name: "empty entry matches nothing", text: "hello " + sub + " world", domains: []string{""}, want: ipNone},
		{name: "blank and dot entries match nothing", text: "hello " + sub + " world. a.b", domains: []string{" ", ".", ".."}, want: ipNone},
		{name: "empty entry next to a real one", text: "hello " + sub, domains: []string{"", hostDeclared}, want: []string{"hostname=" + sub}},
		// Entries that silently protect nothing.
		{name: "wildcard entry", text: sub, domains: []string{"*." + hostDeclared}, hide: []string{hostDeclared}, gap: testkit.Leak,
			note: "catchable: *.domain is the usual way to write it; strip it or refuse to start"},
		{name: "URL entry", text: sub, domains: []string{"https://" + hostDeclared}, hide: []string{hostDeclared}, gap: testkit.Leak, note: "catchable: strip the scheme or refuse to start"},
		{name: "entry with a slash", text: sub, domains: []string{hostDeclared + "/"}, hide: []string{hostDeclared}, gap: testkit.Leak, note: "catchable"},
		{name: "punycode entry, Unicode text", text: "api.münchen.example", domains: []string{"xn--mnchen-3ya.example"}, hide: []string{"münchen"}, gap: testkit.Leak,
			note: "debatable: both spellings are one domain; needs IDNA mapping"},
		{name: "Unicode entry, punycode text", text: "api.xn--mnchen-3ya.example", domains: []string{"münchen.example"}, hide: []string{"xn--mnchen-3ya"}, gap: testkit.Leak, note: "debatable"},
		{name: "Unicode entry, Unicode text", text: "api.münchen.example", domains: []string{"münchen.example"}, want: []string{"hostname=api.münchen.example"}},

		// Overlapping entries.
		{name: "parent and child declared, name under the child", text: "db.eu." + hostDeclared, domains: []string{hostDeclared, "eu." + hostDeclared}, want: []string{"hostname=db.eu." + hostDeclared}},
		{name: "parent and child declared, child itself", text: "eu." + hostDeclared, domains: []string{"eu." + hostDeclared, hostDeclared}, want: []string{"hostname=eu." + hostDeclared}},
		{name: "parent and child declared, sibling", text: "us." + hostDeclared, domains: []string{hostDeclared, "eu." + hostDeclared}, want: []string{"hostname=us." + hostDeclared}},
		{name: "only the child declared, name under it", text: "db.eu." + hostDeclared, domains: []string{"eu." + hostDeclared}, want: []string{"hostname=db.eu." + hostDeclared}},
		{name: "only the child declared, parent", text: hostDeclared, domains: []string{"eu." + hostDeclared}, want: ipNone},
		{name: "only the child declared, sibling", text: "us." + hostDeclared, domains: []string{"eu." + hostDeclared}, want: ipNone},
		{name: "only the child declared, label ending alike", text: "neu." + hostDeclared, domains: []string{"eu." + hostDeclared}, want: ipNone},
	})
}

// TestBehaviorHostDotless covers names without a dot. No rule sees them:
// the internal-hostname rule needs a suffix, and a known value is matched
// only as a whole. Notes say whether a detector could ever know:
// "accepted" (a bare word; only the user can tell) or "catchable" (the
// position says it is a host).
func TestBehaviorHostDotless(t *testing.T) {
	pw := testkit.Entropy(12, 42)
	ipRun(t, []ipCase{
		// Not sensitive.
		{name: "localhost URL", text: "http://localhost:3000", want: ipNone},
		{name: "localhost in a hosts file", text: "127.0.0.1 localhost", want: ipNone},

		// URL host position.
		{name: "http URL host", text: "http://intranet/wiki", hide: []string{"intranet"}, keep: []string{"/wiki"}, gap: testkit.Leak, note: "catchable: URL host"},
		{name: "https URL host with port", text: "https://jenkins:8443/job/x", hide: []string{"jenkins"}, gap: testkit.Leak, note: "catchable: URL host"},
		{name: "database URL host", text: "postgres://app:" + pw + "@pgmaster/app", hide: []string{pw, "pgmaster"}, gap: testkit.Leak, note: "catchable: URL host; the password next to it is found"},
		{name: "database URL host with user", text: "postgres://app@pgmaster:5432/app", hide: []string{"pgmaster"}, gap: testkit.Leak, note: "catchable: URL host"},
		{name: "JDBC URL host", text: "jdbc:postgresql://pgmaster:5432/app", hide: []string{"pgmaster"}, gap: testkit.Leak, note: "catchable: URL host"},
		{name: "replica set hosts", text: "mongodb://mongo-a:27017,mongo-b:27017/app", hide: []string{"mongo-a", "mongo-b"}, gap: testkit.Leak, note: "catchable: URL host list"},
		{name: "redis URL in an env line", text: "REDIS_URL=redis://redis-master:6379/0", hide: []string{"redis-master"}, gap: testkit.Leak, note: "catchable: URL host"},
		{name: "smb URL host", text: "smb://FILESRV01/share", hide: []string{"FILESRV01"}, gap: testkit.Leak, note: "catchable: URL host"},
		{name: "proxy URL host", text: "proxy=http://squid:3128", hide: []string{"squid"}, gap: testkit.Leak, note: "catchable: URL host"},
		{name: "cluster short name in a URL", text: "http://my-svc.my-namespace:8080/health", hide: []string{"my-svc.my-namespace"}, gap: testkit.Leak, note: "catchable: URL host"},

		// user@host.
		{name: "ssh user at host", text: "ssh deploy@bastion", hide: []string{"bastion"}, gap: testkit.Leak, note: "catchable: user@host after ssh"},
		{name: "ssh with options", text: "ssh -i key.pem deploy@bastion-01 uptime", hide: []string{"bastion-01"}, gap: testkit.Leak, note: "catchable"},
		{name: "scp target", text: "scp file deploy@bastion:/tmp/", hide: []string{"bastion"}, gap: testkit.Leak, note: "catchable: user@host:path"},
		{name: "git remote", text: "git clone git@gitserver:team/repo.git", hide: []string{"gitserver"}, gap: testkit.Leak, note: "catchable: user@host:path"},
		{name: "shell prompt", text: "alice@web-03:~$ ls", hide: []string{"web-03"}, gap: testkit.Leak, note: "catchable: the prompt shape user@host:path$"},
		{name: "bracketed shell prompt", text: "[alice@web-03 ~]$ ls", hide: []string{"web-03"}, gap: testkit.Leak, note: "catchable"},
		{name: "root prompt", text: "root@prod-db-01:/var/lib# ", hide: []string{"prod-db-01"}, gap: testkit.Leak, note: "catchable"},

		// Lines whose format gives the host its place.
		{name: "hosts file alias before the full name", text: "10.0.0.5 db01 db01.corp", hide: []string{"db01"}, gap: testkit.Leak, note: "catchable: every word after a leading address is a name"},
		{name: "hosts file alias after the full name", text: "10.0.0.5\tdb01.corp db01", hide: []string{"db01"}, gap: testkit.Leak, note: "catchable"},
		{name: "hosts file single name", text: "192.168.1.20  buildbox", hide: []string{"buildbox"}, gap: testkit.Leak, note: "catchable"},
		{name: "ssh config alias", text: "Host bastion\n  HostName 10.0.0.9\n  User deploy", hide: []string{"bastion"}, keep: []string{"User deploy"}, gap: testkit.Leak,
			note: "catchable: the Host keyword; debatable, an alias is not always a real name"},
		{name: "ssh config jump host", text: "Host prod\n  HostName 10.0.0.9\n  ProxyJump jumpbox", hide: []string{"jumpbox"}, gap: testkit.Leak, note: "catchable: the ProxyJump keyword"},
		{name: "HTTP Host header", text: "Host: jenkins:8443", hide: []string{"jenkins"}, gap: testkit.Leak, note: "catchable: the header name"},
		{name: "UNC path", text: `\\FILESRV01\share\finance\q3.xlsx`, hide: []string{"FILESRV01"}, gap: testkit.Leak, note: "catchable: the UNC shape"},
		{name: "net use", text: `net use Z: \\FILESRV01\share`, hide: []string{"FILESRV01"}, gap: testkit.Leak, note: "catchable"},
		{name: "ping reply with address", text: "Connected to prod-db-01 (10.0.0.5) port 5432", hide: []string{"prod-db-01"}, gap: testkit.Leak, note: "catchable: a name right before its address in brackets"},

		// Keys that say "host" (like D-59 does for passwords).
		{name: "HOSTNAME env line", text: "HOSTNAME=prod-db-01", hide: []string{"prod-db-01"}, gap: testkit.Leak, note: "catchable: the key"},
		{name: "HOSTNAME env line, secret-heavy source", text: "HOSTNAME=prod-db-01", profile: ProfileSecretHeavy, hide: []string{"prod-db-01"}, gap: testkit.Leak,
			note: "catchable; today HOSTNAME is even on the list of harmless env names"},
		{name: "PGHOST env line", text: "PGHOST=pgmaster", hide: []string{"pgmaster"}, gap: testkit.Leak, note: "catchable: the key"},
		{name: "DB_HOST env line", text: "DB_HOST=pgmaster", hide: []string{"pgmaster"}, gap: testkit.Leak, note: "catchable: the key"},
		{name: "YAML host key", text: "host: pgmaster", hide: []string{"pgmaster"}, gap: testkit.Leak, note: "catchable: the key"},
		{name: "JSON host key", text: `{"host": "pgmaster", "port": 5432}`, hide: []string{"pgmaster"}, gap: testkit.Leak, note: "catchable: the key"},
		{name: "connection string server", text: "Server=sqlprod01;Database=app;", hide: []string{"sqlprod01"}, gap: testkit.Leak, note: "catchable: the key"},
		{name: "no_proxy list", text: "NO_PROXY=localhost,intranet", hide: []string{"intranet"}, keep: []string{"localhost"}, gap: testkit.Leak, note: "catchable: the key"},

		// Bare words: no detector can know these without being told.
		{name: "ping a short name", text: "ping db", hide: []string{"db"}, gap: testkit.Leak, note: "accepted: a common word"},
		{name: "ssh without user", text: "ssh prod-db-01", hide: []string{"prod-db-01"}, gap: testkit.Leak, note: "accepted; catchable only by parsing commands"},
		{name: "curl without scheme", text: "curl gitlab/api", hide: []string{"gitlab"}, gap: testkit.Leak, note: "accepted: reads like a relative path"},
		{name: "name and port", text: "redis-master:6379", hide: []string{"redis-master"}, gap: testkit.Leak, note: "accepted: word:number is also key:value"},
		{name: "nc target", text: "nc -zv vault 8200", hide: []string{"vault"}, gap: testkit.Leak, note: "accepted"},
		{name: "compose depends_on", text: "depends_on:\n  - postgres-primary\n  - redis-cache", hide: []string{"postgres-primary"}, gap: testkit.Leak, note: "accepted: service names are ordinary YAML words"},
		{name: "compose container name", text: "container_name: billing-db", hide: []string{"billing-db"}, gap: testkit.Leak, note: "accepted"},
		{name: "cluster service short name", text: "kubectl get svc my-svc", hide: []string{"my-svc"}, gap: testkit.Leak, note: "accepted"},
		{name: "cluster service with namespace", text: "nslookup my-svc.my-namespace", hide: []string{"my-svc.my-namespace"}, gap: testkit.Leak, note: "accepted: reads like any dotted identifier"},
		{name: "kubectl get nodes", text: "NAME STATUS ROLES AGE VERSION\nworker-node-7 Ready <none> 5d v1.29.1", hide: []string{"worker-node-7"}, gap: testkit.Leak,
			note: "accepted in text; catchable with provenance (the command that printed it)"},
		{name: "hostname command output", text: "$ hostname\nprod-db-01", hide: []string{"prod-db-01"}, gap: testkit.Leak, note: "accepted in text; catchable with provenance"},

		// Being told closes the door: a declared "domain" may have no dot.
		{name: "declared dotless name in a URL", text: "postgres://app@pgmaster:5432/app", domains: []string{"pgmaster"}, want: []string{"hostname=pgmaster"}, keep: []string{"app@<hostname>:5432"}},
		{name: "declared dotless name after ssh", text: "ssh deploy@pgmaster", domains: []string{"pgmaster"}, want: []string{"hostname=pgmaster"}},
		{name: "declared dotless name inside a longer word", text: "pgmasters my-pgmaster-2", domains: []string{"pgmaster"}, want: ipNone},
		{name: "declared intranet as URL host", text: "http://intranet/wiki", domains: []string{"intranet"}, want: []string{"hostname=intranet"}},
		{name: "declared short word", text: "ping db", domains: []string{"db"}, want: []string{"hostname=db"}},
		{name: "declared short word as a Go variable", text: "db.Query(x)", domains: []string{"db"}, want: ipNone},
		{name: "declared short word hits file names", text: "sqlite3 app.db", domains: []string{"db"}, want: ipNone, gap: testkit.FalsePositive,
			note: "debatable: app.db is 'a name under db'; the price of declaring a short word"},
	})
}

func TestBehaviorHostKnownValues(t *testing.T) {
	// A redacted name becomes a known value (D-79). That finds the whole
	// name again anywhere, but not its first label alone.
	ipSeq(t, "full name seen first", nil, []ipCase{
		{name: "first sight", text: "db01.corp", want: []string{"hostname=db01.corp"}},
		{name: "upper case later", text: "DB01.CORP", want: []string{"hostname=DB01.CORP"}},
		{name: "glued to text later", text: "xdb01.corpx", want: []string{"hostname=db01.corp"}, keep: []string{"x<hostname>x"}},
		{name: "short name later", text: "ping db01", hide: []string{"db01"}, gap: testkit.Leak,
			note: "catchable: the first label of a known internal name, as a whole word"},
		{name: "short name in a sentence", text: "db01 is down", hide: []string{"db01"}, gap: testkit.Leak, note: "catchable"},
	})
	ipSeq(t, "long short name", nil, []ipCase{
		{name: "first sight", text: "prod-db-01.internal", want: []string{"hostname=prod-db-01.internal"}},
		{name: "short name later", text: "ssh prod-db-01", hide: []string{"prod-db-01"}, gap: testkit.Leak, note: "catchable: distinctive enough to match as a word"},
	})
	// For a declared domain the known value closes the gaps of the rule's
	// file-name guard, but only after the name was seen in a clean position.
	ipSeq(t, "declared name seen first", []string{hostDeclared}, []ipCase{
		{name: "first sight", text: hostDeclared, want: []string{"hostname=" + hostDeclared}},
		{name: "in the middle of another name", text: hostDeclared + ".evil.org", want: []string{"hostname=" + hostDeclared}, keep: []string{"<hostname>.evil.org"}},
		{name: "in a file name", text: "sites/" + hostDeclared + ".conf", want: []string{"hostname=" + hostDeclared}},
		{name: "after a wildcard", text: "*." + hostDeclared, want: []string{"hostname=" + hostDeclared}},
		{name: "subdomain in a file name", text: "sites/api." + hostDeclared + ".conf", hide: []string{"api."}, gap: testkit.Leak,
			note: "only the known apex is hidden; the label under it stays"},
		{name: "organisation word alone", text: "acme-widgets", want: ipNone, note: "accepted"},
	})
}
