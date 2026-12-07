"""Prints a database URL the way an application would build it from the
project's files: "app", "legacy" and "maria" from the URLs in .env, "plain"
and "plainlegacy" from the semicolon connection strings in appsettings.json.
"cross" is the first one's user and password toward the MariaDB server;
"closed" is the plain one toward the name the policy does not let go
uninspected. A second argument is appended as the URL's query: tls has the
client ask for TLS and verify the certificate, compress for compression.
With "cli" in its place, the arguments of the mysql command-line client are
printed instead."""
import json, re, sys
from urllib.parse import urlsplit


def env(name):
    for line in open('/workspace/.env'):
        k, _, v = line.strip().partition('=')
        if k == name:
            return re.sub(r'^[a-z+]+://', 'mysql://', v)
    sys.exit('no %s in .env' % name)


def conn(name):
    s = json.load(open('/workspace/appsettings.json'))['ConnectionStrings'][name]
    kv = dict(p.split('=', 1) for p in s.split(';') if p)
    return 'mysql://%s:%s@%s:%s/%s' % (kv['Uid'], kv['Pwd'], kv['Server'], kv['Port'], kv['Database'])


which = sys.argv[1]
if which in ('app', 'legacy', 'maria'):
    url = env({'app': 'DATABASE_URL', 'legacy': 'LEGACY_URL', 'maria': 'MARIADB_URL'}[which])
elif which in ('plain', 'plainlegacy'):
    url = conn({'plain': 'Plain', 'plainlegacy': 'PlainLegacy'}[which])
elif which == 'cross':
    a, b = urlsplit(env('DATABASE_URL')), urlsplit(env('MARIADB_URL'))
    url = 'mysql://%s:%s@%s/%s' % (a.username, a.password, b.netloc.rpartition('@')[2], b.path[1:])
elif which == 'closed':
    url = re.sub(r'@[^:/]+', '@' + env('CLOSED_HOST'), conn('PlainLegacy'))
if sys.argv[2:] == ['cli']:
    u = urlsplit(url)
    print('-h %s -P %d -u %s -p%s %s' % (u.hostname, u.port, u.username, u.password, u.path[1:]))
    sys.exit()
if len(sys.argv) > 2 and sys.argv[2]:
    url += '?' + sys.argv[2]
print(url)
