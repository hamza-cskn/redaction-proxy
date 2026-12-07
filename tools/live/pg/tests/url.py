"""Prints a database URL the way an application would build it from the
project's files: "tls" from DATABASE_URL in .env, "plain" and "md5" from the
semicolon connection strings in appsettings.json. "cross" is the first one's
password toward the second one's host; "closed" is the plain one toward the
name the policy does not let go uninspected. A second argument is appended
as the URL's query."""
import json, re, sys
from urllib.parse import urlsplit


def env(name):
    for line in open('/workspace/.env'):
        k, _, v = line.strip().partition('=')
        if k == name:
            return v
    sys.exit('no %s in .env' % name)


def conn(name):
    s = json.load(open('/workspace/appsettings.json'))['ConnectionStrings'][name]
    kv = dict(p.split('=', 1) for p in s.split(';') if p)
    return 'postgres://%s:%s@%s:%s/%s' % (kv['Username'], kv['Password'], kv['Host'], kv['Port'], kv['Database'])


which = sys.argv[1]
if which == 'tls':
    url = env('DATABASE_URL')
elif which == 'plain':
    url = conn('Plain')
elif which == 'md5':
    url = conn('Legacy')
elif which == 'cross':
    a, b = urlsplit(env('DATABASE_URL')), urlsplit(conn('Plain'))
    url = 'postgres://%s:%s@%s/%s' % (a.username, a.password, b.netloc.rpartition('@')[2], b.path[1:])
elif which == 'closed':
    url = re.sub(r'@[^:/]+', '@' + env('CLOSED_HOST'), conn('Plain'))
if len(sys.argv) > 2:
    url += '?' + sys.argv[2]
print(url)
