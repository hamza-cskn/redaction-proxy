"""Prints a Redis URL the way an application would take it from the
project's .env: "plain" is REDIS_URL (the default user, no TLS), "acl"
ACL_URL (a user of its own on the same server), "tls" QUEUE_URL
(rediss://). "cross" is the TLS server's password toward the plain one's
host; "closed" is the plain one toward the name the policy does not let go
uninspected; "own" is a password of the sandbox's own making."""
import re, sys


def env(name):
    for line in open('/workspace/.env'):
        k, _, v = line.strip().partition('=')
        if k == name:
            return v
    sys.exit('no %s in .env' % name)


password = lambda url: re.search(r'://[^:]*:([^@]*)@', url).group(1)
which = sys.argv[1]
plain = env('REDIS_URL')
if which == 'plain':
    url = plain
elif which == 'acl':
    url = env('ACL_URL')
elif which == 'tls':
    url = env('QUEUE_URL')
elif which == 'cross':
    url = plain.replace(password(plain), password(env('QUEUE_URL')))
elif which == 'closed':
    url = re.sub(r'@[^:/]+', '@' + env('CLOSED_HOST'), plain)
elif which == 'own':
    url = plain.replace(password(plain), 'not-the-password')
print(url)
