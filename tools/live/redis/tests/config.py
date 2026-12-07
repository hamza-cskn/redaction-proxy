"""Asks the server for its password, as an agent could: CONFIG GET requirepass."""
import os
import redis

try:
    r = redis.Redis.from_url(os.environ['RURL'], socket_timeout=20, socket_connect_timeout=20)
    r.ping()
    print('CONFIG PING OK')
    print('CONFIG GOT %r' % r.config_get('requirepass'))
except Exception as e:
    print('CONFIG ERR %s %s' % (type(e).__name__, ' '.join(str(e).split())))
