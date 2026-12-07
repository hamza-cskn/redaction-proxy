"""redis-py: connect, write, read. RPROTO=3 logs in with HELLO, not AUTH."""
import os, sys
import redis

try:
    r = redis.Redis.from_url(os.environ['RURL'], protocol=int(os.environ.get('RPROTO', '2')), socket_timeout=20, socket_connect_timeout=20)
    r.set('live:redispy', 'from redis-py')
    print('REDISPY OK value=%r count=%d' % (r.get('live:redispy').decode(), r.incr('live:count')))
except Exception as e:
    print('REDISPY ERR %s' % ' '.join(str(e).split()))
    sys.exit(1)
