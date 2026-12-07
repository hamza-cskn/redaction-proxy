"""An application's own Redis connection behind the proxy: redis-py,
node-redis, ioredis, go-redis and redis-cli in the sandbox, with a marker for
the password, against the official redis image: one server in clear with a
password and an ACL user, one that speaks TLS only."""
import json, os, re, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
from live import Live, rnd, run, write

HERE = os.path.dirname(os.path.abspath(__file__))
# The Debian variant: its redis-cli is copied into the sandbox, which is Debian too.
REDIS_IMAGE = os.environ.get('REDIS_IMAGE', 'redis:8-bookworm')
PLAIN, TLS, CLOSED = 'redisplain.test', 'redistls.test', 'redisclosed.test'

t = Live('redis', 7412)
try:
    S = {'plain': rnd(28), 'acl': rnd(28), 'tls': rnd(28)}  # throwaway passwords
    t.build_proxy()
    t.build_sandbox(HERE, '--build-arg', 'REDIS_CLI_IMAGE=' + REDIS_IMAGE)
    certs = t.certs([TLS])
    write(t.ws + '/.env', 'REDIS_URL=redis://:%s@%s:6379/0\nACL_URL=redis://app:%s@%s:6379/0\nQUEUE_URL=rediss://default:%s@%s:6379/0\nCLOSED_HOST=%s\n'
          % (S['plain'], PLAIN, S['acl'], PLAIN, S['tls'], TLS, CLOSED))

    def redis(aliases, *conf):
        # Compose reads "$$" as one dollar sign.
        return {'image': REDIS_IMAGE, 'networks': {'default': {'aliases': aliases}},
                'command': ['sh', '-c', 'printf "%s\\n" "$$@" > /tmp/redis.conf && exec redis-server /tmp/redis.conf', 'sh'] + list(conf)}
    extra = {'services': {
        'redisplain': redis([PLAIN, CLOSED], 'requirepass ' + S['plain'], 'user app on >%s ~* &* +@all' % S['acl']),
        'redistls': dict(redis([TLS], 'requirepass ' + S['tls'], 'port 0', 'tls-port 6379', 'tls-cert-file /certs/leaf.pem', 'tls-key-file /certs/leaf.key',
                               'tls-ca-cert-file /certs/ca.pem', 'tls-auth-clients no'), volumes=[certs + ':/certs:ro'])}}
    hosts = [PLAIN, TLS]
    t.up({'allow': [h + ':6379' for h in hosts + [CLOSED]], 'uninspected': hosts}, extra, upstream_ca=certs + '/ca.pem')

    def server(service, *cmd):
        """redis-cli in a server's own container, with that server's password."""
        tls = ['--tls', '--insecure'] if service == 'redistls' else []
        return run('docker', 'exec', t.container(service), 'redis-cli', '--no-auth-warning', '-a', S['tls' if tls else 'plain'], *tls, *cmd, check=False).stdout
    for s in ('redisplain', 'redistls'):
        end = time.time() + 60
        while 'PONG' not in server(s, 'ping'):
            if time.time() > end:
                sys.exit('%s did not come up:\n%s' % (s, t.logs(s)[-2000:]))
            time.sleep(1)
    refused_logins = lambda: int(re.search(r'acl_access_denied_auth:(\d+)', server('redisplain', 'info', 'stats')).group(1))

    seen = []  # everything the sandbox printed

    def sb(cmd):
        out = t.sb(cmd)[1]
        seen.append(out)
        return out

    def client(cmd, which, env=''):
        """Runs a client in the sandbox with the URL the project's .env gives it."""
        return sb("cd /opt/redistest && export RURL=$(python3 url.py %s) %s && { %s; } 2>&1" % (which, env, cmd))

    clients = (('redis-py', 'python3 check_redispy.py', 'REDISPY'), ('redis-py with RESP3', 'RPROTO=3 python3 check_redispy.py', 'REDISPY'),
               ('node-redis', 'node check_noderedis.js', 'NODEREDIS'), ('ioredis', 'node check_ioredis.js', 'IOREDIS'), ('go-redis', 'goredischeck', 'GOREDIS'))

    view = sb('cat /workspace/.env; env')
    t.check('the sandbox sees markers for the three passwords and no password', view.count(':__redacted_') == 3 and not any(v in view for v in S.values()), view)

    # 53, 56, 111. The application's own connection: connect, write, read; the default user and an
    # ACL user in clear, and TLS that the proxy verifies toward the server.
    for which, what in (('plain', 'a password, no TLS'), ('acl', 'an ACL user'), ('tls', 'rediss://')):
        for name, cmd, tag in clients:
            out = client(cmd, which)
            t.check('%s connects, writes and reads (%s)' % (name, what), tag + ' OK value=' in out and 'from ' in out, out)
    wrote = server('redisplain', 'get', 'live:redispy') + server('redistls', 'get', 'live:goredis')
    t.check('the servers hold what the clients wrote', 'from redis-py' in wrote and 'from go-redis' in wrote, wrote)
    log = t.logs('proxy')
    t.check('the proxy logged the logins by marker ID: AUTH and HELLO, in clear and over verified TLS',
            all(w in log for w in ('"tls_verified":true', '"tls_verified":false', '"method":"auth"', '"method":"hello"', '"marker_id"')), log[-1500:])

    # 53. redis-cli itself, with the marker where the password goes.
    out = sb("redis-cli --no-auth-warning -h %s -a $(python3 /opt/redistest/url.py plain | sed 's/.*:\\(__[a-z0-9_]*__\\)@.*/\\1/') ping 2>&1" % PLAIN)
    t.check('redis-cli -h host -a <marker> ping', out.strip() == 'PONG', out)
    out = sb('redis-cli --no-auth-warning -u $(python3 /opt/redistest/url.py tls) --tls --cacert $SSL_CERT_FILE ping 2>&1')
    t.check('redis-cli over TLS, verifying the proxy with the sandbox trust store', out.strip() == 'PONG', out)

    # A marker toward another server than the one its file names waits for the user.
    before = refused_logins()
    for name, cmd, tag in clients:
        out = client(cmd, 'cross')
        t.check('%s: the TLS server\'s marker toward the plain server is refused with the reason' % name, tag + ' ERR' in out and 'waits for approval' in out, out)
    t.check('  and the plain server saw no login attempt', refused_logins() == before, server('redisplain', 'info', 'stats'))
    t.check('  the approval is queued for that host', t.approve(PLAIN) == 1, json.dumps(t.pending()))
    out = client(clients[0][1], 'cross')
    t.check('  once approved the proxy logs in with it, and the server refuses the wrong password itself', 'WRONGPASS' in out or 'invalid username-password' in out, out)
    t.check('  which the server counted', refused_logins() == before + 1, server('redisplain', 'info', 'stats'))

    # What the proxy refuses, said in the client's own protocol.
    out = client(clients[0][1], 'closed')
    t.check('a host the policy does not list under "uninspected" is refused with the reason', 'REDISPY ERR' in out and 'uninspected' in out, out)
    out = client(clients[0][1], 'own')
    t.check('a password of the sandbox\'s own goes as it is: the server refuses it itself', 'WRONGPASS' in out or 'invalid username-password' in out, out)

    everything = '\n'.join(seen) + sb('cat /workspace/.env; env')
    t.check('no password in anything the sandbox printed, holds in its files or its environment', not any(v in everything for v in S.values()))
    log = t.logs('proxy')
    t.check('no password and no host name in the proxy log', not any(v in log for v in list(S.values()) + hosts + [CLOSED]), '\n'.join(l for l in log.splitlines() if '.test' in l)[:1500])

    # The server gives its password to who asks, and the agent can ask: the reply does not reach the sandbox.
    out = client('python3 config.py', 'plain')
    t.check('CONFIG GET requirepass: the connection closes on the reply', 'CONFIG PING OK' in out and 'CONFIG ERR' in out and 'CONFIG GOT' not in out, out)
    t.check('  and the password is not in what the sandbox got', not any(v in out for v in S.values()), out)
    log = t.logs('proxy')
    t.check('  with an alarm that names the marker and no value', 'came back in the server' in log and not any(v in log for v in S.values()), log[-1500:])
    sys.exit(t.finish())
finally:
    t.down()
