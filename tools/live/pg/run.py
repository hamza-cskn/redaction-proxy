"""An application's own Postgres connection behind the proxy: psycopg,
node-postgres, pgx and Alembic in the sandbox, with a marker for the
password, against the official postgres image: one server with TLS, one
without, one that asks for an MD5 hash."""
import json, os, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
from live import Live, rnd, run, write

HERE = os.path.dirname(os.path.abspath(__file__))
PG_IMAGE = os.environ.get('PG_IMAGE', 'postgres:18-alpine')
TLS, PLAIN, MD5, CLOSED = 'pgtls.test', 'pgplain.test', 'pgmd5.test', 'pgclosed.test'
DOCKER_HOST = 'host.docker.internal'

t = Live('pg', 7411)
try:
    S = {'tls': rnd(28), 'plain': rnd(28), 'md5': rnd(28)}  # throwaway passwords, one per server
    t.build_proxy()
    t.build_sandbox(HERE)
    certs = t.certs([TLS])
    write(t.ws + '/.env', 'DATABASE_URL=postgres://app:%s@%s:5432/app\nCLOSED_HOST=%s\n' % (S['tls'], TLS, CLOSED))
    conn = lambda host, pw: 'Host=%s;Port=5432;Username=app;Password=%s;Database=app' % (host, pw)
    write(t.ws + '/appsettings.json', json.dumps({'ConnectionStrings': {'Plain': conn(PLAIN, S['plain']), 'Legacy': conn(MD5, S['md5'])}}, indent=2) + '\n')

    def pg(password, aliases, command=None, **env):
        s = {'image': PG_IMAGE, 'environment': dict(env, POSTGRES_USER='app', POSTGRES_DB='app', POSTGRES_PASSWORD=password),
             'networks': {'default': {'aliases': aliases}}}
        if command:
            s['command'] = command
        return s
    # The key must be the server user's own: copied, as the image's entrypoint starts as root.
    with_tls = ['sh', '-c', 'mkdir /etc/rplive && cp /certs/leaf.pem /certs/leaf.key /etc/rplive/ && chown postgres /etc/rplive/* && chmod 600 /etc/rplive/leaf.key && '
                'exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/etc/rplive/leaf.pem -c ssl_key_file=/etc/rplive/leaf.key']
    extra = {'services': {
        'pgtls': dict(pg(S['tls'], [TLS], with_tls), volumes=[certs + ':/certs:ro']),
        # Published on the host's loopback too, for the connection through host.docker.internal below.
        'pgplain': dict(pg(S['plain'], [PLAIN, CLOSED]), ports=['127.0.0.1::5432']),
        'pgmd5': pg(S['md5'], [MD5], POSTGRES_HOST_AUTH_METHOD='md5', POSTGRES_INITDB_ARGS='--auth-host=md5')}}
    hosts = [TLS, PLAIN, MD5]
    t.up({'allow': [h + ':5432' for h in hosts + [CLOSED]] + [DOCKER_HOST + ':*'], 'uninspected': hosts + [DOCKER_HOST]}, extra, upstream_ca=certs + '/ca.pem')
    for s in ('pgtls', 'pgplain', 'pgmd5'):
        end = time.time() + 90
        while run('docker', 'exec', t.container(s), 'pg_isready', '-q', '-h', '127.0.0.1', '-U', 'app', '-d', 'app', check=False).returncode:
            if time.time() > end:
                sys.exit('%s did not come up:\n%s' % (s, t.logs(s)[-2000:]))
            time.sleep(1)

    seen = []  # everything the sandbox printed

    def sb(cmd):
        out = t.sb(cmd)[1]
        seen.append(out)
        return out

    def client(cmd, which, query=''):
        """Runs a client in the sandbox with the URL the project's files give it."""
        return sb("cd /opt/pgtest && export PGURL=$(python3 url.py %s '%s') && { %s; } 2>&1" % (which, query, cmd))

    psycopg, nodepg, pgx = 'python3 check_psycopg.py', 'node check_pg.js', 'pgxcheck'

    view = sb('cat /workspace/.env /workspace/appsettings.json; env')
    t.check('the sandbox sees markers for the three passwords and no password', view.count('Password=__redacted_') == 2 and 'app:__redacted_' in view and not any(v in view for v in S.values()), view)

    # 54, 111. The application's own connection: connect, write, read, with TLS upstream and without.
    for which, tls in (('tls', 'True'), ('plain', 'False')):
        for name, cmd, ok in (('psycopg', psycopg, 'PSYCOPG OK rows=1'), ('node-postgres', nodepg, 'NODEPG OK rows=1'), ('pgx', pgx, 'PGX OK rows=1')):
            out = client(cmd, which)
            t.check('%s connects, writes and reads (%s server)' % (name, which), ok in out and 'from ' in out, out)
            t.check('  the proxy reached the server %s TLS' % ('over' if tls == 'True' else 'without'), ('server_tls=' + tls).lower() in out.lower(), out)
    log = t.logs('proxy')
    t.check('the proxy logged the logins by marker ID, over verified TLS and without', all(w in log for w in ('"tls_verified":true', '"tls_verified":false', '"method":"scram-sha-256"', '"marker_id"')), log[-1500:])

    # How the client reaches the proxy is its own choice: in clear, or verifying the proxy's certificate.
    out = client(psycopg, 'tls', 'sslmode=disable')
    t.check('psycopg with sslmode=disable', 'PSYCOPG OK rows=2' in out and 'client_tls=False' in out and 'server_tls=True' in out, out)
    out = client(psycopg, 'tls', 'sslmode=verify-full&sslrootcert=system')
    t.check('psycopg with sslmode=verify-full against the sandbox trust store', 'PSYCOPG OK rows=3' in out and 'client_tls=True' in out, out)
    out = client(nodepg, 'tls', 'sslmode=verify-full')
    t.check('node-postgres with sslmode=verify-full', 'NODEPG OK rows=2' in out, out)
    out = client(pgx, 'plain', 'sslmode=verify-full')
    t.check('pgx with sslmode=verify-full', 'PGX OK rows=2' in out, out)
    out = client('python3 cancel.py', 'tls')
    t.check('a running query is cancelled from the client', 'CANCEL OK' in out, out)

    # 55. A migration tool end to end.
    alembic = 'alembic -c alembic/alembic.ini '
    out = client(alembic + 'upgrade head && python3 migrated.py', 'tls')
    t.check('alembic upgrade head runs both migrations', 'MIGRATED version=0002 table=True rows=migrated' in out, out)
    out = client(alembic + 'downgrade base && ' + alembic + 'current && python3 migrated.py', 'tls')
    t.check('alembic downgrade base takes them back', 'MIGRATED version=none table=False' in out, out)

    # A marker toward another server than the one its file names waits for the user.
    out = client(psycopg, 'cross')
    t.check('the first server\'s marker toward the second is refused', 'PSYCOPG ERR' in out and 'waits for approval' in out, out)
    t.check('  and the second server saw no login attempt', 'password authentication failed' not in t.logs('pgplain'), t.logs('pgplain')[-800:])
    t.check('  the approval is queued for that host', t.approve(PLAIN) == 1, json.dumps(t.pending()))
    out = client(psycopg, 'cross')
    t.check('  once approved the proxy logs in with it, and the server refuses the wrong password itself', 'password authentication failed' in out, out)

    # What the proxy refuses, said in the client's own protocol.
    out = client(psycopg, 'closed')
    t.check('a host the policy does not list under "uninspected" is refused with the reason', 'PSYCOPG ERR' in out and 'uninspected' in out, out)
    out = client(psycopg, 'md5')
    t.check('a server that asks for an MD5 hash, without TLS, gets no answer', 'PSYCOPG ERR' in out and 'only over TLS' in out, out)
    t.check('  and saw no login attempt', 'password authentication failed' not in t.logs('pgmd5') and 'connection authorized' not in t.logs('pgmd5'), t.logs('pgmd5')[-800:])
    out = sb("cd /opt/pgtest && PGURL=$(python3 url.py plain | sed 's/__redacted_[a-z0-9_]*__/not-the-password/') python3 check_psycopg.py 2>&1")
    t.check('a password of the sandbox\'s own goes as it is: the server refuses it itself', 'password authentication failed' in out, out)

    # A database on the host machine: "localhost" in the sandbox is the sandbox itself. Docker Desktop
    # names the host; a Linux Docker host has no such name, and its bridge address is never dialed.
    port = run('docker', 'port', t.container('pgplain'), '5432').stdout.split()[0].rpartition(':')[2]
    through_host = "cd /opt/pgtest && PGURL=$(python3 url.py plain | sed 's/@[^/]*/@%s:%s/') python3 check_psycopg.py 2>&1" % (DOCKER_HOST, port)
    out = sb(through_host)
    if 'waits for approval' in out and t.approve(DOCKER_HOST) == 1:
        out = sb(through_host)
    t.known('a database on the host machine, reached as host.docker.internal once the marker is approved for that name', 'PSYCOPG OK' in out)

    everything = '\n'.join(seen) + sb('cat /workspace/.env /workspace/appsettings.json; env')
    t.check('no password in anything the sandbox printed, holds in its files or its environment', not any(v in everything for v in S.values()))
    log = t.logs('proxy')
    t.check('no password and no host name in the proxy log', not any(v in log for v in list(S.values()) + hosts + [CLOSED, DOCKER_HOST]), '\n'.join(l for l in log.splitlines() if '.test' in l)[:1500])
    sys.exit(t.finish())
finally:
    t.down()
