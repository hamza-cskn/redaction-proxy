"""An application's own MySQL connection behind the proxy: PyMySQL, mysql2,
go-sql-driver and Alembic in the sandbox, with a marker for the password,
against the official mysql and mariadb images: a MySQL server as it comes
(TLS with a certificate it made itself), one without TLS, and a MariaDB
server with TLS under the run's CA."""
import json, os, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
from live import Live, rnd, run, write

HERE = os.path.dirname(os.path.abspath(__file__))
MYSQL_IMAGE = os.environ.get('MYSQL_IMAGE', 'mysql:8.4')
MARIADB_IMAGE = os.environ.get('MARIADB_IMAGE', 'mariadb:11.4')
MY, PLAIN, MARIA, CLOSED = 'mysql.test', 'myplain.test', 'mariadb.test', 'myclosed.test'

t = Live('mysql', 7413)
try:
    # Throwaway passwords, one per account. S are the project's, which the sandbox holds markers of.
    S = {k: rnd(28) for k in ('app', 'legacy', 'maria', 'plain', 'plainlegacy')}
    ROOT_PW, OWN = rnd(28), rnd(20)  # the servers' root, and an account whose password the sandbox has itself
    t.build_proxy()
    t.build_sandbox(HERE, '--build-arg', 'MYSQL_IMAGE=' + MYSQL_IMAGE)
    certs = t.certs([MARIA])
    write(t.ws + '/.env', 'DATABASE_URL=mysql://app:%s@%s:3306/app\nLEGACY_URL=mysql+pymysql://legacy:%s@%s:3306/app\n'
          'MARIADB_URL=mariadb://app:%s@%s:3306/app\nCLOSED_HOST=%s\n' % (S['app'], MY, S['legacy'], MY, S['maria'], MARIA, CLOSED))
    conn = lambda user, pw: 'Server=%s;Port=3306;Database=app;Uid=%s;Pwd=%s' % (PLAIN, user, pw)
    write(t.ws + '/appsettings.json', json.dumps({'ConnectionStrings': {'Plain': conn('app', S['plain']), 'PlainLegacy': conn('legacy', S['plainlegacy'])}}, indent=2) + '\n')

    # The accounts: app has the server's default plugin (caching_sha2_password), legacy the old one.
    def init(name, legacy):
        write(t.path(name + '.sql'), "CREATE USER 'legacy'@'%%' IDENTIFIED WITH mysql_native_password BY '%s';\nGRANT ALL ON app.* TO 'legacy'@'%%';\n"
              "CREATE USER 'own'@'%%' IDENTIFIED BY '%s';\nGRANT ALL ON app.* TO 'own'@'%%';\n" % (legacy, OWN))
        return t.path(name + '.sql') + ':/docker-entrypoint-initdb.d/init.sql:ro'

    def mysql(password, aliases, init_sql, *args):
        return {'image': MYSQL_IMAGE, 'command': ['--mysql-native-password=ON', '--log-error-verbosity=3'] + list(args),
                'environment': {'MYSQL_ROOT_PASSWORD': ROOT_PW, 'MYSQL_DATABASE': 'app', 'MYSQL_USER': 'app', 'MYSQL_PASSWORD': password},
                'volumes': [init_sql], 'networks': {'default': {'aliases': aliases}}}
    extra = {'services': {
        'mysql': mysql(S['app'], [MY], init('mysql', S['legacy'])),
        'myplain': mysql(S['plain'], [PLAIN, CLOSED], init('myplain', S['plainlegacy']), '--tls-version='),
        'mariadb': {'image': MARIADB_IMAGE, 'command': ['--ssl-cert=/certs/leaf.pem', '--ssl-key=/certs/leaf.key'],
                    'environment': {'MARIADB_ROOT_PASSWORD': ROOT_PW, 'MARIADB_DATABASE': 'app', 'MARIADB_USER': 'app', 'MARIADB_PASSWORD': S['maria']},
                    'volumes': [certs + ':/certs:ro'], 'networks': {'default': {'aliases': [MARIA]}}}}}
    hosts = [MY, PLAIN, MARIA]
    t.up({'allow': [h + ':3306' for h in hosts + [CLOSED]], 'uninspected': hosts}, extra, upstream_ca=certs + '/ca.pem')

    def admin(service, tool, *args):
        """A client inside a server's own container, as its root: not through the proxy."""
        if service == 'mariadb':
            tool = {'mysql': 'mariadb', 'mysqladmin': 'mariadb-admin'}[tool]
        else:
            args = ('--get-server-public-key',) + args  # root's password is not cached either
        return run('docker', 'exec', t.container(service), tool, '-h127.0.0.1', '-uroot', '-p' + ROOT_PW, *args, check=False)

    def ready(service):
        end = time.time() + 180
        while admin(service, 'mysqladmin', 'ping').returncode:
            if time.time() > end:
                sys.exit('%s did not come up:\n%s' % (service, t.logs(service)[-2000:]))
            time.sleep(1)
    for s in ('mysql', 'myplain', 'mariadb'):
        ready(s)

    seen = []  # everything the sandbox printed

    def sb(cmd):
        out = t.sb(cmd)[1]
        seen.append(out)
        return out

    def client(cmd, which, query=''):
        """Runs a client in the sandbox with the URL the project's files give it."""
        return sb("cd /opt/mytest && export MYURL=$(python3 url.py %s '%s') && { %s; } 2>&1" % (which, query, cmd))

    def own(cmd, password, query=''):
        """The same, with an account's password as the sandbox has it itself: no marker."""
        return sb("cd /opt/mytest && MYURL='mysql://own:%s@%s:3306/app%s' %s 2>&1" % (password, MY, query and '?' + query, cmd))

    def logged(what):
        return t.logs('proxy').count(what)

    pymysql, mysql2, gomysql = 'python3 check_pymysql.py', 'node check_mysql2.js', 'gomysqlcheck'
    clients = (('PyMySQL', pymysql, 'PYMYSQL OK'), ('mysql2', mysql2, 'MYSQL2 OK'), ('go-sql-driver', gomysql, 'GOMYSQL OK'))
    CLEAR = 'the password in clear inside TLS'

    view = sb('cat /workspace/.env /workspace/appsettings.json; env')
    t.check('the sandbox sees markers for the five passwords and no password',
            view.count('Pwd=__redacted_') == 2 and view.count(':__redacted_') == 3 and not any(v in view for v in S.values()), view)

    # 50, 111. A MySQL server as it comes: caching_sha2_password, TLS with a certificate it made itself.
    # Its first login after a start is the full one: the server asks for the password itself.
    out = client(pymysql, 'app')
    t.check('PyMySQL connects, writes and reads: the first login after the server started', 'PYMYSQL OK rows=1' in out and 'user=app' in out, out)
    t.check('  the client came in clear, the proxy reached the server over TLS', 'client_tls=False' in out and 'server_tls=True' in out, out)
    t.check('  the server asked for the password itself, and got it inside TLS', logged(CLEAR) == 1, t.logs('proxy')[-1500:])
    for name, cmd, ok in clients[1:]:
        out = client(cmd, 'app')
        t.check('%s connects, writes and reads (caching_sha2_password, the password cached)' % name, ok + ' rows=1' in out and 'server_tls=true' in out, out)
    t.check('  the cached logins sent a scramble only', logged(CLEAR) == 1 and logged('"method":"caching_sha2_password"') >= 2, t.logs('proxy')[-1500:])
    for name, cmd, ok in clients:
        out = client(cmd, 'app', 'tls')
        t.check('%s over TLS, verifying the proxy\'s certificate' % name, ok + ' rows=2' in out, out)

    # The command-line client, with the marker where the password goes.
    cli = lambda which, args='': sb("cd /opt/mytest && mysql $(python3 url.py %s cli) %s -e \"select current_user(); show session status like 'Ssl_cipher'\" 2>&1" % (which, args))
    out = cli('app')
    t.check('mysql -h … -u app -p<marker> runs a query (TLS as the client prefers it)', 'app@' in out and 'TLS_' in out and 'ERROR' not in out, out)
    out = cli('app', '--ssl-mode=DISABLED')
    t.check('  and with --ssl-mode=DISABLED: the proxy still reaches the server over TLS', 'app@' in out and 'TLS_' in out and 'ERROR' not in out, out)

    # An account with the old plugin on the same server: the server asks to change the method.
    for name, cmd, ok in clients:
        out = client(cmd, 'legacy')
        t.check('%s with a mysql_native_password account' % name, ok in out and ('user=legacy' in out or name != 'PyMySQL'), out)
    out = cli('legacy')
    t.check('mysql with that account', 'legacy@' in out and 'ERROR' not in out, out)
    out = client(pymysql, 'legacy', 'tls')
    t.check('PyMySQL with that account over TLS', 'PYMYSQL OK' in out and 'client_tls=True' in out, out)
    out = client(mysql2, 'app', 'compress')
    t.check('mysql2 with the compressed protocol, which begins after the login on both sides', 'MYSQL2 OK' in out and 'compression=ON' in out, out)

    # After a restart the server has forgotten the password again.
    run('docker', 'restart', t.container('mysql'))
    ready('mysql')
    out = client(gomysql, 'app', 'tls')
    t.check('go-sql-driver right after the server restarted', 'GOMYSQL OK' in out, out)
    t.check('  the server asked for the password itself again', logged(CLEAR) == 2, t.logs('proxy')[-1500:])

    # 55. A migration tool end to end.
    alembic = 'alembic -c alembic/alembic.ini '
    out = client(alembic + 'upgrade head && python3 migrated.py', 'app')
    t.check('alembic upgrade head runs both migrations', 'MIGRATED version=0002 table=True rows=migrated' in out, out)
    out = client(alembic + 'downgrade base && ' + alembic + 'current && python3 migrated.py', 'app')
    t.check('alembic downgrade base takes them back', 'MIGRATED version=none table=False' in out, out)

    # MariaDB: mysql_native_password, TLS under a CA the proxy was given.
    for name, cmd, ok in clients:
        out = client(cmd, 'maria')
        t.check('%s connects, writes and reads (MariaDB)' % name, ok + ' rows=1' in out and 'server_tls=true' in out.lower(), out)
        out = client(cmd, 'maria', 'tls')
        t.check('  and over TLS from the client', ok + ' rows=2' in out, out)

    out = cli('maria')
    t.check('mysql (the MySQL client) against MariaDB', 'app@' in out and 'ERROR' not in out, out)

    # A server without TLS: the old plugin's scramble goes in clear, as from any client.
    for name, cmd, ok in clients:
        out = client(cmd, 'plainlegacy')
        t.check('%s connects, writes and reads (no TLS, mysql_native_password)' % name, ok + ' rows=1' in out and 'server_tls=false' in out.lower(), out)
    # caching_sha2_password there: the server wants the password itself, and the proxy has no TLS to send it in.
    out = client(pymysql, 'plain')
    t.check('caching_sha2_password without TLS, the password not cached: refused with the reason', 'PYMYSQL ERR' in out and 'only inside TLS' in out, out)
    t.check('  the server got no password', 'Access denied' not in t.logs('myplain') and logged(CLEAR) == 2, t.logs('myplain')[-800:])
    # Once the server has cached it (a login from elsewhere: here inside its own container) the scramble is enough.
    primed = run('docker', 'exec', t.container('myplain'), 'mysql', '-h127.0.0.1', '-uapp', '-p' + S['plain'], '--get-server-public-key', '-e', 'select 1', check=False)
    out = client(pymysql, 'plain')
    t.check('  once the server has cached the password, the login works in clear', primed.returncode == 0 and 'PYMYSQL OK' in out and 'server_tls=False' in out, primed.stderr + out)
    log = t.logs('proxy')
    t.check('the proxy logged the logins by marker ID and method, over verified TLS and not',
            all(w in log for w in ('"tls_verified":true', '"tls_verified":false', '"method":"mysql_native_password"', '"method":"caching_sha2_password"', '"marker_id"')), log[-1500:])

    # A marker toward another server than the one its file names waits for the user.
    denied = lambda: t.logs('mariadb').count('Access denied')
    before = denied()
    out = client(pymysql, 'cross')
    t.check('the MySQL server\'s marker toward the MariaDB server is refused', 'PYMYSQL ERR' in out and 'waits for approval' in out, out)
    t.check('  and that server saw no login attempt', denied() == before, t.logs('mariadb')[-800:])
    t.check('  the approval is queued for that host', t.approve(MARIA) == 1, json.dumps(t.pending()))
    out = client(pymysql, 'cross')
    time.sleep(1)
    t.check('  once approved the proxy logs in with it, and the server refuses the wrong password itself', 'Access denied for user' in out and denied() == before + 1, out + t.logs('mariadb')[-800:])

    # What the proxy refuses, said in the client's own protocol.
    for name, cmd, ok in clients:
        out = client(cmd, 'closed')
        t.check('%s: a host the policy does not list under "uninspected" is refused with the reason' % name, ' ERR' in out and 'uninspected' in out, out)

    # A password the sandbox has itself goes as the client sent it: the login is the client's and the server's.
    marker_logins = logged('de-redacted')
    out = own(pymysql, OWN, 'tls')
    t.check('a password of the sandbox\'s own, over TLS', 'PYMYSQL OK' in out and 'user=own' in out and 'server_tls=True' in out, out)
    admin('mysql', 'mysql', '-e', 'FLUSH PRIVILEGES')  # the server forgets the passwords it cached
    out = own(pymysql, OWN)
    t.check('  in clear, the password under the server\'s RSA key (the server had not cached it)', 'PYMYSQL OK' in out and 'server_tls=False' in out, out)
    out = own(gomysql, OWN)
    t.check('  in clear, the password cached', 'GOMYSQL OK' in out and 'server_tls=false' in out, out)
    out = own(pymysql, 'not-the-password')
    t.check('  a wrong one is refused by the server itself', 'Access denied for user' in out, out)
    t.check('  none of them is in the proxy log as a marker\'s login', logged('de-redacted') == marker_logins, '')

    # A pool that logs in again on a connection it has (COM_CHANGE_USER) answers the server's old nonce
    # with the marker's scramble: the proxy does not read commands, and the server refuses.
    out = client(mysql2 + ' changeuser', 'legacy')
    t.known('COM_CHANGE_USER on a connection the proxy logged in (it reads no command after the login)', 'CHANGEUSER OK' in out)
    t.check('  the first login worked, and the second was refused by the server itself', 'MYSQL2 OK' in out and ('CHANGEUSER OK' in out or 'CHANGEUSER ERR Access denied for user' in out), out)

    everything = '\n'.join(seen) + sb('cat /workspace/.env /workspace/appsettings.json; env')
    t.check('no password in anything the sandbox printed, holds in its files or its environment', not any(v in everything for v in S.values()))
    log = t.logs('proxy')
    t.check('no password and no host name in the proxy log', not any(v in log for v in list(S.values()) + [OWN, ROOT_PW] + hosts + [CLOSED]), '\n'.join(l for l in log.splitlines() if '.test' in l)[:1500])
    sys.exit(t.finish())
finally:
    t.down()
