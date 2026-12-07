"""psycopg (libpq): connect, write, read; say whether each side used TLS."""
import os, sys
import psycopg

try:
    with psycopg.connect(os.environ['PGURL'], connect_timeout=20) as c:
        c.execute('create table if not exists live_psycopg (id serial primary key, note text)')
        c.execute('insert into live_psycopg (note) values (%s)', ('from psycopg',))
        rows = c.execute('select count(*) from live_psycopg').fetchone()[0]
        note = c.execute('select note from live_psycopg order by id desc limit 1').fetchone()[0]
        tls = c.execute('select ssl from pg_stat_ssl where pid = pg_backend_pid()').fetchone()[0]
        print('PSYCOPG OK rows=%d note=%r server_tls=%s client_tls=%s' % (rows, note, tls, c.info.pgconn.ssl_in_use))
except Exception as e:
    print('PSYCOPG ERR %s' % ' '.join(str(e).split()))
    sys.exit(1)
