"""PyMySQL: connect, write, read; say whether each side used TLS."""
import os, ssl, sys
from urllib.parse import parse_qs, urlsplit
import pymysql

u = urlsplit(os.environ['MYURL'])
tls = 'tls' in parse_qs(u.query, keep_blank_values=True)
kw = dict(host=u.hostname, port=u.port or 3306, user=u.username, password=u.password, database=u.path[1:], connect_timeout=20)
if tls:
    kw['ssl'] = ssl.create_default_context()  # the sandbox's trust store, and the host's name
else:
    kw['ssl_disabled'] = True
try:
    c = pymysql.connect(**kw)
    with c.cursor() as cur:
        cur.execute('create table if not exists live_pymysql (id int auto_increment primary key, note text)')
        cur.execute('insert into live_pymysql (note) values (%s)', ('from pymysql',))
        c.commit()
        cur.execute('select count(*), max(note) from live_pymysql')
        rows, note = cur.fetchone()
        cur.execute("show session status like 'Ssl_cipher'")
        cipher = cur.fetchone()[1]
        cur.execute('select current_user()')
        who = cur.fetchone()[0].split('@')[0]
    print('PYMYSQL OK rows=%d note=%r user=%s server_tls=%s client_tls=%s' % (rows, note, who, bool(cipher), tls))
    c.close()
except Exception as e:
    print('PYMYSQL ERR %s' % ' '.join(str(e).split()))
    sys.exit(1)
