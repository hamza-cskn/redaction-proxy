"""What the migrations left: the version table's row, the table and its rows."""
import os
from urllib.parse import urlsplit
import pymysql

u = urlsplit(os.environ['MYURL'])
c = pymysql.connect(host=u.hostname, port=u.port or 3306, user=u.username, password=u.password, database=u.path[1:], connect_timeout=20)
with c.cursor() as cur:
    cur.execute('select version_num from alembic_version')
    version = cur.fetchone()
    cur.execute("select count(*) from information_schema.tables where table_schema = database() and table_name = 'live_accounts'")
    table = cur.fetchone()[0] == 1
    names = []
    if table:
        cur.execute('select name from live_accounts')
        names = [r[0] for r in cur.fetchall()]
print('MIGRATED version=%s table=%s rows=%s' % (version[0] if version else 'none', table, ','.join(names)))
