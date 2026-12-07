"""What the migrations left: the version table's row, the table and its rows."""
import os
import psycopg

with psycopg.connect(os.environ['PGURL'], connect_timeout=20) as c:
    version = c.execute('select version_num from alembic_version').fetchone()
    table = c.execute("select to_regclass('live_accounts') is not null").fetchone()[0]
    names = [r[0] for r in c.execute('select name from live_accounts')] if table else []
    print('MIGRATED version=%s table=%s rows=%s' % (version[0] if version else 'none', table, ','.join(names)))
