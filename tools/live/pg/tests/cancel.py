"""A query cancelled from the client: the cancel request is a connection of
its own, which the proxy forwards."""
import os, threading, time
import psycopg

with psycopg.connect(os.environ['PGURL'], connect_timeout=20) as c:
    threading.Timer(1.0, c.cancel_safe).start()
    start = time.time()
    try:
        c.execute('select pg_sleep(30)')
        print('CANCEL ERR the query ran to its end')
    except psycopg.errors.QueryCanceled:
        print('CANCEL OK after %.0fs' % (time.time() - start))
