// node-postgres: connect, write, read.
const { Client } = require('pg');

(async () => {
  const c = new Client({ connectionString: process.env.PGURL, connectionTimeoutMillis: 20000 });
  await c.connect();
  await c.query('create table if not exists live_nodepg (id serial primary key, note text)');
  await c.query('insert into live_nodepg (note) values ($1)', ['from node-postgres']);
  const r = await c.query('select count(*)::int as n, max(note) as note from live_nodepg');
  const tls = await c.query('select ssl from pg_stat_ssl where pid = pg_backend_pid()');
  console.log(`NODEPG OK rows=${r.rows[0].n} note='${r.rows[0].note}' server_tls=${tls.rows[0].ssl}`);
  await c.end();
})().catch((e) => {
  console.log('NODEPG ERR ' + e.message);
  process.exit(1);
});
