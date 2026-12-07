// mysql2: connect, write, read, a prepared statement. With "changeuser" as
// its argument it then logs in again on the same connection, as a pool
// that resets its connections does (COM_CHANGE_USER).
const mysql = require('mysql2/promise');

(async () => {
  const u = new URL(process.env.MYURL);
  const user = decodeURIComponent(u.username), password = decodeURIComponent(u.password);
  const c = await mysql.createConnection({
    host: u.hostname, port: +u.port || 3306, user, password, database: u.pathname.slice(1), connectTimeout: 20000,
    ssl: u.searchParams.has('tls') ? {} : undefined, compress: u.searchParams.has('compress'),
  });
  await c.query('create table if not exists live_mysql2 (id int auto_increment primary key, note text)');
  await c.execute('insert into live_mysql2 (note) values (?)', ['from mysql2']);
  const [rows] = await c.query('select count(*) as n, max(note) as note from live_mysql2');
  const [st] = await c.query("show session status like 'Ssl_cipher'");
  const [comp] = await c.query("show session status like 'Compression'");
  console.log(`MYSQL2 OK rows=${rows[0].n} note='${rows[0].note}' server_tls=${st[0].Value !== ''} compression=${comp[0].Value}`);
  if (process.argv[2] === 'changeuser') {
    try {
      await c.changeUser({ user, password });
      const [r] = await c.query('select 1 as one');
      console.log(`CHANGEUSER OK one=${r[0].one}`);
    } catch (e) {
      console.log('CHANGEUSER ERR ' + e.message);
    }
  }
  await c.end();
})().catch((e) => {
  console.log('MYSQL2 ERR ' + e.message);
  process.exit(1);
});
