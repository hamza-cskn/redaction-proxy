// node-redis: connect, write, read.
const { createClient } = require('redis');

let first;
const c = createClient({ url: process.env.RURL, socket: { reconnectStrategy: false, connectTimeout: 20000 } });
c.on('error', (e) => { first = first || e.message; });
(async () => {
  await c.connect();
  await c.set('live:noderedis', 'from node-redis');
  console.log(`NODEREDIS OK value='${await c.get('live:noderedis')}' count=${await c.incr('live:count')}`);
  await c.quit();
})().catch((e) => {
  console.log('NODEREDIS ERR ' + (first || e.message));
  process.exit(1);
});
