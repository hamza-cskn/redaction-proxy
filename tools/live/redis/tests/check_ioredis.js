// ioredis: connect, write, read.
const Redis = require('ioredis');

let first;
const r = new Redis(process.env.RURL, { maxRetriesPerRequest: 0, retryStrategy: () => null, connectTimeout: 20000 });
r.on('error', (e) => { first = first || e.message; });
(async () => {
  await r.set('live:ioredis', 'from ioredis');
  console.log(`IOREDIS OK value='${await r.get('live:ioredis')}' count=${await r.incr('live:count')}`);
  r.disconnect();
})().catch((e) => {
  console.log('IOREDIS ERR ' + (first || e.message));
  process.exit(1);
});
