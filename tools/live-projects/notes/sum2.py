import collections, glob, json, os, re, sys
# sum2.py DIR [OLD.json]: the table of a run from its logs, and what changed since OLD.
d = sys.argv[1]
rows = {}
for f in sorted(glob.glob(d + '/*.txt')):
    n = os.path.basename(f)[:-4]
    if n == 'jobs': continue
    text = re.sub(r'(?m)^\ufeff?\d{4}-\d\d-\d\dT[\d:.]+Z ', '', open(f, encoding='utf-8', errors='replace').read())
    r = {}
    for mode in ('baseline', 'proxy'):
        m = re.findall(r'=== rplive result %s-%s begin ===\r?\n(.*?)\r?\n=== rplive result %s-%s end ===' % (re.escape(n), mode, re.escape(n), mode), text, re.S)
        r[mode] = json.loads(m[-1]) if m else {}
    rows[n] = r
def opens(x): return None if not x else bool(x.get('opens'))
def test(x):
    s = [s for s in x.get('steps', []) if s['step'] == 'test']
    return '-' if not s else 'pass' if s[-1]['ok'] else 'fail'
def why(p):
    k = collections.Counter(f['kind'] for f in p.get('friction', []))
    if k.get('approve'): return 'approve ' + ','.join(sorted(set(str(f.get('host')) for f in p['friction'] if f['kind'] == 'approve')))
    hosts = p.get('refused', [])
    fp = [str(f.get('value'))[:40] for f in p.get('friction', []) if f['kind'] == 'fp']
    return ('hosts ' + ','.join(h.split(':')[0] for h in hosts)[:140] if hosts else '') + (' fp ' + '; '.join(fp[:3]) if fp else '') or '?'
cat = collections.defaultdict(list)
for n, r in rows.items():
    b, p = opens(r['baseline']), opens(r['proxy'])
    cat['none' if b is None or b and p is None else 'own' if not b else 'open' if p else 'stuck'].append(n)
print({k: len(v) for k, v in cat.items()})
pairs = collections.defaultdict(list)
for n in cat['open']: pairs[test(rows[n]['baseline']), test(rows[n]['proxy'])].append(n)
for k, v in sorted(pairs.items()): print('tests', *k, len(v), ' '.join(v))
print('== stuck')
for n in cat['stuck']: print('%-40s %-10s %s' % (n, rows[n]['proxy'].get('stuck_at'), why(rows[n]['proxy'])))
for k in ('own', 'none'): print('==', k, ' '.join(cat[k]))
print('leaks:', [(n, r['proxy'].get('leaks')) for n, r in rows.items() if r['proxy'].get('leaks')])
new = {n: ('none' if n in cat['none'] else 'own' if n in cat['own'] else 'open' if n in cat['open'] else 'stuck', test(r['baseline']), test(r['proxy'])) for n, r in rows.items()}
json.dump(new, open(d.rstrip('/') + '.json', 'w'), indent=1)
if len(sys.argv) > 2:
    old = json.load(open(sys.argv[2])); print('== changed')
    for n in sorted(new):
        o = old.get(n)
        if o and list(o) != list(new[n]): print('  ', n, '/'.join(o), '->', '/'.join(new[n]))
