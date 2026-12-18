"""Prints the results run.py left in OUT_DIR as a Markdown table.

    python3 tools/live-projects/summary.py OUT_DIR"""
import glob, json, os, sys


def main():
    out = sys.argv[1]
    rows = {}
    for f in sorted(glob.glob(os.path.join(out, '*.json'))):
        r = json.load(open(f))
        rows.setdefault(r['project'], {})[os.path.basename(f)[len(r['project']) + 1:-5]] = r
    print('| project | without proxy | with proxy | manual steps (setup + console) | leaks | seconds (without / with) |')
    print('|---|---|---|---|---|---|')
    for name, modes in sorted(rows.items()):
        b, p = modes.get('baseline', {}), modes.get('proxy', {})
        status = lambda r: ('ok' if r.get('ok') else 'stuck at %s' % r.get('stuck_at')) if r else '-'
        kinds = {}
        for f in p.get('friction', []):
            kinds[f['kind']] = kinds.get(f['kind'], 0) + 1
        steps = len(p.get('setup', [])) + sum(n for k, n in kinds.items() if k != 'blocked')
        detail = ', '.join(p.get('setup', []) + ['%s x%d' % kv for kv in sorted(kinds.items())])
        leaks = ', '.join('%s: %s' % (k, '/'.join(v)) for k, v in (p.get('leaks') or {}).items()) or ('none' if p else '-')
        print('| %s | %s | %s | %d (%s) | %s | %s / %s |' % (name, status(b), status(p), steps, detail, leaks,
                                                         b.get('wall_seconds', '-'), p.get('wall_seconds', '-')))


if __name__ == '__main__':
    main()
