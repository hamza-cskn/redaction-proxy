"""Real projects, 220 of them (repos.json), each opened in GitHub Actions without
and with redaction proxy, and nobody at its console: which of them open with no
help (.github/workflows/bench.yml, docs/live-projects.md).

    bench.py list               the projects of bench.txt, as the workflow takes them
    bench.py clone PROJECT SRC  its repository at its commit, as SRC/PROJECT/repo
    bench.py table OUT          what run.py left in OUT, as Markdown; all of it in OUT/bench.json

With BY_HAND=true list and table are about the projects for which somebody
wrote steps by hand (byhand/), and the table is about these steps. Where
run.py --mode=setup ran, it is about the start's one question."""
import glob, json, os, re, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))


def listed(text, repos, where='bench.txt'):
    names = [n for n in (line.split('#')[0].strip() for line in text.splitlines()) if n]
    wrong = [n for n in names if n not in repos]
    if wrong or not 0 < len(names) <= 256 or len(set(names)) < len(names):  # GitHub runs 256 jobs of a kind
        sys.exit('%s: 1 to 256 names of repos.json, each once; not one of them: %s' % (where, ', '.join(wrong) or '-'))
    return names


def by_hand():
    """The projects for which somebody wrote steps by hand."""
    return sorted(os.path.basename(f)[:-5] for f in glob.glob(os.path.join(HERE, 'byhand', '*.json')))


def clone(repo, commit, to, submodules=False):
    # All of it, as a user has it: some projects take their version from the tags.
    subprocess.run(['git', 'clone', '-q', repo, to], check=True, timeout=900)
    subprocess.run(['git', '-C', to, 'fetch', '-q', 'origin', commit], check=True, timeout=300)
    subprocess.run(['git', '-C', to, 'reset', '-q', '--hard', commit], check=True, timeout=300)
    if submodules:  # its README says to clone with --recursive
        subprocess.run(['git', '-C', to, 'submodule', '--quiet', 'update', '--init', '--recursive'], check=True, timeout=900)


# --- the table ------------------------------------------------------------------
def opens(r):
    """True, False, or None: the harness had trouble of its own, or the job was stopped."""
    if r.get('opens') or r.get('error') or not r.get('stuck_at'):
        return True if r.get('opens') else None
    return False


def state(r):
    twice = ['`%s`' % s['step'] for s in r.get('steps', []) if s['ok'] and 'first_try' in s]
    return ({True: 'opens', None: '**no result**'}.get(opens(r)) or 'stuck at `%s`' % r['stuck_at']) + (
        ' (%s at the second try)' % ', '.join(twice) if twice else '')


def tests(r):
    ts = [s['ok'] for s in r.get('steps', []) if s['step'].startswith('test')]
    return '-' if not ts else 'pass' if all(ts) else 'fail'


def asked(r):
    """What the console asked for or advised, and how often."""
    n = {}
    for f in r.get('friction', []):
        n[f['kind']] = n.get(f['kind'], 0) + 1
    return ', '.join('%s x%d' % kv for kv in sorted(n.items()) if kv[0] != 'blocked') or '-'


def later(r):
    """As asked(), with the names, and the lines that --mode=bare has typed for its user."""
    said = ['typed x%d' % r['typed']] if r.get('typed') else []
    said += ['%s %s' % (f['kind'], plain(f['host'])) for f in r.get('friction', []) if f['kind'] in ('allow', 'approve')]
    fps = sum(f['kind'] == 'fp' for f in r.get('friction', []))
    return few(said + (['fp x%d' % fps] if fps else []))


def few(names, most=10):
    return ', '.join(names[:most]) + (' and %d more' % (len(names) - most) if len(names) > most else '') or '-'


def plain(name):
    return re.sub(r'[^\w.:/\[\]-]', '?', name)


def leaks(r):
    if 'leaks' not in r:
        return '-'
    if not r['searched'].get('sandbox files'):
        return '**not searched**'
    return ', '.join('**%s: %s**' % (k, '/'.join(v)) for k, v in sorted(r['leaks'].items())) or 'none'


def cell(text):
    return text.replace('|', '\\|').replace('\n', ' ')


def code(text):
    """Any text as a block of code: it can't end the block or be Markdown."""
    text = re.sub(r'\x1b\[[0-9;?]*[A-Za-z]', '', text)
    return '\n'.join('    ' + re.sub(r'[^\t -~\u00a0-\uffff]', '?', line)[:400] for line in text.splitlines())


def failure(r):
    """The step it was stuck at, and what that wrote last."""
    for s in r.get('steps', []):
        if not s['ok'] and s['step'] == r['stuck_at']:
            return s['step'], s['tail']
    text = r.get('launch_error') or r.get('error') or ''
    return r.get('stuck_at') or 'setup', '\n'.join(text.splitlines()[-30:])


def details(name, ways, p):
    """Why a project isn't open, or its tests fail: for each way it was run
    [(how, result)], and what p, one of them, says of the proxy."""
    out = []
    for how, r in ways:
        if r and not r.get('ok'):
            step, text = failure(r)
            out += ['', '%s, `%s` failed:' % (how, step), '', code(text) or '    (it wrote nothing)']
    hidden = ['%s stands for %s (%s, %s)' % (f['marker'], f['value'], f['type'], f['origin']) for f in p.get('friction', []) if f['kind'] == 'fp']
    if hidden:
        out += ['', 'What was hidden and stands in that:', '', code('\n'.join(hidden[:15]))]
    said = ['[%s] %s' % (c['step'], c['text'].strip()) for c in p.get('console', [])]
    if said:
        out += ['', 'What the console said, word for word (the first 15 of %d):' % len(said), '', code('\n'.join(said[:15]))]
    return '\n'.join(['<details><summary>%s</summary>' % name] + out + ['', '</details>', '']) if out else ''


def table(names, repos, results):
    """results: project -> (without, with, with it and somebody who answers, with it and nothing prepared);
    an empty one is a job that left none, or a project that opens with nobody."""
    kinds = {'open': [], 'stuck': [], 'own': [], 'none': []}
    rows, more = [], []
    for n in names:
        b, p, a, z = results.get(n, ({}, {}, {}, {}))
        kind = 'none' if opens(b) is None or opens(b) and opens(p) is None else 'own' if not opens(b) else 'open' if opens(p) else 'stuck'
        kinds[kind].append(n)
        took = [str(round(sum(s['seconds'] for s in r['steps']))) if r.get('steps') else '-' for r in (b, p)]
        rows.append('| [%s](%s) | %s | %s | %s | %s | %s / %s | %s | %s | %s | %s | %s / %s |' % (
            n, repos[n]['repo'], state(b), state(p), '%s: %s' % (state(a), asked(a)) if a else '-', state(z) if z else '-', tests(b), tests(p), cell('; '.join(p.get('setup', []))) or '-',
            asked(p), ', '.join(re.sub(r'[^\w.:\[\]-]', '?', h) for h in p.get('refused', [])) or '-', leaks(p) if not a or leaks(a) == leaks(p) else '%s; answered: %s' % (leaks(p), leaks(a)), *took))
        more.append(details(n, (('Without redaction proxy', b), ('With it', p), ('With it, and somebody who answers', a), ('With it, and nothing prepared', z)), p))
    # Whose tests pass without it, and with it too.
    fair = [n for n in kinds['open'] if tests(results[n][0]) == 'pass']
    head = ['**%d of %d open behind redaction proxy with nobody at the console.** %d open only without it; %d of these open once somebody answers the console. '
            '%d don\'t open without it either, which says nothing about it. %d gave no result.' % (
                len(kinds['open']), len(kinds['open']) + len(kinds['stuck']), len(kinds['stuck']), sum(opens(results[n][2]) is True for n in kinds['stuck']), len(kinds['own']), len(kinds['none'])),
            '', '**%d of %d open with nothing prepared by hand:** no tools, the database on the computer itself, and in the policy only what its user types for it ("allow localhost:PORT").' % (
                sum(opens(r[3]) is True and opens(r[0]) is True for r in results.values() if len(r) > 3), sum(opens(r[0]) is True and bool(r[3]) for r in results.values() if len(r) > 3)),
            '', 'Of those that open, %d had nothing set up by hand before the start either. The tests of %d pass without it, and of %d of these with it too.' % (
                sum(not results[n][1].get('setup') for n in kinds['open']), len(fair), sum(tests(results[n][1]) == 'pass' for n in fair)), '',
            '| project | without | with | with somebody who answers: what it took | with nothing prepared | tests: without / with | by hand before the start | not answered | hosts refused | leaks | seconds of the steps: without / with |',
            '|---|---|---|---|---|---|---|---|---|---|---|']
    return fitting('\n'.join(head + rows + ['', '']), more)


def fitting(text, more):
    """A table and as much below it as GitHub shows: no summary beyond 1 MiB."""
    for m in more:
        if len((text + m).encode()) > 900000:
            return text + 'The others are in bench.json.'
        text += m + '\n' if m else ''
    return text


def paranoid_table(names, repos, results):
    """For a run of only the two: results: project -> (without, paranoid)."""
    rows, more, ran, opened = [], [], 0, 0
    for n in names:
        b, z = results.get(n, ({}, {}))
        if opens(b) is True and opens(z) is not None:
            ran, opened = ran + 1, opened + opens(z)
        rows.append('| [%s](%s) | %s | %s | %s | %s |' % (n, repos[n]['repo'], state(b), state(z) if z else '-', z.get('typed', '-'), leaks(z)))
        if z and not z.get('ok'):
            step, text = failure(z)
            more.append('\n'.join(['<details><summary>%s</summary>' % n, '', 'In paranoid mode, `%s` failed:' % step, '',
                                   code(text) or '    (it wrote nothing)', '', '</details>', '']))
    return fitting('\n'.join(['**%d of %d open in paranoid mode with nothing prepared by hand.**' % (opened, ran), '',
                              '| project | without | paranoid | typed lines | leaks |', '|---|---|---|---|---|'] + rows + ['', '']), more)


def ended(r):
    """How many of the steps by hand ended with 0, or why none of them ran."""
    return '%d of %d' % (sum(s['exit'] == 0 for s in r['by_hand']), len(r['by_hand'])) if opens(r) else state(r)


def by_hand_table(names, repos, results):
    """For a run of the steps that somebody wrote by hand; results as table() has them."""
    rows = []
    for n in names:
        b, p, _, z = results[n]
        rows.append('| [%s](%s) | %s | %s | %s | %s / %s |' % (n, repos[n]['repo'], ended(b), ended(p), ended(z), leaks(p), leaks(z)))
    return '\n'.join(['How many of the steps that somebody wrote by hand ended with 0. What they printed says more: it is in bench.json, and in each job\'s log.', '',
                      '| project | without | with | with nothing prepared | leaks: with / with nothing prepared |', '|---|---|---|---|---|'] + rows)


def at_start(r):
    """The names in the start's one question, and what of it stayed closed."""
    lines = r.get('asked_at_start', [])
    names = [plain(m.group(1)) for m in (re.match(r'\d+ +("(?:\\.|[^"\\])*"|\S+)', line) for line in lines) if m]
    closed = [plain(c.split(' ', 1)[-1]) for c in r.get('left_closed', [])]
    more = [re.sub(r'\D', '', line) for line in lines if line.startswith('There are ')]
    return ('%d: %s' % (len(names), few(names)) if names else '-') + (
        '; stayed closed: ' + few(closed) if closed else '') + ('; %s more at the next start' % more[0] if more else '')


def setup_table(names, repos, results):
    """For a run of "[setup]": results: project -> (without, with nothing
    prepared, the same with a yes to the one question of the start)."""
    rows, more, ran = [], [], []
    for n in names:
        b, z, s = results[n]
        if opens(b) and None not in (opens(z), opens(s)):
            ran.append((z, s))
        ways = [ended(r) if 'by_hand' in r else state(r) if r or opens(b) else '-' for r in (b, z, s)]
        rows.append('| [%s](%s) | %s | %s | %s / %s | %s / %s |' % (n, repos[n]['repo'], ' | '.join(ways), at_start(s), later(z), later(s), leaks(z), leaks(s)))
        more.append(details(n, (('Without redaction proxy', b), ('With it, and nothing prepared', z), ('The same, and yes to the one question', s)), s))
    bare, yes = [z for z, _ in ran], [s for _, s in ran]
    lines = [sum(line[0].isdigit() for line in s.get('asked_at_start', [])) for s in yes]
    left = [asked({'friction': sum((r.get('friction', []) for r in way), [])}) for way in (yes, bare)]
    head = ['**%d of %d open once somebody says yes to the one question of the start, and %d with nothing prepared.** %d open and ask nobody anything after that one answer.' % (
                sum(map(opens, yes)), len(ran), sum(map(opens, bare)), sum(opens(s) and asked(s) == '-' for s in yes)), '',
            'The start asked %d of them something, %d lines in all. Still to be answered later: %s. With nothing prepared: %s, and there the user had typed %d lines before the start, one for each database on the computer ("typed").' % (
                sum(map(bool, lines)), sum(lines), *left, sum(z.get('typed', 0) for z in bare)), '']
    if any('by_hand' in b for b, _, _ in results.values()):
        head += ['"3 of 4": so many of the steps that somebody wrote by hand ended with 0. What they printed says more: it is in bench.json, and in each job\'s log.', '']
    return fitting('\n'.join(head + ['| project | without | with nothing prepared | with a yes at the start | asked at the start | still to be answered later: with nothing prepared / with the yes | leaks: with nothing prepared / with the yes |',
                                     '|---|---|---|---|---|---|---|'] + rows + ['', '']), more)


def main():
    repos = json.load(open(os.path.join(HERE, 'repos.json')))
    hand = os.environ.get('BY_HAND') == 'true'
    names = listed('\n'.join(by_hand()), repos, 'byhand/') if hand else listed(open(os.path.join(HERE, 'bench.txt')).read(), repos)
    what = sys.argv[1:]
    if what == ['list']:
        print('projects=' + json.dumps(names))
    elif what[:1] == ['clone'] and len(what) == 3:
        r = repos[what[1]]
        clone(r['repo'], r['commit'], os.path.join(what[2], what[1], 'repo'), r.get('submodules', False))
    elif what[:1] == ['table'] and len(what) == 2:
        def load(n, mode):
            f = os.path.join(what[1], '%s-%s.json' % (n, mode))
            return json.load(open(f)) if os.path.exists(f) else {}
        # The last mode of each ran only if the commit's message asked for it.
        for modes, show in ((('baseline', 'paranoid'), paranoid_table), (('baseline', 'bare', 'setup'), setup_table)):
            results = {n: tuple(load(n, mode) for mode in modes) for n in names}
            if any(r[-1] for r in results.values()):
                json.dump([dict(zip(('project', 'repo', 'commit', 'without') + modes[1:], (n, repos[n]['repo'], repos[n]['commit']) + r)) for n, r in results.items()],
                          open(os.path.join(what[1], 'bench.json'), 'w'), indent=1)
                print(show(names, repos, results))
                return
        results = {n: tuple(load(n, mode) for mode in ('baseline', 'proxy', 'answered', 'bare')) for n in names}
        json.dump([{'project': n, 'repo': repos[n]['repo'], 'commit': repos[n]['commit'], 'not_allowed': repos[n].get('registries', []),
                    'without': b, 'with': p, 'answered': a, 'bare': z} for n, (b, p, a, z) in results.items()], open(os.path.join(what[1], 'bench.json'), 'w'), indent=1)
        print((by_hand_table if hand else table)(names, repos, results))
    else:
        sys.exit(__doc__)


if __name__ == '__main__':
    main()
