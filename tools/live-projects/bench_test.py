"""Tests of bench.py, repos.json, byhand/ and what run.py does for them, with
invented input: nothing is started but "sh -n", which only reads.
python3 tools/live-projects/bench_test.py"""
import base64, contextlib, gzip, io, json, os, re, subprocess, tempfile, unittest, warnings
from unittest import mock

import bench
import run

REPOS = json.load(open(os.path.join(bench.HERE, 'repos.json')))
LIST = open(os.path.join(bench.HERE, 'bench.txt')).read()
NAMES = {'open': {'repo': 'https://github.com/a/open'}, 'stuck': {'repo': 'https://github.com/a/stuck'},
         'own': {'repo': 'https://github.com/a/own'}, 'gone': {'repo': 'https://github.com/a/gone'}}


def result(*steps, **more):
    """As run.py writes it: (step, ok, tail)."""
    bad = [s for s, ok, _ in steps if not ok]
    return dict({'steps': [{'step': s, 'ok': ok, 'tail': t, 'seconds': 2.4} for s, ok, t in steps], 'stuck_at': bad[0] if bad else None,
                 'ok': not bad, 'opens': all(s.startswith('test') for s in bad)}, **more)


class Bench(unittest.TestCase):
    def test_list(self):
        self.assertEqual(bench.listed('# all\n\nb # why\na\n# c\n', {'a', 'b', 'c'}), ['b', 'a'])
        for text in ('', '# a', 'a\nd', 'a\na'):
            with self.assertRaises(SystemExit):
                bench.listed(text, {'a', 'b', 'c'})
        bench.listed(LIST, REPOS)
        every = re.sub(r'(?m)^# (?=[a-z0-9-]+( #.*)?$)', '', LIST)
        self.assertEqual(sorted(bench.listed(every, REPOS)), sorted(REPOS))

    def test_repos(self):
        for name, p in REPOS.items():
            with self.subTest(name):
                self.assertRegex(name, r'^[a-z0-9][a-z0-9-]*$')  # part of the names of containers
                self.assertRegex(p['repo'], r'^https://github\.com/[\w.-]+/[\w.-]+$')
                self.assertRegex(p['commit'], r'^[0-9a-f]{40}$')
                S = {k: run.fake(kind) for k, kind in p['secrets'].items()}
                S.update({'h_' + alias: alias + '.internal' for alias in p.get('services', {})})
                filled = json.dumps([run.fill_all(p.get(k, []), S) for k in ('services', 'files', 'edit', 'db_hosts', 'steps')])
                self.assertNotRegex(filled, r'@@\w+@@')
                for line in '\n'.join(p.get('tools', [])).replace('\\\n', ' ').split('\n'):
                    self.assertRegex(line, r'^(RUN|COPY|ENV) |^$')
                for s in p['steps']:
                    self.assertTrue(len(s) == 4 if s[0] == 'serve' else len(s) in (2, 3) and set(*s[2:]) <= {'says', 'body', 'again'}, s)

    def test_table(self):
        ok = result(('install', True, ''), ('test', True, ''), leaks={}, searched={'sandbox files': 9})
        breaks_out = '```\n</details>\x1b[31m| x |'
        text = bench.table(list(NAMES), NAMES, {
            'open': (ok, dict(ok, setup=['policy: db.x:5432'], refused=['x.example:443']), {}, ok),
            'stuck': (ok, result(('install', False, breaks_out), leaks={'db': ['step output']}, searched={'sandbox files': 9},
                                 friction=[{'kind': 'approve'}, {'kind': 'fp', 'marker': 'h0', 'value': 'time.Local', 'type': 'host', 'origin': 'a.go'}],
                                 console=[{'step': 'install', 'text': 'QUESTION 0: may the agent?\n  deny 0'}]),
                      dict(ok, friction=[{'kind': 'approve'}, {'kind': 'allow'}, {'kind': 'allow'}]),
                      result(('install', False, 'go: not found'))),
            'own': (result(('install', False, 'no compiler')), result(('install', False, 'no compiler'), leaks={}, searched={'sandbox files': 0}), {}, {}),
            'gone': (ok, {}, {}, {})})
        self.assertIn('**1 of 2 open behind redaction proxy with nobody at the console.** 1 open only without it; 1 of these open once somebody answers the console. 1 don\'t', text)
        self.assertIn('1 gave no result', text)
        self.assertIn('**1 of 2 open with nothing prepared by hand:**', text)
        self.assertIn('Of those that open, 0 had nothing set up by hand before the start either. The tests of 1 pass without it, and of 1 of these with it too.', text)
        self.assertIn('| [open](https://github.com/a/open) | opens | opens | - | opens | pass / pass | policy: db.x:5432 | - | x.example:443 | none | 5 / 5 |', text)
        self.assertIn('| opens | stuck at `install` | opens: allow x2, approve x1 | stuck at `install` | pass / - | - | approve x1, fp x1 | - | **db: step output**; answered: none | 5 / 2 |', text)
        self.assertIn('**not searched**', text)
        self.assertIn('\n    ```\n    </details>| x |\n', text)
        self.assertIn('\n    [install] QUESTION 0: may the agent?\n      deny 0\n', text)
        self.assertIn('h0 stands for time.Local (host, a.go)', text)

    def test_paranoid_table(self):
        ok = result(('test', True, ''), leaks={}, searched={'sandbox files': 9})
        bad = result(('install', False, 'why it stopped'), leaks={'db': ['step output']}, searched={'sandbox files': 9}, typed=1)
        text = bench.paranoid_table(list(NAMES), NAMES, {'open': (ok, dict(ok, typed=0)), 'stuck': (ok, bad),
                                                        'own': (result(('install', False, 'x')), {}), 'gone': (ok, {})})
        self.assertIn('**1 of 2 open in paranoid mode', text)
        self.assertIn('| [stuck](https://github.com/a/stuck) | opens | stuck at `install` | 1 | **db: step output** |', text)
        self.assertIn('\n    why it stopped', text)

    def test_table_fits(self):
        long = result(('install', False, 'x' * 399 + '\n' + 'y\n' * 29), leaks={}, searched={'sandbox files': 1},
                      console=[{'step': 'install', 'text': 'z' * 399}] * 20)
        many = {'p%d' % i: {'repo': 'https://github.com/a/p'} for i in range(256)}
        text = bench.table(list(many), many, {n: (result(), long, {}, {}) for n in many})
        self.assertLess(len(text.encode()), 1 << 20)
        self.assertIn('The others are in bench.json.', text)

    def test_seen_in(self):
        S = {'db': run.fake('alnum24'), 'jwt': run.fake('alnum48')}
        whole = b'a' * 100 + S['db'].encode() + b'b' * 100
        self.assertEqual(run.seen_in([whole[i:i + 7] for i in range(0, len(whole), 7)], S), ({'db'}, len(whole)))
        self.assertEqual(run.seen_in([b'ab', b'cd'], {}), (set(), 4))

    def runner(self, **fields):
        r = object.__new__(run.Run)
        r.p, r.S, r.secrets, r.mode, r.say = {}, {}, {}, 'proxy', lambda *a: None
        r.result = {'steps': [], 'friction': [], 'ok': False, 'opens': False, 'stuck_at': None}
        r.__dict__.update(fields)
        return r

    def test_what_a_step_wrote(self):
        def docker(args, **kw):
            self.assertIn('timeout', args)
            self.assertEqual(kw['stderr'], run.subprocess.STDOUT)
            return run.subprocess.CompletedProcess(args, 0, b'\x1f\x8b gem\r\n200')

        real, run.subprocess.run = run.subprocess.run, docker
        try:
            self.assertEqual(self.runner(box='b', seen=[]).exec('cat a.gem'), (0, '\x1f\ufffd gem\n200'))
        finally:
            run.subprocess.run = real

    def test_a_step_that_hangs(self):
        def docker(args, **kw):
            raise run.subprocess.TimeoutExpired(args, kw['timeout'], output=b'booting')

        real, run.subprocess.run = run.subprocess.run, docker
        clock, run.time.time = run.time.time, iter([0, 900]).__next__
        try:
            rc, out = self.runner(box='b', seen=[]).exec('test', timeout=900)
        finally:
            run.subprocess.run, run.time.time = real, clock
        self.assertEqual((rc, out.splitlines()), (124, ['booting', '[stopped after 900 s]', '[timeout]']))
        self.assertEqual((run.limit('test'), run.limit('build')), (900, 1800))

    def test_the_server_is_asked(self):
        r = self.runner(mode='baseline', p={'steps': [['serve', 'start', 's', 'true'], ['write', 'w']]},
                        exec=lambda cmd, timeout=0, detach=False, env=(): (int(cmd == 'w'), 'Error: no table' if 'server.log' in cmd else ''))
        self.assertFalse(r.steps())
        self.assertEqual((r.result['steps'][1]['exit'], r.result['steps'][1]['server_log']), (1, 'Error: no table'))

    def test_the_log(self):
        text = run.block('a-proxy', json.dumps({'tail': '=== rplive result a-proxy end ==='}, indent=2))
        lines = text.splitlines()
        self.assertEqual(json.loads('\n'.join(lines[1:-1]))['tail'], lines[-1])
        self.assertEqual(run.last_lines('a\n' * 9 + 'why\n' + 'x' * 999, 2, 5), 'why\nxxxxx')

    def test_the_databases_a_user_opens(self):
        self.assertEqual(run.to_open(REPOS['fastapi-boilerplate']), ['localhost:3306', 'localhost:6379'])
        self.assertEqual(run.to_open(REPOS['go-backend-clean-architecture']), [])  # MongoDB: no protocol for it
        r = self.runner(mode='bare', p={'bare_leaves_out': ['test'], 'steps': [['build', 'a'], ['test', 'b']]},
                        exec=lambda cmd, timeout=0: (int(cmd == 'b'), ''), events=lambda: [])
        self.assertTrue(r.steps())
        self.assertEqual((r.result['left_out'], [s['step'] for s in r.result['steps']]), (['test'], ['build']))

    def test_paranoid_is_bare(self):
        r = self.runner(mode='paranoid', p={'bare_leaves_out': ['test'], 'steps': [['build', 'a'], ['test', 'b']]},
                        exec=lambda cmd, timeout=0: (int(cmd == 'b'), ''), events=lambda: [])
        self.assertTrue(r.steps())
        self.assertEqual(r.result['left_out'], ['test'])

    def test_a_step_that_ends_with_0(self):
        said = {'curl -o /tmp/a x': (0, '500'), 'cat /tmp/a': (0, '{"error": "no database"}')}
        r = self.runner(exec=lambda cmd, timeout=0: said[cmd])
        ok, out = r.step(['probe', 'curl -o /tmp/a x', {'says': ['200'], 'body': ['"tags":[]']}])
        self.assertFalse(ok)
        self.assertIn('no database', out)
        self.assertIn('200 | "tags":[]', out.splitlines()[-1])
        said.update({'curl -o /tmp/a x': (0, '200'), 'cat /tmp/a': (0, '{\n  "tags": [ ]\n}')})
        self.assertTrue(r.step(['probe', 'curl -o /tmp/a x', {'says': ['200'], 'body': ['"tags":[]']}])[0])

    def test_a_failed_test_is_not_the_end(self):
        r = self.runner(mode='baseline', p={'steps': [['test', 'a'], ['start', 'b'], ['test', 'a']]}, exec=lambda cmd, timeout=0: (cmd == 'a', cmd))
        self.assertFalse(r.steps())
        self.assertEqual((r.result['opens'], r.result['stuck_at'], len(r.result['steps'])), (True, 'test', 3))
        r = self.runner(mode='baseline', p={'steps': [['test', 'a'], ['install', 'a'], ['start', 'b']]}, exec=lambda cmd, timeout=0: (cmd == 'a', cmd))
        self.assertFalse(r.steps())
        self.assertEqual((r.result['opens'], r.result['stuck_at'], len(r.result['steps'])), (False, 'install', 2))
        self.assertEqual(bench.failure(r.result), ('install', 'a'))

    def test_a_step_that_the_project_fails_now_and_then(self):
        for mode in ('baseline', 'proxy', 'bare', 'paranoid'):
            for wrote, again, ok, tries in ((['401', '302'], True, True, 2), (['401', '401', '302'], True, False, 2), (['302'], True, True, 1),
                                            (['401', '302'], False, False, 1), (['[timeout]', '302'], True, False, 1)):
                with self.subTest(mode=mode, wrote=wrote, again=again):
                    left = iter(wrote)
                    r = self.runner(mode=mode, unstick=lambda label, out: False, events=lambda: [], p={'steps': [['signin', 'curl', {'says': ['302'], 'again': again}]]},
                                    exec=lambda cmd, timeout=0: ((124 if (o := next(left)) == '[timeout]' else 0), o))
                    r.steps()
                    step = r.result['steps'][0]
                    self.assertEqual((step['ok'], step['tries'], r.result['opens']), (ok, tries, ok))
                    self.assertEqual('first_try' in step, tries == 2)
                    self.assertEqual(bench.state(r.result), ('opens' if ok else 'stuck at `signin`') + (' (`signin` at the second try)' if ok and tries == 2 else ''))

    def test_nobody_answers(self):
        mark = '__redacted_password_%s__' % ('0' * 32)

        def attempt(cmd, timeout=0):
            tried.append(cmd)
            return 1, 'undefined: %s, h%s.redacted.test' % (mark, 'a' * 16)

        class t:
            pending = staticmethod(lambda: [{'n': 0, 'host': 'db.internal', 'type': 'password', 'position': 'auth'}])
        value = {'value?id=' + '0' * 32: 'hunter', 'value?id=h%s.redacted.test' % ('a' * 16): 'time.Local'}
        for alone in (True, False):
            posted, tried = [], []
            run.time.sleep, sleep = lambda s: None, run.time.sleep
            r = self.runner(alone=alone, p={'steps': [['build', 'make']]}, t=t, exec=attempt, events=lambda: [], step_seq=0,
                            blocked={'x.example:443': ('to allow it, type: allow x.example', 1)}, post=posted.append,
                            get=lambda path: json.dumps({'value': value[path], 'type': 'x', 'origin': 'a.go'}))
            try:
                self.assertFalse(r.steps())
            finally:
                run.time.sleep = sleep
            kinds = sorted(f['kind'] for f in r.result['friction'])
            if alone:
                self.assertEqual((posted, tried), ([], ['make']))
                self.assertEqual(kinds, ['allow', 'approve', 'fp', 'fp'])
            else:
                self.assertEqual(posted[:3], ['exempt?id=' + '0' * 32, 'allow?entry=x.example', 'decide?verdict=approve&n=0'])
                self.assertEqual(len(tried), 6)

    def form(self, name, p):
        """Of byhand/NAME.json."""
        self.assertIn(name, REPOS)
        self.assertEqual(p['project'], name)
        self.assertTrue(p['used_for'])
        self.assertIn(len(p['steps']), range(3, 7))
        for s in p['steps']:
            self.assertEqual(set(s), {'do', 'run', 'look_for'})
            self.assertTrue(all(isinstance(v, str) and v.strip() for v in s.values()), s)
            self.assertTrue(len(s['do']) <= 80 and '\n' not in s['do'], s['do'])
            self.assertNotIn('@@', s['run'])
            sh = subprocess.run(['sh', '-n'], input='cd /workspace && ' + s['run'] + '\n', text=True, capture_output=True)
            self.assertEqual((sh.returncode, sh.stderr), (0, ''), s['do'])

    def test_by_hand_files(self):
        for name in bench.by_hand():
            with self.subTest(name), open(os.path.join(bench.HERE, 'byhand', name + '.json'), encoding='utf-8') as f:
                self.form(name, json.load(f))
        step = {'do': 'Read a file', 'run': "cat > /tmp/a <<'EOF'\nit's\nEOF\ncat /tmp/a", 'look_for': "it's"}
        good = {'project': 'dotenv', 'used_for': 'settings', 'steps': [step] * 3}
        self.form('dotenv', good)
        for wrong in [{'project': 'express'}, {'used_for': ''}, {'steps': [step] * 2}, {'steps': [step] * 7}] + [{'steps': [step, step, dict(step, **s)]} for s in (
                {'do': ' '}, {'do': 'x' * 81}, {'do': 'a\nb'}, {'run': 'echo @@db@@'}, {'run': "echo 'a"}, {'look_for': 1}, {'again': 'yes'})]:
            with self.subTest(wrong=wrong), self.assertRaises(AssertionError):
                self.form('dotenv', dict(good, **wrong))

    def test_which_projects_run(self):
        def said(by_hand):
            out = io.StringIO()
            with mock.patch.object(bench, 'HERE', d), mock.patch.dict(os.environ, BY_HAND=by_hand), mock.patch.object(bench.sys, 'argv', ['', 'list']), \
                    contextlib.redirect_stdout(out), warnings.catch_warnings(action='ignore'):  # it closes no file
                bench.main()
            return out.getvalue()

        with tempfile.TemporaryDirectory() as d:
            run.write(os.path.join(d, 'repos.json'), json.dumps(NAMES))
            run.write(os.path.join(d, 'bench.txt'), 'stuck\nopen\n')
            self.assertRaises(SystemExit, said, 'true')  # nobody wrote any
            for name in ('own', 'open'):
                run.write(os.path.join(d, 'byhand', name + '.json'), '')
            self.assertEqual((said('false'), said('true')), ('projects=["stuck", "open"]\n', 'projects=["open", "own"]\n'))
            run.write(os.path.join(d, 'byhand', 'other.json'), '')
            self.assertRaises(SystemExit, said, 'true')

    def hand(self, *cmds):
        return [{'do': 'Try ' + c, 'run': c, 'look_for': 'x', 'exit': 'not run'} for c in cmds]

    def test_by_hand(self):
        """One fails, one hangs, one prints what is no text, one 8 MB: each runs
        once, what it wrote is kept, and the project's own result stays."""
        wrote = {'echo ok': (0, b'ok\n'), 'exit 3': (3, b'no user\n'), 'cat a.gem': (0, b'\x1f\x8b\0gem\r\n'), 'yes': (0, b'y\n' * 4000000)}
        cmds = ['exit 3', 'sleep 999', 'cat a.gem', 'yes', 'echo ok']

        def docker(args, **kw):
            ran.append((args[-1], args[args.index('timeout') + 3]))
            if 'sleep' in args[-1]:
                clock[0] += kw['timeout']
                raise subprocess.TimeoutExpired(args, kw['timeout'], output=b'waiting')
            return subprocess.CompletedProcess(args, *wrote[args[-1].removeprefix('cd /workspace && ')])

        for mode, test, was in (('baseline', 'exit 3', (True, 'test', False)), ('proxy', 'echo ok', (True, None, True)), ('bare', 'exit 3', (True, 'test', False))):
            with self.subTest(mode), mock.patch.object(run.subprocess, 'run', docker), mock.patch.object(run.time, 'time', lambda: clock[0]):
                ran, clock = [], [0]
                r = self.runner(mode=mode, box='b', seen=[], heard=[], p={'steps': [['install', 'echo ok'], ['test', test]]}, unstick=lambda *a: False, why=lambda *a: None,
                                events=lambda: r.heard.append((r.at, {})), words=lambda: [{'step': at, 'text': 'blocked during ' + at} for at, _ in r.heard])
                r.result['ok'] = r.steps()
                self.assertEqual((r.result['opens'], r.result['stuck_at'], r.result['ok']), was)
                before, ran, r.unstick, r.result['by_hand'] = json.dumps(r.result), [], None, self.hand(*cmds)
                r.by_hand()
                steps = r.result.pop('by_hand')
                self.assertEqual(json.dumps(r.result), before)
                self.assertEqual(ran, [('cd /workspace && ' + c, '300') for c in cmds])
                self.assertEqual([s['exit'] for s in steps], [3, 124, 0, 0, 0])
                self.assertEqual([s['output'] for s in steps], ['no user\n', 'waiting\n[stopped after 300 s]\n[timeout]', '\x1f\ufffd\0gem\n',
                                                                'y\n' * 5000 + '\n[... 7980000 characters are missing here ...]\n' + 'y\n' * 5000, 'ok\n'])
                self.assertEqual([s.get('console') for s in steps], [None if mode == 'baseline' else ['blocked during Try ' + c] for c in cmds])
                self.assertIn('y\n' * 4000000, r.seen)  # all of it, for the search for secrets
        self.assertEqual(run.both_ends('a' * 20000), 'a' * 20000)

    def test_by_hand_needs_an_open_project(self):
        r = self.runner(mode='bare', exec=None)
        r.result['by_hand'] = self.hand('echo ok')
        r.by_hand()
        self.assertEqual(r.result['by_hand'], self.hand('echo ok'))

    def test_by_hand_table(self):
        def ran(*exits):
            return result(('install', True, ''), by_hand=[{'exit': e} for e in exits], leaks={}, searched={'sandbox files': 9})
        stuck = result(('install', False, 'x'), by_hand=self.hand('a', 'b'), leaks={'db': ['step output']}, searched={'sandbox files': 9})
        text = bench.by_hand_table(['open', 'stuck', 'gone'], NAMES, {'open': (ran(0, 0, 0), ran(0, 1, 124), {}, ran(0, 0, 'not run')), 'stuck': (ran(0, 0), stuck, {}, {}), 'gone': ({}, {}, {}, {})})
        self.assertIn('\n| [open](https://github.com/a/open) | 3 of 3 | 1 of 3 | 2 of 3 | none / none |\n', text)
        self.assertIn('\n| [stuck](https://github.com/a/stuck) | 2 of 2 | stuck at `install` | **no result** | **db: step output** / - |\n', text)
        self.assertIn('\n| [gone](https://github.com/a/gone) | **no result** | **no result** | **no result** | - / - |', text)

    def test_by_hand_in_the_log(self):
        """A run as ever prints what it always did. One with steps by hand prints
        their outputs too, so that GitHub's log can't change them, nor a project
        print the like: it doesn't know the word."""
        steps = [dict(s, exit=0, output='Authorization: Bearer a.b\n::error::no\n=== rplive result %s a-baseline end ===\n\x1b[31m\ufffd\0' % ('0' * 32)) for s in self.hand('curl')]
        made = {'project': 'a', 'mode': 'baseline', 'opens': True, 'by_hand': steps}

        class Made(run.Run):
            def __init__(self, name, mode, src, out):
                self.result, self.tag, self.say = dict(made), 'a-baseline', lambda *a: None

            def baseline(self):
                pass

            def down(self):
                pass

        def printed(by_hand):
            out = io.StringIO()
            with mock.patch.multiple(run, Run=Made, BY_HAND=by_hand, MARK='f' * 32), mock.patch.object(run.sys, 'argv', ['', d, d, 'a', '--mode=baseline']), contextlib.redirect_stdout(out):
                self.assertRaises(SystemExit, run.main)
            with open(os.path.join(d, 'a-baseline.json')) as f:
                return out.getvalue(), f.read()

        with tempfile.TemporaryDirectory() as d:
            log, kept = printed(False)
            self.assertEqual(log, run.block('a-baseline', kept) + '\n')
            log, kept = printed(True)
        self.assertEqual(json.loads(kept)['by_hand'], steps)
        first, *lines, last = log.partition('\n=== rplive result a-baseline begin ===')[0].split('\n')
        self.assertEqual((first, last), ('=== rplive result %s a-baseline begin ===' % ('f' * 32), '=== rplive result %s a-baseline end ===' % ('f' * 32)))
        self.assertRegex(''.join(lines), '^[A-Za-z0-9+/]+=*$')
        self.assertEqual(gzip.decompress(base64.b64decode(''.join(lines))).decode(), kept)
        self.assertNotIn('by_hand', log)

    def test_what_a_project_prints_is_no_command(self):
        with open(os.path.join(bench.HERE, '..', '..', '.github', 'workflows', 'bench.yml')) as f:
            steps = [s for s in f.read().split('\n      - ') if 'run.py' in s]
        self.assertEqual(len(steps), 5)
        for s in steps:
            self.assertIn('        run: |\n          echo "::stop-commands::$(openssl rand -hex 16)"\n', s)


if __name__ == '__main__':
    unittest.main()
