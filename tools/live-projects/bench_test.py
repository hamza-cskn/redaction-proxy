"""Tests of bench.py, repos.json and what run.py does for them, with invented
input: nothing is started. python3 tools/live-projects/bench_test.py"""
import json, os, re, unittest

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


if __name__ == '__main__':
    unittest.main()
