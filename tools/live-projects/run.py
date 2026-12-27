"""Opens real projects the way a user and an agent would, with and without
redaction proxy, and measures where each one gets stuck (docs/live-projects.md).

    python3 tools/live-projects/run.py SRC_DIR OUT_DIR [project ...] [--mode=baseline|proxy|both|answered|bare|paranoid|setup]

SRC_DIR/<project>/repo is a clone of the project (projects.py names the
repository); it is copied, never run on this machine: every command of the
project runs in a container. Fake secrets are generated per run. Docker
resources are named rplive-* (the launcher's rp-<repository>-*, after the
project's folder, as a user's are) and removed at the end of each run. Results
go to OUT_DIR/<project>-<mode>.json, with the console lines and every step's
output in OUT_DIR/<project>-<mode>.log.

baseline: the same image the sandbox is built from, with the same tools, on a
network with the project's services, no proxy. proxy: discover, then the
launcher (tools/live/launch, the code "redactproxy launch" runs) with the
policy a user writes for the services, the sandbox running the same steps.
When a step fails the harness does what the user at the console would: it
approves the requests that wait and allows the hosts the gateway blocked, and
counts each; it never approves anything the console does not ask about. With
UNATTENDED=1 nobody is at the console: what it would have been told is counted
the same way, but nothing is answered, no step is tried twice, and of the hosts
a project needs only its services are in the policy. answered: the same start
as with UNATTENDED=1, but somebody answers: it is for a project that stops
with nobody there, and tells what it takes. bare: nobody answers and nothing
is prepared: no tools for the sandbox, and the services run on this machine,
where the project's files call them localhost, as on a developer's computer;
the only lines in the policy are what that developer would type to open them
("databases", counted as "typed"), and the launcher stays running. paranoid: bare
in all of that, with the policy's "mode": "paranoid". setup: bare too, but
somebody says yes to the one question of the start, about what the project's
files ask for; so the policy opens no database, and after that answer nobody
says anything. "asked_at_start" has the question's lines, "friction" what would
still have to be answered later. A settings file that a step copies from its
template before anything else is there at the launch already: this user has
worked in the folder before. Then it checks that no generated secret is in what
the sandbox sees: its files, its processes' environment and command lines,
every step's output, and the proxy's log.

With BY_HAND=true a project that opened then gets the steps that somebody wrote
by hand (byhand/<project>.json), in the same box. They are there for what they
print, which somebody reads, and count for nothing in the project's result."""
import base64, glob, gzip, json, os, re, secrets, shlex, shutil, string, subprocess, sys, time, urllib.parse, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'live'))
import live  # noqa: E402
from live import Live, PROXY_IMAGE, ROOT, run, write  # noqa: E402
from projects import PROJECTS  # noqa: E402

BASE = os.environ.get('SANDBOX_BASE', 'redactproxy-opencode-base:2.2.7')
live.PROXY_IMAGE = PROXY_IMAGE = os.environ.get('PROXY_IMAGE', PROXY_IMAGE)
# The services' names on the network: "db" as in a project's Compose file, or
# with this suffix, as a development server's would be.
HOST_SUFFIX = os.environ.get('HOST_SUFFIX', '.rplive.internal')
# DB_ON_HOST=1 (proxy mode): the services run on this machine instead, their
# ports published on its loopback as "docker compose up db" does, and the
# project's files name them host.docker.internal (docs/opencode.md).
DB_ON_HOST = bool(os.environ.get('DB_ON_HOST'))
UNATTENDED = bool(os.environ.get('UNATTENDED'))
BY_HAND = os.environ.get('BY_HAND') == 'true'
# A word that the workflow makes up and writes into its log before anything of the
# project runs. Nothing here passes it on: a line that has it is no project's.
MARK = os.environ.pop('MARK', '')
UID, GID = os.getuid(), os.getgid()
# The modes with nothing prepared by hand.
AS_BARE = ('bare', 'paranoid', 'setup')
# The databases that the sandbox can use on this computer, by the service's image.
SANDBOX_DATABASES = ('postgres', 'mysql', 'mariadb', 'redis')
# The one project whose bare run also looks at how that way to them behaves.
CHECKED = 'conduit-realworld-example-app'
ALNUM = string.ascii_letters + string.digits
DEPS = ('.venv', 'node_modules', 'vendor', 'target', 'dist', 'tmp', 'log', '.git', '.bundle')


def rnd(n, alphabet=ALNUM):
    return ''.join(secrets.choice(alphabet) for _ in range(n))


def fake(kind):
    if kind.startswith('alnum'):
        return rnd(int(kind[5:]))
    if kind.startswith('hex'):
        return secrets.token_hex(int(kind[3:]) // 2)
    return {
        'django50': lambda: 'django-insecure-' + rnd(50, string.ascii_lowercase + string.digits + '-_'),
        'stripe': lambda: 'sk_test_51' + rnd(90),
        'laravelkey': lambda: 'base64:' + base64.b64encode(secrets.token_bytes(32)).decode(),
        'awsid': lambda: 'AKIA' + rnd(16, string.ascii_uppercase + '234567'),
        'awssecret': lambda: rnd(40, ALNUM + '/+'),
        'ghp': lambda: 'ghp_' + rnd(36),
        'sendgrid': lambda: 'SG.' + rnd(22, ALNUM + '-_') + '.' + rnd(43, ALNUM + '-_'),
    }[kind]()


def fill(text, S):
    return re.sub(r'@@(\w+)@@', lambda m: S[m.group(1)], text)


def seen_in(chunks, secrets):
    """The names of the secrets that stand in a stream, and its length: a
    sandbox with its dependencies can be gigabytes."""
    found, size, end = set(), 0, b''
    longest = max((len(v) for v in secrets.values()), default=1)
    for c in chunks:
        size += len(c)
        end += c
        found |= {k for k, v in secrets.items() if v.encode() in end}
        end = end[-longest:]
    return found, size


def limit(label):
    """How long a step may take, in seconds."""
    return 1800 if label.startswith('build') else 900


def last_lines(text, n=60, width=300):
    """The end of a long output, long lines cut: a failed image build ends
    with its whole command, which would push the reason out."""
    return '\n'.join(line[:width] for line in text.rstrip().splitlines()[-n:])


def block(tag, result):
    """The result as the log has it, for a program to cut out: the last such
    pair of lines is the harness's own, whatever a project printed before."""
    # GitHub's log hides what follows "Bearer ", the quote behind it too.
    return '=== rplive result %s begin ===\n%s\n=== rplive result %s end ===' % (tag, result.replace('Bearer ', 'Bearer\\u0020'), tag)


def whole(tag, result):
    """The result for a program to cut out exactly as it is: GitHub's log hides
    what looks like a secret and rewrites what looks like an error, so packed and
    in base64 (base64 -d | gunzip). MARK is in the lines around it: a project can
    print such lines too, also in a later mode, but not with that word."""
    return block('%s %s' % (MARK, tag), base64.encodebytes(gzip.compress(result.encode())).decode().rstrip())


def both_ends(text, most=20000):
    """A long output's beginning and end, and between them how much is missing."""
    n = most // 2
    return text if len(text) <= most else '%s\n[... %d characters are missing here ...]\n%s' % (text[:n], len(text) - 2 * n, text[-n:])


def flat(text):
    return re.sub(r'\s+', '', text)


def to_open(p):
    """What a user would type "allow" for when the project's databases run on
    their own computer: localhost:PORT for each the sandbox has a protocol for."""
    out = []
    for h in p.get('db_hosts', []):
        m = re.match(r'@@h_(\w+)@@:(\d+)$', h)
        if m and p['services'][m.group(1)]['image'].split(':')[0].split('/')[-1] in SANDBOX_DATABASES:
            out.append('localhost:' + m.group(2))
    return out


def worked_in(p):
    """The recipe for a folder that its user has worked in before. What a step
    copies first within the project, as its README says ("cp config.example.js
    config.js"), is there before the launch, as what "copy" names is, and the
    step doesn't do it again."""
    copy, steps = dict(p.get('copy', {})), []
    for s in p['steps']:
        while s[0] != 'serve' and (m := re.match(r'cp ([^\s/]\S*) ([^\s/]\S*)(?: && |$)', s[1])):
            copy[m.group(2)] = m.group(1)
            s = [s[0], s[1][m.end():], *s[2:]]
        if s[1]:
            steps.append(s)
    return dict(p, copy=copy, steps=steps)


def question(said):
    """The lines of the start's one question, each with its number, as
    "redactproxy launch" printed them, and the one that says how many more the
    next start asks about."""
    m = re.search(r"^Before the sandbox starts\. This project's files ask for .*?^Open them\?", said, re.M | re.S)
    return re.findall(r'^ *(\d+ .*|There are \d+ more, .*)$', m.group(0), re.M) if m else []


# In the sandbox, for a database that is gone: connect, say that nothing more
# comes, and read to the end. A connect that is refused brings nothing either.
NOTHING_COMES = """import socket, sys
try:
    s = socket.create_connection(('localhost', 5432), 5)
except ConnectionRefusedError:
    print('refused at connect: 0 bytes')
    sys.exit()
s.settimeout(10)
n = 0
try:
    s.shutdown(socket.SHUT_WR)
    while True:
        b = s.recv(4096)
        if not b:
            break
        n += len(b)
except ConnectionError as e:
    print(type(e).__name__)
print(n, 'bytes')
sys.exit(n > 0)
"""
# And within 5 s a new connect is refused.
REFUSED = """import socket, sys, time
end = time.time() + 5
while True:
    try:
        socket.create_connection(('localhost', 5432), 1).close()
        said = 'connected'
    except OSError as e:
        said = type(e).__name__
    if said == 'ConnectionRefusedError' or time.time() > end:
        break
    time.sleep(0.2)
print(said)
sys.exit(said != 'ConnectionRefusedError')
"""


def fill_all(v, S):
    if isinstance(v, str):
        return fill(v, S)
    if isinstance(v, list):
        return [fill_all(x, S) for x in v]
    if isinstance(v, dict):
        return {k: fill_all(x, S) for k, x in v.items()}
    return v


class Run:
    def __init__(self, name, mode, src, out):
        self.name, self.mode, self.p = name, mode, worked_in(PROJECTS[name]) if mode == 'setup' else PROJECTS[name]
        self.alone = UNATTENDED and mode != 'answered' or mode in AS_BARE
        self.on_host = mode in AS_BARE or DB_ON_HOST and mode != 'baseline'
        self.out = out
        # A new directory each run: Docker Desktop may still know a removed one.
        self.dir = os.path.join(out, 'runs', '%s-%s-%d' % (name, mode, time.time()))
        os.makedirs(self.dir)
        # The folder has the name that "git clone" gives it: the proxy takes that
        # for the project's own name, and doesn't hide it.
        self.ws = os.path.join(self.dir, 'rplive-%s-ws' % name, os.path.basename(self.p['repo']))
        self.S = {k: fake(v) for k, v in self.p['secrets'].items()}
        # A key that every browser gets (Stripe's pk_test_) is none either.
        self.secrets = {k: v for k, v in self.S.items() if k not in self.p.get('published', ())}
        # Not secrets: a path and the services' host names, for the templates.
        self.S['ws'] = self.ws
        for alias in self.p.get('services', {}):
            self.S['h_' + alias] = 'localhost' if mode in AS_BARE else 'host.docker.internal' if self.on_host else alias + HOST_SUFFIX
        self.tag = '%s-%s%s' % (name, mode, '-dbonhost' if self.on_host and mode not in AS_BARE else '')
        self.log = open(os.path.join(out, self.tag + '.log'), 'w')
        self.seen = []  # everything the sandbox printed
        self.result = {'project': name, 'mode': mode, 'steps': [], 'friction': [], 'ok': False, 'opens': False, 'stuck_at': None}
        if BY_HAND:  # a step that ran has its exit code there
            with open(os.path.join(HERE, 'byhand', name + '.json'), encoding='utf-8') as f:
                self.result['by_hand'] = [dict(s, exit='not run') for s in json.load(f)['steps']]
        # The workspace as the user has it: the clone, with their files.
        shutil.copytree(os.path.join(src, name, 'repo'), self.ws, symlinks=True)
        for dst, frm in self.p.get('copy', {}).items():
            for f in glob.glob(os.path.join(self.ws, frm)) or [os.path.join(self.ws, frm)]:
                shutil.copy(f, os.path.join(self.ws, dst))
        for path, text in self.p.get('files', {}).items():
            write(os.path.join(self.ws, path), fill(text, self.S))
        for path, edits in self.p.get('edit', {}).items():
            f = os.path.join(self.ws, path)
            text = open(f).read()
            for a, b in edits:
                if a not in text:
                    sys.exit('%s: %s has no %r' % (name, path, a))
                text = text.replace(a, fill(b, self.S), 1)
            write(f, text)
        self.services = fill_all(self.p.get('services', {}), self.S)
        self.heard = []  # (step, event) of the console

    def say(self, *a):
        line = ' '.join(str(x) for x in a)
        print('[%s %s] %s' % (self.name, self.mode, line), flush=True)
        self.log.write(line + '\n')
        self.log.flush()

    def tools(self):
        return '\n'.join(self.p.get('tools', []))

    # --- the steps, the same in both modes -----------------------------------
    def exec(self, cmd, timeout=900, detach=False, env=()):
        """Runs cmd in the box; returns (exit code, what it wrote, both streams
        as they came). A project can write any bytes."""
        sh = ['sh', '-c', 'cd /workspace && ' + cmd]
        if not detach:  # inside, so that what the command started ends with it
            sh = ['timeout', '-k', '10', str(timeout)] + sh
        args = ['docker', 'exec'] + (['-d'] if detach else []) + [a for kv in env for a in ('-e', kv)] + [self.box] + sh
        t0 = time.time()
        try:
            r = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout + 60)
            out, rc = r.stdout, r.returncode
        except subprocess.TimeoutExpired as e:
            out, rc = e.stdout or b'', 124
        out = out.decode(errors='replace').replace('\r\n', '\n').replace('\r', '\n')
        if rc in (124, 137) and time.time() - t0 >= timeout:
            out += '\n[stopped after %d s]\n[timeout]' % timeout
        self.seen.append(out)
        return rc, out

    def step(self, s):
        """Runs one step; returns (ok, output)."""
        if s[0] == 'serve':
            _, label, cmd, probe = s
            self.exec('kill $(cat /tmp/rplive-server.pid 2>/dev/null) 2>/dev/null; sleep 1; true')
            self.exec('echo $$ > /tmp/rplive-server.pid && exec sh -c "$RPCMD" > /tmp/rplive-server.log 2>&1', detach=True, env=['RPCMD=' + cmd])
            end = time.time() + 300
            while True:
                rc, out = self.exec(probe, timeout=60)
                if rc == 0:
                    return True, out
                _, alive = self.exec('kill -0 $(cat /tmp/rplive-server.pid) 2>/dev/null && echo alive || echo dead')
                if time.time() > end or 'dead' in alive:
                    _, log = self.exec('tail -c 4000 /tmp/rplive-server.log')
                    return False, out + '\n--- server log ---\n' + log
                time.sleep(3)
        label, cmd, *want = s
        rc, out = self.exec(cmd, timeout=limit(label))
        self.rc = rc
        lacks = self.lacks(cmd, out, *want) if rc == 0 and want else ''
        return rc == 0 and not lacks, out + lacks

    def lacks(self, cmd, out, want):
        """What a step that exits 0 didn't print ("says") or have curl write
        to a file ("body") and should have: curl exits 0 for a 500 too."""
        body = ''.join(self.exec('cat ' + f)[1] for f in re.findall(r'-o (/tmp/\S+)', cmd))
        miss = [w for k, text in (('says', out), ('body', body)) for w in want.get(k, []) if flat(w) not in flat(text)]
        return '\n%s\n--- it ended with 0, but this is not in what it wrote: %s' % (body[-3000:], ' | '.join(miss)) if miss else ''

    def label(self, s):
        return s[1] if s[0] == 'serve' else s[0]

    def steps(self):
        serving = False
        for s in fill_all(self.p['steps'], self.S):
            label, tries, first, t0 = self.label(s), 0, None, time.time()
            if self.mode in AS_BARE and label in self.p.get('bare_leaves_out', ()):
                self.result.setdefault('left_out', []).append(label)
                self.say('--- step %s: left out, it needs what only the recipe\'s own image has' % label)
                continue
            self.at, self.rc = label, None
            self.step_seq = getattr(self, 'after', 0)
            while True:
                tries += 1
                ok, out = self.step(s)
                keep = 6000 if ok or not label.startswith('test') else 400000  # which tests failed, and how
                self.say('--- step %s (try %d): %s\n%s' % (label, tries, 'ok' if ok else 'FAILED', out[-keep:]))
                if not ok and first is None and s[0] != 'serve' and s[2:] and s[2].get('again') and not out.endswith('[timeout]'):
                    first = out[-4000:]  # nobody answered anything yet
                    continue
                if ok or tries >= 6 or out.endswith('[timeout]') or not self.unstick(label, out):
                    break
                time.sleep(3)  # the projection writes the files an "fp" changed anew
            entry = {'step': label, 'ok': ok, 'tries': tries, 'seconds': round(time.time() - t0, 1),
                     'tail': '' if ok else '\n'.join(out.splitlines()[-30:])[-4000:]}
            if first is not None:
                entry['first_try'] = first
            self.result['steps'].append(entry)
            serving = serving or s[0] == 'serve'
            if not ok:
                self.why(entry, serving and s[0] != 'serve' and not label.startswith('test'))
            if ok and self.mode != 'baseline':
                self.events()  # blocked on the way but not stuck (a mirror Maven tries): kept for a step that fails
            if not ok and label.startswith('test'):  # a project can open and its tests fail
                self.result['stuck_at'] = self.result['stuck_at'] or label
            elif not ok:
                self.result['stuck_at'] = label
                return False
        self.result['opens'] = True
        return not self.result['stuck_at']

    def by_hand(self):
        """The steps that somebody wrote by hand, if the project opened: each once,
        whatever became of the one before, and nobody answers."""
        steps = self.result.get('by_hand', []) if self.result['opens'] else []
        sandbox = steps and self.mode != 'baseline'
        if sandbox:
            self.events()  # what came before is not theirs
        for s in steps:
            self.at, self.heard, t0 = s['do'], [], time.time()
            rc, out = self.exec(s['run'], timeout=300)
            s.update(exit=rc, seconds=round(time.time() - t0, 1), output=both_ends(out))
            self.say('--- by hand: %s: exit code %d\n%s' % (s['do'], rc, s['output']))
            if sandbox:
                self.events()
                s['console'] = [c['text'] for c in self.words()]

    def why(self, entry, server):
        """Beside a failed step: its exit code, what is known about memory,
        and what the server wrote, if the step asked one."""
        if self.rc is not None:  # a serve step has none of its own
            entry['exit'] = self.rc
        if server:
            entry['server_log'] = self.exec('tail -c 4000 /tmp/rplive-server.log', timeout=60)[1]
            self.say('--- the server wrote last\n' + entry['server_log'])
        if getattr(self, 'box', None):
            entry['memory'] = self.memory()
        self.say('--- exit code %s\n%s' % (entry.get('exit', '-'), entry.get('memory', '')))

    def memory(self):
        """Of the computer and of the box: a test that ends with "Killed"."""
        ask = (['free', '-m'],
               ['docker', 'inspect', '-f', 'box: limit={{.HostConfig.Memory}} oom_killed={{.State.OOMKilled}} running={{.State.Running}}', self.box],
               ['docker', 'exec', self.box, 'sh', '-c', 'cd /sys/fs/cgroup && grep . memory.max memory.current memory.peak memory.events'])
        out = []
        for cmd in ask:
            try:
                r = subprocess.run(cmd, capture_output=True, text=True, errors='replace', timeout=60)
                out.append(r.stdout + r.stderr)
            except (OSError, subprocess.TimeoutExpired) as e:
                out.append('%s: %s' % (cmd[0], e))
        return ''.join(out).rstrip()

    # --- baseline --------------------------------------------------------------
    def baseline(self):
        tag = 'rplive-p-%s-plain:latest' % self.name
        df = ('FROM %s\nUSER root\n%s\nRUN mkdir -p /home/sandbox && chown %d:%d /home/sandbox && '
              "(grep -q '^[^:]*:[^:]*:%d:' /etc/passwd || echo 'sandbox:x:%d:%d::/home/sandbox:/bin/sh' >> /etc/passwd)\n"
              'ENV HOME=/home/sandbox\nUSER %d:%d\n') % (BASE, self.tools(), UID, GID, UID, UID, GID, UID, GID)
        write(os.path.join(self.dir, 'plain', 'Dockerfile'), df)
        t0 = time.time()
        r = run('docker', 'build', '--progress=plain', '-t', tag, os.path.join(self.dir, 'plain'), check=False, errors='replace')
        if r.returncode:
            sys.exit('the image did not build; it wrote last:\n' + last_lines(r.stdout + r.stderr))
        self.result['image_seconds'] = round(time.time() - t0, 1)
        net = 'rplive-p-%s-net' % self.name
        self.cleanup = [['docker', 'network', 'rm', net]]
        run('docker', 'network', 'create', net)
        self.run_services(net=net)
        self.box = 'rplive-p-%s-app' % self.name
        self.cleanup.insert(0, ['docker', 'rm', '-f', self.box])
        run('docker', 'run', '-d', '--name', self.box, '--network', net, '-v', self.ws + ':/workspace', '-w', '/workspace', tag, 'sleep', 'infinity')
        self.result['setup_seconds'] = round(time.time() - t0, 1)
        self.result['ok'] = self.steps()
        self.result['memory'] = self.memory()  # memory.peak: the most the steps took
        self.by_hand()

    def run_services(self, net=None, ports=None):
        """The services as containers of their own: on net under their
        names, or with their ports published on this machine's loopback."""
        for alias, svc in self.services.items():
            c = 'rplive-p-%s-%s' % (self.name, alias)
            self.cleanup.insert(0, ['docker', 'rm', '-f', '-v', c])
            args = ['docker', 'run', '-d', '--name', c]
            if net:
                args += ['--network', net, '--network-alias', self.S['h_' + alias]]
            if ports:
                args += ['-p', '127.0.0.1:%s:%s' % (ports[alias], ports[alias])]
            for k, v in svc.get('environment', {}).items():
                args += ['-e', '%s=%s' % (k, v)]
            for v in svc.get('volumes', []):
                args += ['-v', v]
            run(*(args + [svc['image']] + svc.get('command', [])))
        self.ready(lambda alias: 'rplive-p-%s-%s' % (self.name, alias))

    def ready(self, container):
        for alias, svc in self.services.items():
            end = time.time() + 180
            while run('docker', 'exec', container(alias), *svc['ready'], check=False).returncode:
                if time.time() > end:
                    sys.exit('%s did not come up' % alias)
                time.sleep(2)

    # --- proxy -------------------------------------------------------------------
    def answered(self):
        self.proxy()

    def bare(self):
        self.proxy()

    def paranoid(self):
        self.proxy()

    def setup(self):
        self.proxy()

    def proxy(self):
        bin_ = os.path.join(self.out, 'redactproxy')
        r = run(bin_, 'discover', '-workspace', self.ws, '-out', os.path.join(self.dir, 'declared.json'), check=False)
        self.say('--- discover\n' + r.stdout + r.stderr)
        found = json.load(open(os.path.join(self.dir, 'declared.json'))) if os.path.exists(os.path.join(self.dir, 'declared.json')) else []
        os.remove(os.path.join(self.dir, 'declared.json')) if os.path.exists(os.path.join(self.dir, 'declared.json')) else None
        planted = set(self.secrets.values())
        self.result['discover'] = {'found': len(found), 'planted_found': sorted(k for k, v in self.secrets.items() if v in found),
                                   'planted_missed': sorted(k for k, v in self.secrets.items() if v not in found),
                                   'not_planted': [v for v in found if v not in planted and not any(v in p for p in planted)],
                                   'lines': [l for l in r.stdout.splitlines() if '\t' in l]}
        policy = json.load(open(os.path.join(ROOT, 'deploy', 'default-policy.json')))
        hosts = [fill(h, self.S) for h in self.p.get('db_hosts', [])] if self.mode not in AS_BARE else []
        policy['allow'] += hosts
        policy['uninspected'] = sorted({h.split(':')[0] for h in hosts})
        if self.mode == 'paranoid':
            policy['mode'] = 'paranoid'
        if self.mode in AS_BARE:  # nothing opens by itself: the user's word
            policy['databases'] = to_open(self.p) if self.mode != 'setup' else []
            self.result['typed'] = len(policy['databases'])
        extra = {'services': {}}
        self.cleanup = []
        if self.on_host:
            self.run_services(ports={m.group(1): m.group(2) for h in self.p.get('db_hosts', []) for m in [re.match(r'@@h_(\w+)@@:(\d+)', h)]})
        for alias, svc in self.services.items():
            if self.on_host:
                break
            s = {k: v for k, v in svc.items() if k != 'ready'}
            s['networks'] = {'default': {'aliases': [self.S['h_' + alias]]}}
            extra['services']['rplive-%s' % alias] = s
        self.result['setup'] = ['policy: %s' % ', '.join(hosts)] if hosts else []
        # Hosts the project's packages are downloaded from as archives: the
        # user writes them under "registries" (and "allow") before launch.
        if self.p.get('registries') and self.mode == 'proxy' and not self.alone:
            policy['allow'] += self.p['registries']
            policy['registries'] += self.p['registries']
            self.result['setup'].append('policy registries: %s' % ', '.join(self.p['registries']))
        dockerfile = None
        if self.tools() and self.mode not in AS_BARE:
            dockerfile = os.path.join(self.dir, 'sandbox.Dockerfile')
            write(dockerfile, self.tools() + '\n')
            self.result['setup'].append('-sandbox-dockerfile: %d line(s)' % len(self.p['tools']))
        t = Live('p-' + self.name, 7600 + sorted(PROJECTS).index(self.name))
        shutil.rmtree(t.dir, ignore_errors=True)
        t.dir, t.ws, t.sandbox_base = self.dir, self.ws, BASE
        self.t = t
        t0 = time.time()
        try:
            # Tools by hand or by the launcher, never both: so it shows which does what.
            t.up(policy, extra, sandbox_dockerfile=dockerfile, no_tools=self.mode not in AS_BARE, stay=self.mode in AS_BARE,
                 setup='y' if self.mode == 'setup' else None)
        except SystemExit as e:
            self.result['stuck_at'] = 'launch'
            text = str(e)[-3000:]
            log = os.path.join(self.dir, 'state', 'launch.log')  # has what a failed build wrote
            if os.path.exists(log):
                with open(log, errors='replace') as f:
                    text += '\n--- launch.log ends with ---\n' + last_lines(f.read())
            self.result['launch_error'] = text
            self.say('--- launch failed\n' + text)
            self.at_start(str(e))
            return
        self.result['setup_seconds'] = round(time.time() - t0, 1)
        self.say('--- launched\n' + t.said)
        self.at_start(t.said)
        self.result['tools'] = [l.strip() for l in t.said.splitlines() if re.match(r'This project needs |The sandbox (is without|has) |Missing in the sandbox|\s+\d+ of \d+  ', l)]
        self.box = t.container('sandbox')
        if os.environ.get('KEEP'):  # to read the store while debugging a kept run
            write(os.path.join(self.dir, 'store-key'), t.store_key, 0o600)
        # What the self-test dialed is no news (the launcher's Watch skips it too).
        self.after = json.loads(self.get('status'))['seq']
        self.blocked = {}  # destination -> the console's advice
        if not self.on_host:
            self.ready(lambda alias: t.container('rplive-' + alias))
        if self.mode in AS_BARE:
            self.result['databases'] = self.databases()
        if self.mode == 'setup':  # one that no file names isn't asked about, and the console hears of no try to reach it
            self.result['friction'] += [{'kind': 'allow', 'host': a, 'step': 'launch'} for a in to_open(self.p) if a not in self.result['databases']['opened']]
        self.result['ok'] = self.steps()
        self.result['memory'] = self.memory()  # memory.peak: the most the steps took
        self.result['refused'] = sorted(self.blocked)
        self.result['console'] = self.words()
        self.by_hand()
        self.leaks()
        if self.mode in AS_BARE and self.name == CHECKED:  # last: it ends the launcher
            self.result['database_checks'] = self.database_checks()

    def at_start(self, said):
        """In the mode "setup": what the start asked, and what became of it by
        the launcher's own word (launch.json)."""
        if self.mode != 'setup':
            return
        kept, f = {}, os.path.join(self.dir, 'state', 'launch.json')
        if os.path.exists(f):
            with open(f) as file:
                kept = json.load(file)
        self.result['asked_at_start'] = question(said)
        self.result['opened_at_start'] = {k: kept[k] for k in ('downloads', 'ignored_files', 'databases', 'allow', 'show_real_values_in') if kept.get(k)}
        self.result['left_closed'] = kept.get('closed', [])

    def databases(self):
        """What the console knows of databases: "named" are those the project's
        files name (the only ones it can say a kind of), "opened" those the
        sandbox can use, "up" those of them that answer."""
        all_ = json.loads(self.t.console('databases') or 'null') or []
        at = lambda d: '%s:%s' % (d['host'], d['port'])
        return {'named': [at(d) for d in all_ if d.get('kind')], 'opened': [at(d) for d in all_ if d.get('open')],
                'up': [at(d) for d in all_ if d.get('up')],
                'said': [l for l in self.t.said.splitlines() if re.match(r"(The sandbox can use the database at|The project's files name a database)", l)]}

    def database_checks(self):
        """Once, in real containers: the way from the sandbox's localhost to a
        database here. Each entry is what was tried, whether it did what it
        should, and what it wrote. None of it counts for the project."""
        out = {}

        def check(key, cmd, good):
            rc, said = self.exec(cmd, timeout=60)
            out[key] = {'ok': bool(good(rc, said)), 'exit': rc, 'said': said[-400:]}

        connect = 'python3 -c "import socket; socket.create_connection((\'localhost\', 5432), 5)"'
        works = lambda rc, said: rc == 0

        def gone(key):
            check(key + ' nothing comes', 'python3 -c ' + shlex.quote(NOTHING_COMES), works)
            check(key + ' refused after the first', 'python3 -c ' + shlex.quote(REFUSED), works)

        db = 'rplive-p-%s-db' % self.name
        curl = 'curl -sS --noproxy "*" -m 5 '
        listener = None
        try:
            check('a connects', connect, works)
            run('docker', 'stop', db)
            time.sleep(2)
            gone('b')
            run('docker', 'start', db)
            time.sleep(3)
            check('b connects after start', connect, works)
            self.events()  # what came before is not this check's
            check('c no answer to http', curl + 'http://localhost:5432/', lambda rc, said: rc != 0)
            time.sleep(1)
            lines = [json.dumps(e) for e in self.events() if 'it is not the protocol of the database' in json.dumps(e)]
            out['c console says why'] = {'ok': bool(lines), 'said': lines[:1]}
            empty = os.path.join(self.dir, 'empty')
            os.makedirs(empty, exist_ok=True)
            listener = subprocess.Popen([sys.executable, '-I', '-m', 'http.server', '--bind', '127.0.0.1', '8099', '--directory', empty],
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(2)
            with urllib.request.urlopen('http://127.0.0.1:8099/', timeout=5) as resp:  # it is there, here
                out['d listens here'] = {'ok': resp.status == 200}
            check('d other port refused', curl + 'http://localhost:8099/', lambda rc, said: rc == 7)
            check('d no answer at 192.0.2.2', curl + 'http://192.0.2.2:8099/', lambda rc, said: rc != 0)
            self.t.stop()
            time.sleep(2)
            gone('g')
        except (Exception, SystemExit) as e:  # the project's result stands without this
            out['error'] = str(e)[-1000:]
        finally:
            if listener:
                listener.kill()
                listener.wait()
        self.say('--- database checks\n' + json.dumps(out, indent=2))
        return out

    def events(self):
        """The console's lines since the last call (as "redactproxy launch" prints them)."""
        req = urllib.request.Request('http://127.0.0.1:%d/__redactproxy/events?after=%d' % (self.t.port, self.after),
                                     headers={'Authorization': 'Bearer ' + self.t.token})
        evs = []
        try:
            with urllib.request.urlopen(req, timeout=2) as resp:
                for line in resp:
                    line = line.decode().strip()
                    if line.startswith('data: '):
                        e = json.loads(line[6:])
                        self.after = max(self.after, e.get('seq', 0))
                        evs.append(e)
        except Exception:
            pass  # the stream stays open: the timeout ends the read
        for e in evs:
            self.say('console: %s' % json.dumps(e, sort_keys=True))
            self.heard.append((self.at, e))
            if e.get('face') == 'gateway' and e.get('dest'):
                self.blocked.setdefault(e['dest'], (e.get('detail') or '', e.get('seq', 0)))
        return evs

    def words(self):
        """What the console showed during the steps, as "redactproxy launch" words it."""
        r = run(self.t.launcher, 'words', input=''.join(json.dumps(e) + '\n' for _, e in self.heard))
        return [{'step': at, 'text': json.loads(line)} for (at, _), line in zip(self.heard, r.stdout.splitlines())]

    def answer(self, path):
        """Types it at the console, unless nobody is there; tells whether it did."""
        if not self.alone:
            self.post(path)
        return not self.alone

    def post(self, path, method='POST'):
        req = urllib.request.Request('http://127.0.0.1:%d/__redactproxy/%s' % (self.t.port, path), data=b'' if method == 'POST' else None,
                                     method=method, headers={'Authorization': 'Bearer ' + self.t.token})
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.read().decode()

    def get(self, path):
        return self.post(path, 'GET')

    def unstick(self, label, out):
        if self.mode == 'baseline':
            return False
        did = False
        # A marker in an error that stands for no secret of the user's: the
        # user reads the error, "show"s the marker and says "fp" to it.
        # (Composer wraps a long marker over lines: read the output without its spaces.)
        shown = set(re.findall(r'__redacted_[a-z0-9_]*?_([0-9a-f]{32})__', re.sub(r'\s+', '', out)))
        if self.alone:  # to read the error by: stand-ins too
            shown |= set(re.findall(r'h[0-9a-f]{16}\.redacted\.test|198\.19\.\d+\.\d+|[\w.+-]+@redacted\.example\.com', out))
        for mid in sorted(shown)[:40]:
            if mid in [f.get('marker') for f in self.result['friction']]:
                continue
            try:
                v = json.loads(self.get('value?id=' + urllib.parse.quote(mid)))
            except Exception:
                continue
            if v['value'] not in self.S.values():
                did = self.answer('exempt?id=' + mid) or did
                self.result['friction'].append({'kind': 'fp', 'marker': mid, 'type': v['type'], 'value': v['value'][:80], 'origin': v['origin'], 'step': label})
        # The console's lines about blocked connections, this step's and
        # earlier ones' (an install that went on without a download).
        self.events()
        for dest, (detail, seq) in self.blocked.items():
            # One the error names, or one blocked while this step ran: what
            # the user would connect with the failure.
            if dest.rsplit(':', 1)[0] not in out and seq <= self.step_seq:
                continue
            m = re.search(r'to allow it, type: allow (\S+)', detail)
            if m and m.group(1) not in [f.get('host') for f in self.result['friction'] if f['kind'] == 'allow']:
                did = self.answer('allow?entry=' + m.group(1)) or did
                self.result['friction'].append({'kind': 'allow', 'host': m.group(1), 'step': label})
            elif not m and dest not in [f.get('dest') for f in self.result['friction']]:
                self.result['friction'].append({'kind': 'blocked', 'dest': dest, 'detail': detail, 'step': label})
        for p in self.t.pending():
            did = self.answer('decide?verdict=approve&n=%d' % p['n']) or did
            self.result['friction'].append({'kind': 'approve', 'host': p.get('host') or p.get('Host'), 'type': p.get('type') or p.get('Type'),
                                            'position': p.get('position') or p.get('Position'), 'step': label})
        return did

    def leaks(self):
        """No generated secret in anything the sandbox sees or printed, or in the proxy's log."""
        found = {}
        tar = ['docker', 'exec', self.box, 'sh', '-c', 'cd / && tar -cf - "$@" 2>/dev/null; true', 'sh']
        files = subprocess.Popen(tar + ['workspace', 'home/sandbox', 'tmp'], stdout=subprocess.PIPE).stdout
        view = os.path.join(self.dir, 'view.tar')
        with open(view, 'wb') as f:
            subprocess.run(tar + ['--anchored'] + ['--exclude=workspace/' + d for d in DEPS] + ['workspace'], stdout=f)
        procs = subprocess.run(['docker', 'exec', self.box, 'sh', '-c',
                                'for p in /proc/[0-9]*; do cat $p/environ $p/cmdline 2>/dev/null; echo; done'], capture_output=True).stdout
        blobs = {'sandbox files': iter(lambda: files.read(1 << 20), b''), 'sandbox processes': [procs], 'step output': ['\n'.join(self.seen).encode()],
                 'proxy log': [self.t.logs('proxy').encode()]}
        self.result['searched'] = {}  # bytes: 0 is a sandbox that is gone, not one without a leak
        for where, chunks in blobs.items():
            names, self.result['searched'][where] = seen_in(chunks, self.secrets)
            for k in names:
                found.setdefault(k, []).append(where)
        self.result['leaks'] = found
        self.result['fp_markers'] = self.false_positives(view)
        os.remove(view)

    def false_positives(self, view):
        """Files of the project whose sandbox copy holds more stand-ins than
        the generated secrets they hold on disk: something else was hidden."""
        import tarfile
        out = []
        with tarfile.open(view) as tar:
            for m in tar:
                if not m.isfile() or not m.name.startswith('workspace/'):
                    continue
                rel = m.name[len('workspace/'):]
                if rel.split('/')[0] in DEPS or not os.path.isfile(os.path.join(self.ws, rel)):
                    continue
                seen = tar.extractfile(m).read().decode(errors='replace')
                n = len(re.findall(r'__redacted_[a-z0-9_]+__|h[0-9a-f]{6,}\.redacted\.test|\b198\.19\.\d+\.\d+\b', seen))
                if not n:
                    continue
                real = open(os.path.join(self.ws, rel), errors='replace').read()
                mine = sum(real.count(v) for v in self.secrets.values())
                if n > mine:
                    kinds = sorted(set(re.findall(r'__redacted_([a-z0-9]+(?:_[a-z]+)?)_[0-9a-f]+__', seen)))
                    out.append({'file': rel, 'stand_ins': n, 'generated_secrets': mine, 'types': kinds})
        return out

    def down(self):
        if os.environ.get('KEEP'):
            print('kept: %s; remove with: %s down' % (self.dir, ' '.join(getattr(getattr(self, 't', None), 'args', []))))
            return
        if self.mode != 'baseline' and getattr(self, 't', None):
            self.t.down()
        for c in getattr(self, 'cleanup', []):
            subprocess.run(c, capture_output=True)
        shutil.rmtree(self.dir, ignore_errors=True)


def main():
    args = [a for a in sys.argv[1:] if not a.startswith('--')]
    mode = next((a.split('=', 1)[1] for a in sys.argv[1:] if a.startswith('--mode=')), 'both')
    src, out = os.path.abspath(args[0]), os.path.abspath(args[1])
    names = args[2:] or sorted(PROJECTS)
    os.makedirs(out, exist_ok=True)
    trouble = 0
    if mode != 'baseline':
        run('go', 'build', '-o', os.path.join(out, 'redactproxy'), './cmd/redactproxy', cwd=ROOT)
        if not os.environ.get('SKIP_PROXY_BUILD'):
            print('building', PROXY_IMAGE)
            run('docker', 'build', '-q', '-t', PROXY_IMAGE, ROOT)
    for name in names:
        for m in (('baseline', 'proxy') if mode == 'both' else (mode,)):
            r = Run(name, m, src, out)
            t0 = time.time()
            try:
                getattr(r, m)()
            except SystemExit as e:  # an image that isn't built, a service that doesn't come up: not the project's doing
                r.result['error'], trouble = str(e)[-20000:], 1
                r.say('--- the harness failed\n' + str(e))
            finally:
                r.result['wall_seconds'] = round(time.time() - t0, 1)
                text = json.dumps(r.result, indent=2)
                with open(os.path.join(out, r.tag + '.json'), 'w') as f:  # first: a run that is stopped has seconds left
                    f.write(text)
                if BY_HAND:  # their outputs would break the JSON that the log shows
                    print(whole(r.tag, text), flush=True)
                    text = json.dumps({k: v for k, v in r.result.items() if k != 'by_hand'}, indent=2)
                print(block(r.tag, text), flush=True)
                r.down()
                r.say('RESULT ' + json.dumps({k: r.result.get(k) for k in ('ok', 'stuck_at', 'wall_seconds', 'friction', 'leaks')}))
    sys.exit(trouble)


if __name__ == '__main__':
    main()
