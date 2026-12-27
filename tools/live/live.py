"""Shared helpers of the live harnesses: build the images, generate fake
secrets and certificates, launch, drive the console, check, clean up.

Everything a run needs is generated in a temporary directory and removed at
the end; Docker resources are named rplive-* (the launcher names its own
containers after the workspace directory, rp-rplive-*)."""
import json, os, secrets, shutil, string, subprocess, sys, tempfile, time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PROXY_IMAGE = 'rplive-proxy:latest'
ALNUM = string.ascii_letters + string.digits


def rnd(n):
    return ''.join(secrets.choice(ALNUM) for _ in range(n))


def run(*cmd, check=True, **kw):
    kw.setdefault('capture_output', True)
    kw.setdefault('text', True)
    r = subprocess.run(cmd, check=False, **kw)
    if check and r.returncode:
        sys.exit('FAILED: %s\n%s%s' % (' '.join(cmd), r.stdout, r.stderr))
    return r


def write(path, text, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w') as f:
        f.write(text)
    os.chmod(path, mode)


class Live:
    def __init__(self, name, port):
        self.name, self.port = name, port
        self.dir = tempfile.mkdtemp(prefix='rplive-%s-' % name)
        self.ws = '%s/rplive-%s-ws' % (self.dir, name)
        self.project = None
        self.failed = 0
        self.store_key = secrets.token_hex(32)
        os.makedirs(self.ws)

    def path(self, *p):
        return os.path.join(self.dir, *p)

    # --- build -------------------------------------------------------------
    def build_proxy(self):
        """The proxy image, from the repo's own Dockerfile."""
        print('building', PROXY_IMAGE)
        run('docker', 'build', '-q', '-t', PROXY_IMAGE, ROOT)

    def build_sandbox(self, context, *args):
        """A sandbox base without OpenCode (a placeholder that sleeps)."""
        self.sandbox_base = 'rplive-%s-sandbox-base:latest' % self.name
        print('building', self.sandbox_base)
        run('docker', 'build', '-q', '-t', self.sandbox_base, '-f', context + '/Dockerfile.sandbox', *args, context)

    def certs(self, hosts, d=None):
        """A CA and a leaf for hosts under dir/certs; returns the directory."""
        d = d or self.path('certs')
        os.makedirs(d, exist_ok=True)
        run('openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', d + '/ca.key', '-out', d + '/ca.pem', '-days', '2',
            '-subj', '/CN=rplive test CA', '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign')
        run('openssl', 'req', '-newkey', 'rsa:2048', '-nodes', '-keyout', d + '/leaf.key', '-out', d + '/leaf.csr', '-subj', '/CN=rplive fake upstream')
        write(d + '/ext.cnf', 'subjectAltName=' + ','.join(('IP:' if h[0].isdigit() else 'DNS:') + h for h in hosts) + '\nextendedKeyUsage=serverAuth\n')
        run('openssl', 'x509', '-req', '-in', d + '/leaf.csr', '-CA', d + '/ca.pem', '-CAkey', d + '/ca.key', '-CAcreateserial',
            '-out', d + '/leaf.pem', '-days', '2', '-extfile', d + '/ext.cnf')
        os.chmod(d + '/leaf.key', 0o644)  # the fake's container user must read it
        return d

    # --- launch ------------------------------------------------------------
    def up(self, policy, extra, mounts=(), env_file=None, upstream_ca=None, declared=None, ssh_keys=(), ssh_known_hosts=None, sandbox_dockerfile=None, no_tools=False, stay=False,
           setup=None):
        """Starts proxy, sandbox and the fakes (extra: a Compose document). With
        stay the launcher goes on running until down, as "redactproxy launch"
        does: the sandbox reaches this computer's databases only so long. setup
        is typed at the start's question, which nobody answers without it."""
        write(self.path('policy.json'), json.dumps(policy))
        write(self.path('extra.json'), json.dumps(extra))
        self.launcher = self.path('launch')
        run('go', 'build', '-o', self.launcher, './tools/live/launch', cwd=ROOT)
        self.args = [self.launcher, '-workspace', self.ws, '-policy-file', self.path('policy.json'), '-state-dir', self.path('state'),
                     '-proxy-image', PROXY_IMAGE, '-sandbox-base', self.sandbox_base, '-port', str(self.port),
                     '-out', self.path('run.json'), '-extra', self.path('extra.json')]
        for src, dst in mounts:
            self.args += ['-mount', '%s:%s' % (src, dst)]
        for flag, v in (('-env-file', env_file), ('-upstream-ca-file', upstream_ca), ('-declared-file', declared), ('-ssh-known-hosts', ssh_known_hosts),
                        ('-sandbox-dockerfile', sandbox_dockerfile), ('-setup', setup)):
            if v:
                self.args += [flag, v]
        if no_tools:
            self.args += ['-no-tools']
        for k in ssh_keys:
            self.args += ['-ssh-key', k]
        self.env = dict(os.environ, REDACTPROXY_STORE_KEY=self.store_key)
        print('launching')
        self.started = True
        if stay:
            self.stay()
        else:
            r = subprocess.run(self.args, env=self.env, capture_output=True, text=True)
            self.said = r.stdout + r.stderr
            if r.returncode:
                sys.exit('launch failed:\n%s%s' % (r.stdout, r.stderr))
        info = json.load(open(self.path('run.json')))
        self.project, self.token = info['project'], info['console_token']

    def stay(self):
        """Launches with -stay and returns when all is up."""
        out, log = self.path('run.json'), self.path('launch.log')
        if os.path.exists(out):
            os.remove(out)
        with open(log, 'w') as f:
            self.proc = subprocess.Popen(self.args + ['-stay'], env=self.env, stdout=f, stderr=subprocess.STDOUT)
        while not os.path.exists(out):  # it is there, whole, when all is up
            if self.proc.poll() is not None and not os.path.exists(out):
                with open(log, errors='replace') as f:
                    sys.exit('launch failed:\n' + f.read())
            time.sleep(0.2)
        with open(log, errors='replace') as f:
            self.said = f.read()

    def stop(self):
        """Ends a launcher that stays (SIGTERM); the containers stay."""
        if getattr(self, 'proc', None):
            self.proc.terminate()
            try:
                self.proc.wait(30)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
            self.proc = None

    def down(self):
        self.stop()
        if getattr(self, 'started', False):
            subprocess.run(self.args + ['down'], env=self.env, capture_output=True)
            if self.project:  # the launcher's Reset removes the project; make sure of it
                subprocess.run(['docker', 'compose', '-p', self.project, 'down', '-v', '--remove-orphans'], capture_output=True)
        shutil.rmtree(self.dir, ignore_errors=True)

    # --- talking to the containers -------------------------------------------
    def container(self, service):
        return '%s-%s-1' % (self.project, service)

    def sb(self, cmd, timeout=300):
        """Runs a shell command in the sandbox; returns (exit code, output)."""
        r = subprocess.run(['docker', 'exec', self.container('sandbox'), 'sh', '-c', cmd], capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout + r.stderr

    def logs(self, service):
        r = subprocess.run(['docker', 'logs', self.container(service)], capture_output=True, text=True)
        return r.stdout + r.stderr

    def console(self, verb, query=''):
        """The proxy's console, from inside the proxy container."""
        url = 'http://127.0.0.1:7100/__redactproxy/' + verb + query
        cmd = ['docker', 'exec', self.container('proxy'), 'wget', '-q', '-O-', '--header', 'Authorization: Bearer ' + self.token]
        if verb == 'decide':
            cmd += ['--post-data', '']
        return run(*cmd, url).stdout

    def pending(self):
        return json.loads(self.console('approvals') or 'null') or []

    def approve(self, host, typ=None, wait=15):
        """Approves the pending requests for host (and value type); returns how many."""
        end, n = time.time() + wait, 0
        while time.time() < end and not n:
            for p in self.pending():
                if (p.get('Host') or p.get('host') or '').split(':')[0] == host and typ in (None, p.get('type')):
                    self.console('decide', '?verdict=approve&n=%d' % p['n'])  # a request's own number
                    n += 1
                    break  # one at a time: ask again
            else:
                time.sleep(1)
        return n

    # --- checks ------------------------------------------------------------
    def check(self, name, ok, detail=''):
        print('%s  %s' % ('PASS' if ok else 'FAIL', name))
        if not ok:
            self.failed += 1
            if detail:
                print('      ' + detail.strip().replace('\n', '\n      ')[:1500])

    def known(self, name, ok):
        """A behavior that is a known gap: reported, never fails the run."""
        print('%s  %s' % ('ok  ' if ok else 'KNOWN GAP', name))

    def finish(self):
        print('%s: %d check(s) failed' % (self.name, self.failed) if self.failed else '%s: all checks passed' % self.name)
        return 1 if self.failed else 0
