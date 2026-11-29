"""A launch with no settings: a project with a .env file, a home directory
with a kubeconfig of two clusters, no store key in the environment. The
launcher finds the kubeconfig, asks once (the wrapper says yes), and kubectl
works against the fake Kubernetes API of live-k8s; the second launch is given
nothing and asks nothing. Needs kubectl in KUBECTL_IMAGE, as live-k8s does."""
import base64, json, os, stat, subprocess, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
from live import Live, PROXY_IMAGE, ROOT, rnd, run, write

K8S = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'k8s')

t = Live('setup', 7745)
try:
    S = {'K8S_TOKEN': rnd(40), 'OTHER_TOKEN': rnd(40), 'DBPASS': rnd(24), 'PLANTED': rnd(24), 'REGPASS': rnd(24)}
    t.build_proxy()
    t.build_sandbox(K8S, '--build-arg', 'KUBECTL_IMAGE=' + os.environ.get('KUBECTL_IMAGE', 'redactproxy-opencode-base:2.2.7'))
    certs = t.certs(['k8s.test'])
    ca = base64.b64encode(open(certs + '/ca.pem', 'rb').read()).decode()
    home = t.path('home')
    # As kubectl writes it; the current context is the second one.
    write(home + '/.kube/config', 'apiVersion: v1\nclusters:\n- cluster:\n    server: https://prod.other.test:6443\n  name: prod\n'
          '- cluster:\n    certificate-authority-data: %s\n    server: https://k8s.test:6443\n  name: fake\n'
          'contexts:\n- context:\n    cluster: prod\n    user: prod-admin\n  name: prod\n- context:\n    cluster: fake\n    namespace: default\n    user: agent\n  name: fake\n'
          'current-context: fake\nkind: Config\npreferences: {}\nusers:\n- name: prod-admin\n  user:\n    token: %s\n- name: agent\n  user:\n    token: %s\n'
          % (ca, S['OTHER_TOKEN'], S['K8S_TOKEN']), 0o600)
    write(t.ws + '/.env', 'DB_PASSWORD=%s\n' % S['DBPASS'])
    write(t.ws + '/notes.txt', 'the staging login is %s today\n' % S['DBPASS'])
    write(t.path('extra.json'), json.dumps({'services': {'fakekube': {
        'image': 'python:3.13-slim', 'command': ['python3', '-u', '/fake/fakekube.py'], 'environment': {k: S[k] for k in ('K8S_TOKEN', 'PLANTED', 'REGPASS')},
        'volumes': [K8S + ':/fake:ro', certs + ':/certs:ro'], 'networks': {'default': {'aliases': ['k8s.test']}}}}}))
    t.launcher = t.path('launch')
    run('go', 'build', '-o', t.launcher, './tools/live/launch', cwd=ROOT)
    # What every run of the wrapper needs to find the project and the fakes.
    base = [t.launcher, '-workspace', t.ws, '-state-dir', t.path('state'), '-out', t.path('run.json'), '-extra', t.path('extra.json'),
            '-home', home, '-key-dir', t.path('keys')]
    t.args = base
    t.env = {k: v for k, v in os.environ.items() if k != 'REDACTPROXY_STORE_KEY'}

    def launch(*more):
        r = subprocess.run(base + list(more), env=t.env, capture_output=True, text=True)
        if r.returncode:
            sys.exit('launch failed:\n%s%s' % (r.stdout, r.stderr))
        info = json.load(open(t.path('run.json')))
        t.project, t.token = info['project'], info['console_token']
        return r.stdout

    def state_holds(*values):
        hits = []
        for d, _, files in os.walk(t.path('state')):
            for f in files:
                b = open(os.path.join(d, f), 'rb').read()
                hits += ['%s: %s' % (f, name) for name, v in values if v.encode() in b]
        return hits

    print('launching (no policy, no mounts, no key)')
    t.started = True
    out = launch('-proxy-image', PROXY_IMAGE, '-sandbox-base', t.sandbox_base, '-port', str(t.port), '-yes')
    t.check('the launcher asked about the kubeconfig, the current context only',
            '~/.kube/config (the current context "fake" only)  allow: k8s.test:6443' in out and 'prod' not in out, out)
    key = t.path('keys/store-key')
    t.check('the store key was made and only the user reads it', os.path.exists(key) and stat.S_IMODE(os.stat(key).st_mode) == 0o600)
    key1 = open(key).read() if os.path.exists(key) else ''
    rc, pods = t.sb('kubectl get pods')
    t.check('kubectl get pods', 'web-5d9c7-abcde' in pods, pods)
    _, view = t.sb('cat ~/.kube/config')
    t.check('the sandbox sees no real token in its kubeconfig', S['K8S_TOKEN'] not in view and '__redacted_' in view, view)
    t.check('nothing of the other cluster is in the sandbox', S['OTHER_TOKEN'] not in view and 'prod' not in view and 'other.test' not in view, view)
    rc, ns = t.sb('kubectl config set-context --current --namespace=kube-system && kubectl config view --minify -o "jsonpath={..namespace}" && test -w ~/.kube')
    t.check('kubectl can write its kubeconfig', rc == 0 and 'kube-system' in ns, ns)
    _, env = t.sb('cat /workspace/.env /workspace/notes.txt')
    t.check('a value discover found is a marker wherever it stands', S['DBPASS'] not in env and env.count('__redacted_') >= 2, env)
    hits = state_holds(('the .env value', S['DBPASS']), ('the token', S['K8S_TOKEN']), ('the other token', S['OTHER_TOKEN']), ('the other cluster', 'other.test'))
    t.check('no file of the state directory holds them in clear', not hits, '\n'.join(hits))

    run('docker', 'compose', '-p', t.project, 'down', '-t', '5')
    print('launching again (nothing given)')
    out = launch()
    t.check('the second launch asked nothing', '[y/N]' not in out, out)
    t.check('the store key is the same', key1 != '' and open(key).read() == key1)
    rc, pods = t.sb('kubectl get pods')
    t.check('kubectl get pods after the second launch', 'web-5d9c7-abcde' in pods, pods)
    sys.exit(t.finish())
finally:
    t.down()
