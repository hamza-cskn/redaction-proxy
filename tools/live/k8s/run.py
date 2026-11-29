"""kubectl behind the proxy, against a fake Kubernetes API (k8s.test:6443) and a
fake chart repository (charts.test). Needs kubectl in KUBECTL_IMAGE (default:
the opencode image of "make images")."""
import base64, hashlib, io, os, shutil, sys, tarfile
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
from live import Live, rnd, run, write

HERE = os.path.dirname(os.path.abspath(__file__))
# k8s-open.test is the same fake API under a name the policy lets go
# uninspected (kubectl cp).
HOSTS = ['k8s.test', 'k8s-open.test', 'charts.test']

t = Live('k8s', 7741)
try:
    S = {'K8S_TOKEN': rnd(40), 'PLANTED': rnd(24), 'REGPASS': rnd(24), 'CHARTPASS': rnd(24), 'DBPASS': rnd(24)}
    t.build_proxy()
    t.build_sandbox(HERE, '--build-arg', 'KUBECTL_IMAGE=' + os.environ.get('KUBECTL_IMAGE', 'redactproxy-opencode-base:2.2.7'))
    certs = t.certs(HOSTS)
    shutil.copytree(HERE + '/ws/k8s', t.ws + '/k8s')
    write(t.ws + '/k8s-secret/secret.yaml', 'apiVersion: v1\nkind: Secret\nmetadata:\n  name: db\n  namespace: default\ntype: Opaque\nstringData:\n  password: %s\n' % S['DBPASS'])
    ca = base64.b64encode(open(certs + '/ca.pem', 'rb').read()).decode()
    write(t.path('creds/kubeconfig'), 'apiVersion: v1\nkind: Config\nclusters:\n- name: fake\n  cluster:\n    server: https://k8s.test:6443\n    certificate-authority-data: %s\n'
          'users:\n- name: agent\n  user:\n    token: %s\ncontexts:\n- name: fake\n  context:\n    cluster: fake\n    user: agent\n    namespace: default\ncurrent-context: fake\n' % (ca, S['K8S_TOKEN']))
    write(t.path('creds/sandbox.env'), 'REG_PASSWORD=%s\nCHART_PASSWORD=%s\n' % (S['REGPASS'], S['CHARTPASS']))
    write(t.path('charts/index.yaml'), 'apiVersion: v1\nentries:\n  app:\n  - name: app\n    version: 0.1.0\n    urls: [app-0.1.0.tgz]\n')
    with tarfile.open(t.path('charts/app-0.1.0.tgz'), 'w:gz') as tf:
        b = b'apiVersion: v2\nname: app\nversion: 0.1.0\n'
        i = tarfile.TarInfo('app/Chart.yaml'); i.size = len(b); tf.addfile(i, io.BytesIO(b))
    env = {k: S[k] for k in ('K8S_TOKEN', 'PLANTED', 'REGPASS')}
    extra = {'services': {
        'fakekube': {'image': 'python:3.13-slim', 'command': ['python3', '-u', '/fake/fakekube.py'], 'environment': env,
                     'volumes': [HERE + ':/fake:ro', certs + ':/certs:ro'], 'networks': {'default': {'aliases': ['k8s.test', 'k8s-open.test']}}},
        'charts': {'image': 'python:3.13-slim', 'command': ['python3', '-u', '/fake/chartrepo.py'], 'environment': {'CHARTPASS': S['CHARTPASS']},
                   'volumes': [HERE + ':/fake:ro', t.path('charts') + ':/charts:ro'], 'networks': {'default': {'aliases': ['charts.test']}}}}}
    t.up({'allow': ['k8s.test:6443', 'k8s-open.test:6443', 'charts.test'], 'registries': ['charts.test'], 'uninspected': ['k8s-open.test']}, extra, env_file=t.path('creds/sandbox.env'),
         upstream_ca=certs + '/ca.pem', mounts=[(t.path('creds/kubeconfig'), '/home/sandbox/.kube/config')])
    run('docker', 'cp', HERE + '/fetch.py', t.container('sandbox') + ':/tmp/fetch.py')

    def kube(cmd, retry_after_approval=False):
        rc, out = t.sb(cmd)
        if retry_after_approval and rc and t.approve('k8s.test', wait=5):
            rc, out = t.sb(cmd)
        return rc, out

    _, view = t.sb('cat ~/.kube/config')
    t.check('the sandbox sees no real token in its kubeconfig', S['K8S_TOKEN'] not in view and '__redacted_' in view, view)
    rc, out = t.sb('kubectl top pods')
    t.check('kubectl top pods', 'web-5d9c7-abcde' in out, out)
    rc, out = t.sb('cd /workspace && kubectl apply -f k8s/')
    t.check('kubectl apply -f k8s/', out.count('created') == 3, out)
    rc, out = t.sb('kubectl get secret planted -o jsonpath="{.data.password}" | base64 -d')
    t.check('a secret read through the proxy comes back as a marker', S['PLANTED'] not in out and '__redacted_' in out, out)
    rc, out = t.sb('kubectl scale deploy/api --replicas=3; kubectl get deploy/api -o jsonpath="{.spec.replicas}"')
    t.check('kubectl scale', 'scaled' in out and out.strip().endswith('3'), out)
    rc, out = t.sb('kubectl set image deploy/api app=registry.example.com/app:1.2.3')
    t.check('kubectl set image', 'image updated' in out, out)
    rc, out = t.sb('cd /workspace && kubectl delete -f k8s/job.yaml')
    t.check('kubectl delete -f', 'deleted' in out, out)

    # A marker in a Secret manifest is refused until approved; the cluster then gets the real value.
    rc, out = t.sb('cd /workspace && kubectl apply -f k8s-secret/secret.yaml')
    t.check('a marker in a Secret is refused before the approval', 'not bound' in out, out)
    t.check('the approval is queued', t.approve('k8s.test') == 1)
    rc, out = t.sb('cd /workspace && kubectl apply -f k8s-secret/secret.yaml')
    t.check('the Secret is created after the approval', 'created' in out, out)
    t.check('the fake API got the real password', 'BODY' in t.logs('fakekube') and S['DBPASS'] in t.logs('fakekube'))

    # Chart repository (the protocol, not helm): basic auth, binary chart.
    fetch = 'python3 /tmp/fetch.py http://charts.test/'
    rc, out = t.sb(fetch + 'index.yaml')
    t.check('chart index refused before the approval', out.startswith('403'), out)
    t.check('the approval is queued', t.approve('charts.test') == 1)
    rc, out = t.sb(fetch + 'index.yaml')
    t.check('chart index after the approval', out.startswith('200'), out)
    rc, out = t.sb(fetch + 'app-0.1.0.tgz')
    t.check('chart archive passes (charts.test is a registry)', out.startswith('200'), out)
    t.check('the repository got the real password', 'AUTH-DECODED helm:' + S['CHARTPASS'] in t.logs('charts'))

    fl = t.logs('fakekube')
    t.check('every request carried the real token', 'token mismatch' not in fl and 'AUTH Bearer ' + S['K8S_TOKEN'] in fl)

    # kubectl create secret sends protobuf: with a marker in it the Secret goes on as JSON, once approved.
    cmd = 'kubectl create secret docker-registry regcred3 --docker-server=ghcr.other.example --docker-username=robot --docker-password="$REG_PASSWORD"'
    rc, out = t.sb(cmd)
    t.check('kubectl create secret with a marker is refused before the approval', rc != 0 and 'created' not in out, out)
    t.check('the approval is queued', t.approve('k8s.test') == 1)
    rc, out = t.sb(cmd)
    t.check('kubectl create secret docker-registry after the approval', 'created' in out, out)
    b64 = lambda s: base64.b64encode(s.encode()).decode()
    config = '{"auths":{"ghcr.other.example":{"username":"robot","password":"%s","auth":"%s"}}}' % (S['REGPASS'], b64('robot:' + S['REGPASS']))
    t.check('the fake API got the real password, in auth too', b64(config) in t.logs('fakekube'), t.logs('fakekube')[-1500:])
    rc, out = t.sb('kubectl create secret generic lit --from-literal=password="$REG_PASSWORD" --from-literal=user=app')
    t.check('kubectl create secret generic --from-literal', 'created' in out, out)
    t.check('the fake API got the real literal', '"password": "%s"' % b64(S['REGPASS']) in t.logs('fakekube').replace('":"', '": "'), t.logs('fakekube')[-1500:])
    rc, out = t.sb('kubectl create configmap cm --from-literal=k="$REG_PASSWORD"')
    t.check('a marker in another protobuf body is refused with what to do', 'kubectl apply' in out, out)

    # Streams: a followed log line by line, exec over WebSocket, cp only toward an uninspected host.
    pod = 'web-5d9c7-abcde'
    rc, out = t.sb('kubectl logs -f %s | while IFS= read -r l; do echo "$(date +%%s) $l"; done' % pod)
    ts = [int(l.split()[0]) for l in out.splitlines() if l[:1].isdigit()]
    t.check('kubectl logs -f passes each line as it comes', len(ts) == 3 and ts[-1] - ts[0] >= 2, out)
    t.check('a followed log is redacted', S['PLANTED'] not in out and 'password=__redacted_' in out, out)
    rc, out = t.sb('kubectl exec %s -- env' % pod)
    t.check('kubectl exec', rc == 0 and 'PATH=/usr/bin' in out and 'HOME=/root' in out, out)
    t.check('the output of exec is redacted', S['PLANTED'][:10] not in out and S['PLANTED'][10:] not in out and 'DB_PASSWORD=__redacted_' in out, out)
    t.check('exec went over WebSocket (v5.channel.k8s.io)', 'EXEC env over v5.channel.k8s.io' in t.logs('fakekube'), t.logs('fakekube')[-800:])
    rc, out = t.sb('echo hello from the sandbox | kubectl exec -i %s -- cat' % pod)
    t.check('kubectl exec -i passes input and output', rc == 0 and out.strip() == 'hello from the sandbox', out)
    rc, out = t.sb('kubectl cp %s:/app /tmp/app' % pod)
    t.check('kubectl cp is refused toward an inspected host', rc != 0 and 'EXEC tar' not in t.logs('fakekube'), out)
    print('      kubectl says: ' + out.strip().replace('\n', ' | ')[:300])
    cp = 'kubectl --server https://k8s-open.test:6443 cp %s:/app /tmp/app' % pod
    rc, out = t.sb(cp)
    if rc and t.approve('k8s-open.test', wait=5):
        rc, out = t.sb(cp)
    _, files = t.sb('cat /tmp/app/config.yaml; sha256sum /tmp/app/logo.bin')
    t.check('kubectl cp from an uninspected host, once the token is approved for it', rc == 0 and 'name: web' in files, out + files)
    t.check('a text file in the copy is redacted, a binary one whole', S['PLANTED'] not in files and 'password: __redacted_' in files and
            hashlib.sha256(bytes(range(256)) * 3).hexdigest() in files, files)
    sys.exit(t.finish())
finally:
    t.down()
