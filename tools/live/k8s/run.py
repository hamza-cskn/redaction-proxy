"""kubectl behind the proxy, against a fake Kubernetes API (k8s.test:6443) and a
fake chart repository (charts.test). Needs kubectl and helm in KUBECTL_IMAGE
(default: the opencode image of "make images")."""
import base64, hashlib, io, json, os, shutil, sys, tarfile
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
from live import Live, rnd, run, write

HERE = os.path.dirname(os.path.abspath(__file__))
# k8s-open.test is the same fake API under a name the policy lets go
# uninspected (kubectl cp).
HOSTS = ['k8s.test', 'k8s-open.test', 'charts.test']
NET, NODE_IP = '10.213.78.0/24', '10.213.78.10'  # the fake API's own address, which it reports as its node's

t = Live('k8s', 7741)
try:
    S = {'K8S_TOKEN': rnd(40), 'PLANTED': rnd(24), 'REGPASS': rnd(24), 'CHARTPASS': rnd(24), 'DBPASS': rnd(24), 'HELMPASS': rnd(24)}
    t.build_proxy()
    t.build_sandbox(HERE, '--build-arg', 'KUBECTL_IMAGE=' + os.environ.get('KUBECTL_IMAGE', 'redactproxy-opencode-base:2.2.7'))
    certs = t.certs(HOSTS + [NODE_IP])
    shutil.copytree(HERE + '/ws/k8s', t.ws + '/k8s')
    shutil.copytree(HERE + '/ws/chart', t.ws + '/chart')
    write(t.ws + '/values.yaml', 'mode: fast\ndb:\n  password: %s\n' % S['HELMPASS'])
    write(t.ws + '/k8s-secret/secret.yaml', 'apiVersion: v1\nkind: Secret\nmetadata:\n  name: db\n  namespace: default\ntype: Opaque\nstringData:\n  password: %s\n' % S['DBPASS'])
    # A certificate and its key in the workspace: the sandbox gets a stand-in pair, data only.
    os.makedirs(t.ws + '/tls')
    run('openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', t.ws + '/tls/tls.key', '-out', t.ws + '/tls/tls.crt', '-days', '2', '-subj', '/CN=web.corp.test')
    os.chmod(t.ws + '/tls/tls.key', 0o644)
    ca = base64.b64encode(open(certs + '/ca.pem', 'rb').read()).decode()
    write(t.path('creds/kubeconfig'), 'apiVersion: v1\nkind: Config\nclusters:\n- name: fake\n  cluster:\n    server: https://k8s.test:6443\n    certificate-authority-data: %s\n'
          'users:\n- name: agent\n  user:\n    token: %s\ncontexts:\n- name: fake\n  context:\n    cluster: fake\n    user: agent\n    namespace: default\ncurrent-context: fake\n' % (ca, S['K8S_TOKEN']))
    write(t.path('creds/sandbox.env'), 'REG_PASSWORD=%s\nCHART_PASSWORD=%s\n' % (S['REGPASS'], S['CHARTPASS']))
    write(t.path('charts/index.yaml'), 'apiVersion: v1\nentries:\n  app:\n  - name: app\n    version: 0.1.0\n    urls: [app-0.1.0.tgz]\n')
    with tarfile.open(t.path('charts/app-0.1.0.tgz'), 'w:gz') as tf:
        b = b'apiVersion: v2\nname: app\nversion: 0.1.0\n'
        i = tarfile.TarInfo('app/Chart.yaml'); i.size = len(b); tf.addfile(i, io.BytesIO(b))
    env = dict({k: S[k] for k in ('K8S_TOKEN', 'PLANTED', 'REGPASS')}, NODE_IP=NODE_IP)
    extra = {'services': {
        'fakekube': {'image': 'python:3.13-slim', 'command': ['python3', '-u', '/fake/fakekube.py'], 'environment': env,
                     'volumes': [HERE + ':/fake:ro', certs + ':/certs:ro'], 'networks': {'default': {'aliases': ['k8s.test', 'k8s-open.test'], 'ipv4_address': NODE_IP}}},
        'charts': {'image': 'python:3.13-slim', 'command': ['python3', '-u', '/fake/chartrepo.py'], 'environment': {'CHARTPASS': S['CHARTPASS']},
                   'volumes': [HERE + ':/fake:ro', t.path('charts') + ':/charts:ro'], 'networks': {'default': {'aliases': ['charts.test']}}}},
        'networks': {'default': {'ipam': {'config': [{'subnet': NET}]}}}}
    t.up({'allow': ['k8s.test:6443', 'k8s-open.test:6443', 'charts.test', NODE_IP + ':6443'], 'registries': ['charts.test'], 'uninspected': ['k8s-open.test']}, extra, env_file=t.path('creds/sandbox.env'),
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

    # An address in a response reaches the sandbox as a stand-in a program parses, and a
    # connection to the stand-in reaches the real address, which the policy allows.
    parse = ' | python3 -c "import ipaddress,sys; print(\'PARSED\', ipaddress.ip_address(sys.stdin.read().strip()))"'
    rc, out = t.sb('kubectl get nodes -o wide')
    t.check('kubectl get nodes -o wide shows no real address', 'node-1' in out and 'INTERNAL-IP' in out and NODE_IP not in out and '__redacted_' not in out, out)
    rc, out = t.sb("kubectl get nodes -o wide --no-headers | awk '{print $6}'" + parse)
    t.check('the INTERNAL-IP column parses as an address', 'PARSED 198.19.' in out, out)
    node = "$(kubectl get nodes -o jsonpath='{.items[0].status.addresses[0].address}')"
    rc, out = t.sb('echo ' + node + parse)
    t.check('the address in the node object is the same stand-in', 'PARSED 198.19.' in out, out)
    # No curl in this sandbox: the same request with Python, which answers 401 without the token.
    rc, out = t.sb('python3 -c "import ssl,sys,urllib.request,urllib.error\ntry: urllib.request.urlopen(\'https://\'+sys.argv[1]+\':6443/reached-by-stand-in\', timeout=10, context=ssl._create_unverified_context())\n'
                   'except urllib.error.HTTPError as e: print(\'[http-%d]\' % e.code)" ' + node)
    t.check('a connection to the stand-in address reaches the real host', '[http-401]' in out and 'REQ GET /reached-by-stand-in' in t.logs('fakekube'), out)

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
    # But for the one request above that was sent without a token, to the stand-in address.
    bad = [r.splitlines()[0] for r in fl.split('REQ ')[1:] if 'token mismatch' in r and not r.startswith('GET /reached-by-stand-in')]
    t.check('every request carried the real token', not bad and 'AUTH Bearer ' + S['K8S_TOKEN'] in fl, '\n'.join(bad))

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

    # 104, 105: openssl reads the workspace pair, and certificate and key still match.
    rc, out = t.sb('cd /workspace/tls && openssl x509 -noout -text -in tls.crt >/dev/null && openssl rsa -noout -check -in tls.key >/dev/null && '
                   'openssl x509 -noout -modulus -in tls.crt && openssl rsa -noout -modulus -in tls.key')
    mods = [l for l in out.splitlines() if l.startswith('Modulus=')]
    t.check('openssl reads the workspace certificate and key, and their moduli match', rc == 0 and len(mods) == 2 and mods[0] == mods[1], out)
    real = run('openssl', 'x509', '-noout', '-modulus', '-in', t.ws + '/tls/tls.crt').stdout.strip()
    t.check('the sandbox holds a stand-in, not the real pair', len(mods) == 2 and real not in mods, out)
    # 26: kubectl create secret tls sends the stand-ins; the cluster gets the real pair once each is approved.
    cmd = 'cd /workspace/tls && kubectl create secret tls web --cert=tls.crt --key=tls.key'
    rc, out = t.sb(cmd)
    t.check('kubectl create secret tls is refused before the approval', rc != 0 and 'created' not in out, out)
    n = 0
    for _ in range(3):
        n += t.approve('k8s.test', wait=5)
        rc, out = t.sb(cmd)
        if 'created' in out:
            break
    t.check('kubectl create secret tls after the approval of certificate and key', 'created' in out and n == 2, out)
    fl = t.logs('fakekube')
    t.check('the fake API got the real certificate and key', all(b64(open(t.ws + '/tls/' + f).read()) in fl for f in ('tls.crt', 'tls.key')), fl[-1500:])
    t.check('the real files are as they were', run('openssl', 'x509', '-noout', '-modulus', '-in', t.ws + '/tls/tls.crt').stdout.strip() == real)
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

    # 29, 31. helm: a release is a Secret that holds the chart, the values and the manifest, packed.
    # The sandbox reads it with markers inside; what helm writes goes to the API as it is.
    install = 'cd /workspace && helm upgrade --install web ./chart -f values.yaml'
    rc, out = t.sb(install)
    t.check('helm upgrade --install with a marker in a Secret is refused before the approval', rc != 0 and S['HELMPASS'] not in t.logs('fakekube'), out)
    t.check('the approval is queued', t.approve('k8s.test') == 1)
    rc, out = t.sb(install)
    t.check('helm upgrade --install after the approval', rc == 0 and 'STATUS: deployed' in out, out)
    t.check('the fake API got the real password in the Secret', '"stringData":{"password":"%s"}' % S['HELMPASS'] in t.logs('fakekube'), t.logs('fakekube')[-1500:])
    rc, out = t.sb('helm get values web')
    t.check('helm get values shows the values with a marker', rc == 0 and 'mode: fast' in out and 'password: __redacted_' in out and S['HELMPASS'] not in out, out)
    rc, out = t.sb('helm get manifest web')
    t.check('helm get manifest shows the manifest with a marker', rc == 0 and 'kind: ConfigMap' in out and 'mode: "fast"' in out and 'name: web-db' in out and
            'password: "__redacted_' in out and S['HELMPASS'] not in out, out)
    rc, out = t.sb('helm get values legacy; helm get manifest legacy')
    t.check('a release installed outside the sandbox shows markers for its real values', 'mode: slow' in out and 'name: legacy-db' in out and 'mode: "slow"' in out and
            out.count('password: __redacted_') == 1 and out.count('password: "__redacted_') == 1 and S['PLANTED'] not in out, out)
    rc, out = kube('cd /workspace && helm upgrade web ./chart -f values.yaml --set mode=faster', retry_after_approval=True)
    t.check('helm upgrade reads the release back and upgrades it', rc == 0 and 'has been upgraded' in out, out)
    rc, out = t.sb('helm history web; helm get values web; helm list')
    t.check('helm history, get values and list after the upgrade', rc == 0 and 'superseded' in out and 'mode: faster' in out and 'legacy' in out and S['HELMPASS'] not in out, out)

    # A release installed outside the sandbox, upgraded and rolled back from inside it: helm reads its
    # records with markers and writes them back, and the cluster's own records keep the real values.
    def stored(path, release=True):
        """An object as the fake API holds it (asked from inside its container); a release record unpacked."""
        code = ('import base64,gzip,json,os,ssl,sys,urllib.request as u\n'
                'r=u.Request("https://127.0.0.1:6443/api/v1/namespaces/default/"+sys.argv[1],headers={"Authorization":"Bearer "+os.environ["K8S_TOKEN"]})\n'
                'o=json.load(u.urlopen(r,context=ssl._create_unverified_context()))\n'
                'print(gzip.decompress(base64.b64decode(base64.b64decode(o["data"]["release"]))).decode() if sys.argv[2]=="1" else json.dumps(o))')
        r = run('docker', 'exec', t.container('fakekube'), 'python3', '-c', code, path, '1' if release else '0', check=False)
        return r.stdout + r.stderr

    clean = lambda rel: S['PLANTED'] in rel and '__redacted_' not in rel
    up = 'cd /workspace && helm upgrade legacy ./chart --reuse-values --set mode=medium'
    rc, out = t.sb(up)
    t.check('helm upgrade of the release installed outside the sandbox is refused before the approval of its Secret', rc != 0 and S['PLANTED'] not in out, out)
    t.check('the approval is queued', t.approve('k8s.test') == 1)
    v2 = stored('secrets/sh.helm.release.v1.legacy.v2')
    t.check('the record of the failed attempt holds the real values', '"failed"' in v2 and clean(v2), v2)
    rc, out = t.sb(up)
    t.check('helm upgrade of the release installed outside the sandbox after the approval', rc == 0 and 'has been upgraded' in out and S['PLANTED'] not in out, out)
    v1, v3 = stored('secrets/sh.helm.release.v1.legacy.v1'), stored('secrets/sh.helm.release.v1.legacy.v3')
    t.check('its first revision, as the cluster holds it, still has the real values',
            '"superseded"' in v1 and v1.count(S['PLANTED']) == 2 and '__redacted_' not in v1 and '"mode": "slow"' in v1.replace('":"', '": "'), v1)
    t.check('the new revision holds the real values too', '"deployed"' in v3 and clean(v3) and 'medium' in v3, v3)
    rc, out = t.sb('helm rollback legacy 1')
    t.check('helm rollback to the revision installed outside the sandbox', rc == 0 and 'Rollback was a success' in out and S['PLANTED'] not in out, out)
    v4, db = stored('secrets/sh.helm.release.v1.legacy.v4'), stored('secrets/legacy-db', False)
    same = lambda k: k in v4 and json.loads(v4)[k] == json.loads(v1)[k]
    t.check('the rolled-back revision holds the real values, as the first one did', clean(v4) and same('manifest') and same('config'), v4)
    t.check('the Secret the rollback applied has the real password', S['PLANTED'] in db and '__redacted_' not in db, db)
    sys.exit(t.finish())
finally:
    t.down()
