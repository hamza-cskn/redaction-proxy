# A small fake Kubernetes API server for the live tests: only what the
# kubectl commands of the scenarios call. Every request is printed.
import base64, copy, gzip, hashlib, http.server, io, json, os, ssl, struct, sys, tarfile, time, urllib.parse

TOKEN = os.environ['K8S_TOKEN']
PLANTED = os.environ['PLANTED']
REGPASS = os.environ['REGPASS']
NODE_IP = os.environ.get('NODE_IP', '10.0.0.10')

def b64(s):
    return base64.b64encode(s.encode()).decode()

RES = {  # (group, version) -> plural -> (kind, namespaced)
    ('', 'v1'): {'pods': 'Pod', 'secrets': 'Secret', 'configmaps': 'ConfigMap', 'services': 'Service', 'namespaces': 'Namespace', 'events': 'Event', 'nodes': 'Node'},
    ('apps', 'v1'): {'deployments': 'Deployment', 'replicasets': 'ReplicaSet'},
    ('batch', 'v1'): {'jobs': 'Job'},
    ('metrics.k8s.io', 'v1beta1'): {'pods': 'PodMetrics', 'nodes': 'NodeMetrics'},
}
STORE = {}  # (group, version, ns, plural, name) -> object
RV = [100]

def put(g, v, plural, obj, ns='default'):
    m = obj.setdefault('metadata', {})
    m.setdefault('namespace', ns)
    m.setdefault('uid', 'uid-%s-%s' % (plural, m['name']))
    m.setdefault('creationTimestamp', '2026-11-27T10:00:00Z')
    m.setdefault('generation', 1)
    RV[0] += 1
    m['resourceVersion'] = str(RV[0])
    obj['apiVersion'] = (g + '/' if g else '') + v
    obj['kind'] = RES[(g, v)][plural]
    STORE[(g, v, m['namespace'], plural, m['name'])] = obj

dockercfg = json.dumps({'auths': {'registry.corp.example': {'username': 'deploy', 'password': REGPASS, 'auth': b64('deploy:' + REGPASS)}}})
put('', 'v1', 'secrets', {'metadata': {'name': 'planted'}, 'type': 'Opaque', 'data': {'password': b64(PLANTED), 'username': b64('appuser')}})
put('', 'v1', 'secrets', {'metadata': {'name': 'regcred'}, 'type': 'kubernetes.io/dockerconfigjson', 'data': {'.dockerconfigjson': b64(dockercfg)}})
# A release helm installed from outside the sandbox, with the real password in its values and its manifest.
release = {'name': 'legacy', 'namespace': 'default', 'version': 1, 'info': {'status': 'deployed', 'description': 'Install complete',
                                                                         'first_deployed': '2026-11-27T10:00:00Z', 'last_deployed': '2026-11-27T10:00:00Z'},
           'chart': {'metadata': {'name': 'legacy', 'version': '0.1.0', 'apiVersion': 'v2'}, 'templates': [], 'values': {}, 'files': []},
           'config': {'mode': 'slow', 'db': {'password': PLANTED}},
           'manifest': '---\n# Source: legacy/templates/secret.yaml\napiVersion: v1\nkind: Secret\nmetadata:\n  name: legacy-db\ntype: Opaque\nstringData:\n  password: "%s"\n'
                       '---\n# Source: legacy/templates/config.yaml\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: legacy-config\ndata:\n  mode: "slow"\n' % PLANTED}
put('', 'v1', 'secrets', {'metadata': {'name': 'sh.helm.release.v1.legacy.v1', 'labels': {'name': 'legacy', 'owner': 'helm', 'status': 'deployed', 'version': '1'}},
                          'type': 'helm.sh/release.v1', 'data': {'release': b64(base64.b64encode(gzip.compress(json.dumps(release).encode())).decode())}})
put('', 'v1', 'pods', {'metadata': {'name': 'web-5d9c7-abcde', 'labels': {'app': 'web'}}, 'spec': {'containers': [{'name': 'app', 'image': 'registry.example.com/app:1.0.0'}]},
                       'status': {'phase': 'Running'}})
put('', 'v1', 'nodes', {'metadata': {'name': 'node-1'}, 'status': {'addresses': [{'type': 'InternalIP', 'address': NODE_IP}, {'type': 'Hostname', 'address': 'node-1'}],
    'nodeInfo': {'kubeletVersion': 'v1.34.1', 'osImage': 'Debian GNU/Linux 12', 'kernelVersion': '6.1.0', 'containerRuntimeVersion': 'containerd://2.0.0'},
    'conditions': [{'type': 'Ready', 'status': 'True'}]}}, ns='')
put('apps', 'v1', 'deployments', {'metadata': {'name': 'web', 'labels': {'app': 'web'}}, 'spec': {'replicas': 1, 'selector': {'matchLabels': {'app': 'web'}},
    'template': {'metadata': {'labels': {'app': 'web'}}, 'spec': {'containers': [{'name': 'app', 'image': 'registry.example.com/app:1.0.0'}]}}}})

def view(obj):
    o = copy.deepcopy(obj)
    if o['kind'] == 'Deployment':
        n = o['spec'].get('replicas', 1)
        o['status'] = {'observedGeneration': o['metadata']['generation'], 'replicas': n, 'updatedReplicas': n, 'readyReplicas': n, 'availableReplicas': n,
                       'conditions': [{'type': 'Available', 'status': 'True'}, {'type': 'Progressing', 'status': 'True', 'reason': 'NewReplicaSetAvailable'}]}
    return o

def merge(dst, patch):
    for k, v in patch.items():
        if k.startswith('$'):
            continue
        if v is None:
            dst.pop(k, None)
        elif isinstance(v, dict) and isinstance(dst.get(k), dict):
            merge(dst[k], v)
        elif isinstance(v, list) and isinstance(dst.get(k), list) and v and all(isinstance(x, dict) and 'name' in x for x in v + dst[k]):
            for x in v:
                old = next((y for y in dst[k] if y['name'] == x['name']), None)
                if old is None:
                    dst[k].append(x)
                else:
                    merge(old, x)
        else:
            dst[k] = v

def pb_fields(b):
    i = 0
    while i < len(b):
        tag = n = 0
        while True:
            c = b[i]; i += 1; tag |= (c & 0x7f) << n; n += 7
            if c < 0x80: break
        wt, fn = tag & 7, tag >> 3
        if wt == 2:
            ln = n = 0
            while True:
                c = b[i]; i += 1; ln |= (c & 0x7f) << n; n += 7
                if c < 0x80: break
            yield fn, b[i:i + ln]; i += ln
        elif wt == 0:
            while b[i] >= 0x80: i += 1
            i += 1
        else:
            raise ValueError('wire type %d' % wt)

def pb_secret(body):
    # k8s protobuf envelope: magic, then Unknown{1: TypeMeta, 2: raw}; raw is a core/v1 Secret.
    assert body[:4] == b'k8s\x00'
    raw = dict(pb_fields(body[4:]))[2]
    obj = {'apiVersion': 'v1', 'kind': 'Secret', 'metadata': {}, 'data': {}}
    for fn, v in pb_fields(raw):
        if fn == 1:
            for f2, v2 in pb_fields(v):
                if f2 == 1: obj['metadata']['name'] = v2.decode()
                if f2 == 3 and v2: obj['metadata']['namespace'] = v2.decode()
                if f2 == 11:  # a label, as helm sets them on its releases
                    kv = dict(pb_fields(v2))
                    obj['metadata'].setdefault('labels', {})[kv[1].decode()] = kv.get(2, b'').decode()
        elif fn == 2:
            kv = dict(pb_fields(v))
            obj['data'][kv[1].decode()] = base64.b64encode(kv.get(2, b'')).decode()
        elif fn == 3:
            obj['type'] = v.decode()
    return obj

# WebSocket, as much as kubectl exec needs (v5.channel.k8s.io: the first byte
# of a binary message is its channel).
def ws_send(w, payload, op=2):
    n = len(payload)
    size = bytes([n]) if n < 126 else b'\x7e' + struct.pack('>H', n) if n < 65536 else b'\x7f' + struct.pack('>Q', n)
    w.write(bytes([0x80 | op]) + size + payload)
    w.flush()

def ws_recv(r):
    h = r.read(2)
    if len(h) < 2:
        return 8, b''
    op, n = h[0] & 0x0f, h[1] & 0x7f
    if n == 126: n = struct.unpack('>H', r.read(2))[0]
    elif n == 127: n = struct.unpack('>Q', r.read(8))[0]
    key = r.read(4) if h[1] & 0x80 else b'\0\0\0\0'
    return op, bytes(b ^ key[i % 4] for i, b in enumerate(r.read(n)))

LOGO = bytes(range(256)) * 3  # a binary file in the pod

def pod_archive():
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w') as tf:
        for name, data in (('app/config.yaml', ('name: web\npassword: %s\n' % PLANTED).encode()), ('app/logo.bin', LOGO)):
            i = tarfile.TarInfo(name); i.size = len(data); i.mode = 0o644
            tf.addfile(i, io.BytesIO(data))
    return buf.getvalue()

def status(code, reason, msg, **details):
    return code, {'kind': 'Status', 'apiVersion': 'v1', 'metadata': {}, 'status': 'Success' if code < 300 else 'Failure', 'message': msg,
                  'reason': reason, 'details': details, 'code': code}

def gv_doc(g, v):
    prefix = '/api/v1' if not g else '/apis/%s/%s' % (g, v)
    paths = {}
    for plural, kind in RES[(g, v)].items():
        paths['%s/namespaces/{namespace}/%s/{name}' % (prefix, plural)] = {'patch': {
            'x-kubernetes-group-version-kind': {'group': g, 'version': v, 'kind': kind},
            'parameters': [{'name': 'fieldValidation', 'in': 'query', 'schema': {'type': 'string'}}, {'name': 'dryRun', 'in': 'query', 'schema': {'type': 'string'}}],
            'responses': {}}}
    return {'openapi': '3.0.0', 'info': {'title': 'fake', 'version': 'v1'}, 'paths': paths}

class H(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, *a):
        pass

    def send(self, code, obj):
        out = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def handle_one(self, method):
        n = int(self.headers.get('Content-Length') or 0)
        body = self.rfile.read(n) if n else b''
        auth = self.headers.get('Authorization') or ''
        print('REQ %s %s' % (method, self.path), flush=True)
        print('  AUTH %s' % auth, flush=True)
        print('  ACCEPT %s | CT %s' % (self.headers.get('Accept'), self.headers.get('Content-Type')), flush=True)
        if body:
            print('  BODY %s' % body.decode(errors='replace').replace('\n', '\\n'), flush=True)
        if auth != 'Bearer ' + TOKEN:
            print('  -> 401 (token mismatch)', flush=True)
            return self.send(*status(401, 'Unauthorized', 'Unauthorized'))
        u = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(u.query)
        p = [x for x in u.path.split('/') if x]
        if u.path == '/version':
            return self.send(200, {'major': '1', 'minor': '34', 'gitVersion': 'v1.34.1-fake', 'platform': 'linux/arm64'})
        if u.path == '/api':
            return self.send(200, {'kind': 'APIVersions', 'versions': ['v1'], 'serverAddressByClientCIDRs': []})
        if u.path == '/apis':
            return self.send(200, {'kind': 'APIGroupList', 'apiVersion': 'v1', 'groups': [
                {'name': g, 'versions': [{'groupVersion': g + '/' + v, 'version': v}], 'preferredVersion': {'groupVersion': g + '/' + v, 'version': v}}
                for (g, v) in RES if g]})
        if u.path == '/openapi/v3':
            return self.send(200, {'paths': {('api/v1' if not g else 'apis/%s/%s' % (g, v)): {'serverRelativeURL': '/openapi/v3/' + ('api/v1' if not g else 'apis/%s/%s' % (g, v)) + '?hash=F00D'}
                                             for (g, v) in RES}})
        if p[:2] == ['openapi', 'v3']:
            g, v = ('', 'v1') if p[2] == 'api' else (p[3], p[4])
            return self.send(200, gv_doc(g, v))
        if p[0] == 'api' and len(p) >= 2:
            g, v, rest = '', p[1], p[2:]
        elif p[0] == 'apis' and len(p) >= 3:
            g, v, rest = p[1], p[2], p[3:]
        else:
            return self.send(*status(404, 'NotFound', 'not found'))
        if (g, v) not in RES:
            return self.send(*status(404, 'NotFound', 'not found'))
        kinds = RES[(g, v)]
        if not rest:
            rs = []
            for plural, kind in kinds.items():
                rs.append({'name': plural, 'singularName': kind.lower(), 'namespaced': kind not in ('Namespace', 'NodeMetrics', 'Node'), 'kind': kind,
                           'verbs': ['create', 'delete', 'get', 'list', 'patch', 'update', 'watch'], **({'shortNames': ['deploy']} if plural == 'deployments' else {})})
                if plural == 'deployments':
                    rs.append({'name': 'deployments/scale', 'singularName': '', 'namespaced': True, 'kind': 'Scale', 'group': 'autoscaling', 'version': 'v1', 'verbs': ['get', 'patch', 'update']})
            return self.send(200, {'kind': 'APIResourceList', 'apiVersion': 'v1', 'groupVersion': (g + '/' if g else '') + v, 'resources': rs})
        ns = None
        if rest[0] == 'namespaces' and len(rest) >= 3:
            ns, rest = rest[1], rest[2:]
        plural, name, sub = rest[0], (rest[1] if len(rest) > 1 else None), (rest[2] if len(rest) > 2 else None)
        if plural not in kinds:
            return self.send(*status(404, 'NotFound', 'no such resource'))
        kind = kinds[plural]
        if g == 'metrics.k8s.io':
            items = [{'metadata': {'name': o['metadata']['name'], 'namespace': o['metadata']['namespace'], 'creationTimestamp': '2026-11-27T10:00:00Z'},
                      'timestamp': '2026-11-27T10:00:00Z', 'window': '30s',
                      'containers': [{'name': c['name'], 'usage': {'cpu': '12m', 'memory': '34Mi'}} for c in o['spec']['containers']]}
                     for k, o in sorted(STORE.items()) if k[3] == 'pods' and k[0] == '' and (ns is None or k[2] == ns)]
            return self.send(200, {'kind': 'PodMetricsList', 'apiVersion': 'metrics.k8s.io/v1beta1', 'metadata': {}, 'items': items})
        key = (g, v, ns or 'default', plural, name)
        dry = 'dryRun' in q
        if name is None:
            if method == 'POST':
                if 'protobuf' in (self.headers.get('Content-Type') or ''):
                    obj = pb_secret(body)
                    print('  BODY-PROTOBUF-AS-JSON %s' % json.dumps(obj), flush=True)
                else:
                    obj = json.loads(body)
                nm = obj['metadata']['name']
                if (g, v, ns or 'default', plural, nm) in STORE:
                    return self.send(*status(409, 'AlreadyExists', '%s "%s" already exists' % (plural, nm), name=nm, kind=plural))
                if dry:
                    return self.send(201, obj)
                put(g, v, plural, obj, ns or 'default')
                return self.send(201, view(obj))
            if 'watch' in q:
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Transfer-Encoding', 'chunked')
                self.end_headers()
                self.wfile.flush()
                time.sleep(2)
                self.wfile.write(b'0\r\n\r\n')
                return
            sel = (q.get('fieldSelector') or [''])[0]
            want = sel.split('metadata.name=')[1].split(',')[0] if 'metadata.name=' in sel else None
            labels = dict(t.split('=', 1) for t in (q.get('labelSelector') or [''])[0].split(',') if '=' in t)
            items = [view(o) for k, o in sorted(STORE.items()) if k[:2] == (g, v) and k[3] == plural and (ns is None or k[2] == ns) and (want is None or k[4] == want)
                     and all((o['metadata'].get('labels') or {}).get(a) == b for a, b in labels.items())]
            if plural == 'nodes' and 'as=Table' in (self.headers.get('Accept') or ''):
                # What "kubectl get nodes -o wide" prints comes from the server, as a table.
                cols = [('Name', 0), ('Status', 0), ('Roles', 0), ('Age', 0), ('Version', 0), ('Internal-IP', 1), ('External-IP', 1), ('OS-Image', 1),
                        ('Kernel-Version', 1), ('Container-Runtime', 1)]
                rows = [{'cells': [o['metadata']['name'], 'Ready', '<none>', '3d', o['status']['nodeInfo']['kubeletVersion'], o['status']['addresses'][0]['address'], '<none>',
                                   o['status']['nodeInfo']['osImage'], o['status']['nodeInfo']['kernelVersion'], o['status']['nodeInfo']['containerRuntimeVersion']],
                         'object': {'kind': 'PartialObjectMetadata', 'apiVersion': 'meta.k8s.io/v1', 'metadata': o['metadata']}} for o in items]
                return self.send(200, {'kind': 'Table', 'apiVersion': 'meta.k8s.io/v1', 'metadata': {'resourceVersion': str(RV[0])},
                                       'columnDefinitions': [{'name': n, 'type': 'string', 'format': 'name' if n == 'Name' else '', 'description': n, 'priority': pr} for n, pr in cols],
                                       'rows': rows})
            return self.send(200, {'kind': kind + 'List', 'apiVersion': (g + '/' if g else '') + v, 'metadata': {'resourceVersion': str(RV[0])}, 'items': items})
        obj = STORE.get(key)
        if obj is None and method == 'PATCH' and 'apply-patch' in (self.headers.get('Content-Type') or ''):
            # Server-side apply (helm 4) creates what isn't there.
            obj = json.loads(body)
            put(g, v, plural, obj, ns or 'default')
            return self.send(201, view(obj))
        if obj is None:
            return self.send(*status(404, 'NotFound', '%s "%s" not found' % (plural, name), name=name, kind=plural))
        if sub == 'log':
            lines = ['starting\n', 'connecting with password=%s\n' % PLANTED, 'ready\n']
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain')
            if 'follow' not in q:
                out = ''.join(lines).encode()
                self.send_header('Content-Length', str(len(out)))
                self.end_headers()
                self.wfile.write(out)
                return
            self.send_header('Transfer-Encoding', 'chunked')
            self.end_headers()
            for i, l in enumerate(lines):  # a line every 1.5 s
                if i: time.sleep(1.5)
                self.wfile.write(b'%x\r\n%s\r\n' % (len(l), l.encode()))
                self.wfile.flush()
            self.wfile.write(b'0\r\n\r\n')
            return
        if sub == 'exec':
            if (self.headers.get('Upgrade') or '').lower() != 'websocket':
                print('  -> upgrade to %s refused: WebSocket only' % self.headers.get('Upgrade'), flush=True)
                return self.send(*status(400, 'BadRequest', 'the fake API upgrades to WebSocket only'))
            protos = [x.strip() for x in (self.headers.get('Sec-WebSocket-Protocol') or '').split(',')]
            proto = 'v5.channel.k8s.io' if 'v5.channel.k8s.io' in protos else protos[0]
            accept = hashlib.sha1((self.headers['Sec-WebSocket-Key'] + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest()
            self.send_response(101)
            for k, val in (('Upgrade', 'websocket'), ('Connection', 'Upgrade'), ('Sec-WebSocket-Accept', base64.b64encode(accept).decode()), ('Sec-WebSocket-Protocol', proto)):
                self.send_header(k, val)
            self.end_headers()
            self.close_connection = True
            cmd = q.get('command') or []
            print('  EXEC %s over %s' % (' '.join(cmd), proto), flush=True)
            w, r = self.wfile, self.rfile
            if cmd[:1] == ['env']:
                # The value comes cut in two messages.
                ws_send(w, b'\x01PATH=/usr/bin\nDB_PASSWORD=' + PLANTED[:10].encode())
                time.sleep(0.3)
                ws_send(w, b'\x01' + PLANTED[10:].encode() + b'\nHOME=/root\n')
            elif cmd[:2] == ['tar', 'cf']:
                a = pod_archive()
                for i in range(0, len(a), 1000):
                    ws_send(w, b'\x01' + a[i:i + 1000])
            elif cmd[:1] == ['cat']:
                while True:
                    op, m = ws_recv(r)
                    if op == 8 or (op == 2 and m[:1] == b'\xff'):
                        break
                    if op == 2 and m[:1] == b'\x00' and len(m) > 1:
                        print('  STDIN %s' % m[1:].decode(errors='replace').replace('\n', '\\n'), flush=True)
                        ws_send(w, b'\x01' + m[1:])
            ws_send(w, b'\x03' + json.dumps({'metadata': {}, 'status': 'Success'}).encode())
            ws_send(w, struct.pack('>H', 1000), op=8)
            while ws_recv(r)[0] != 8:
                pass
            return
        if sub == 'scale':
            if method in ('PUT', 'PATCH'):
                obj['spec']['replicas'] = json.loads(body)['spec']['replicas']
                obj['metadata']['generation'] += 1
                put(g, v, plural, obj, ns)
            return self.send(200, {'kind': 'Scale', 'apiVersion': 'autoscaling/v1', 'metadata': {'name': name, 'namespace': ns, 'resourceVersion': obj['metadata']['resourceVersion']},
                                   'spec': {'replicas': obj['spec'].get('replicas', 1)}, 'status': {'replicas': obj['spec'].get('replicas', 1), 'selector': 'app=web'}})
        if method == 'GET':
            return self.send(200, view(obj))
        if method == 'DELETE':
            del STORE[key]
            return self.send(*status(200, '', '', name=name, kind=plural, uid=obj['metadata']['uid']))
        if method in ('PATCH', 'PUT'):
            new = copy.deepcopy(obj)
            if method == 'PUT':
                new = pb_secret(body) if 'protobuf' in (self.headers.get('Content-Type') or '') else json.loads(body)
            else:
                merge(new, json.loads(body))
            new['metadata']['generation'] = obj['metadata']['generation'] + (1 if new.get('spec') != obj.get('spec') else 0)
            if dry:
                new['apiVersion'], new['kind'] = obj['apiVersion'], obj['kind']
                return self.send(200, view(new))
            put(g, v, plural, new, ns)
            return self.send(200, view(new))
        return self.send(*status(405, 'MethodNotAllowed', 'method not allowed'))

    def do_GET(self): self.handle_one('GET')
    def do_POST(self): self.handle_one('POST')
    def do_PUT(self): self.handle_one('PUT')
    def do_PATCH(self): self.handle_one('PATCH')
    def do_DELETE(self): self.handle_one('DELETE')

s = http.server.ThreadingHTTPServer(('0.0.0.0', 6443), H)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
c.load_cert_chain('/certs/leaf.pem', '/certs/leaf.key')
s.socket = c.wrap_socket(s.socket, server_side=True)
print('fake kube API on :6443', flush=True)
s.serve_forever()
