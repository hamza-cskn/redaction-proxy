# Fake npm registry, pip "simple" index and Maven repo on one TLS port,
# told apart by the Host header. Logs what credentials arrive, classified:
# REAL (the expected secret), MARKER (a __redacted_ marker), or OTHER.
import base64, hashlib, http.server, io, json, os, ssl, zipfile

E = os.environ
BASIC = {'pypi.test': ('deploy', E['PIP_PASS']), 'maven.test': ('mvnuser', E['MVN_PASS']),
         'gradle.test': ('gradleuser', E['GRADLE_PASS'])}
SECRETS = [E['NPM_TOKEN'], E['PIP_PASS'], E['MVN_PASS'], E['GRADLE_PASS']]


def zipped(files):
    b = io.BytesIO()
    with zipfile.ZipFile(b, 'w', zipfile.ZIP_DEFLATED) as z:
        for n, c in files.items():
            z.writestr(n, c)
    return b.getvalue()


WHEEL = zipped({
    'rpstdemo/__init__.py': 'VALUE = "from the private index"\n',
    'rpstdemo-1.0.dist-info/METADATA': 'Metadata-Version: 2.1\nName: rpstdemo\nVersion: 1.0\n',
    'rpstdemo-1.0.dist-info/WHEEL': 'Wheel-Version: 1.0\nGenerator: rpst\nRoot-Is-Purelib: true\nTag: py3-none-any\n',
    'rpstdemo-1.0.dist-info/RECORD': 'rpstdemo/__init__.py,,\nrpstdemo-1.0.dist-info/METADATA,,\nrpstdemo-1.0.dist-info/WHEEL,,\nrpstdemo-1.0.dist-info/RECORD,,\n',
})
JAR = zipped({'META-INF/MANIFEST.MF': 'Manifest-Version: 1.0\n', 'rpst.txt': 'from the private repo\n'})
POM = lambda a, p: ('<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion>'
                    '<groupId>com.rpst</groupId><artifactId>%s</artifactId><version>1.0</version><packaging>%s</packaging></project>' % (a, p)).encode()
FILES = {
    'pypi.test': {
        '/simple/rpstdemo/': ('text/html', ('<html><body><a href="/packages/rpstdemo-1.0-py3-none-any.whl#sha256=%s">rpstdemo-1.0-py3-none-any.whl</a></body></html>'
                                           % hashlib.sha256(WHEEL).hexdigest()).encode()),
        '/packages/rpstdemo-1.0-py3-none-any.whl': ('application/octet-stream', WHEEL),
    },
}
REPO = {
    '/repo/com/rpst/parent/1.0/parent-1.0.pom': ('text/xml', POM('parent', 'pom')),
    '/repo/com/rpst/lib/1.0/lib-1.0.pom': ('text/xml', POM('lib', 'jar')),
    '/repo/com/rpst/lib/1.0/lib-1.0.jar': ('application/java-archive', JAR),
}
for p, (t, c) in list(REPO.items()):
    REPO[p + '.sha1'] = ('text/plain', hashlib.sha1(c).hexdigest().encode())
FILES['maven.test'] = FILES['gradle.test'] = REPO


def classify(s):
    if s is None:
        return 'NONE'
    out = []
    if any(x in s for x in SECRETS):
        out.append('REAL')
    if '__redacted_' in s:
        out.append('MARKER')
    return '+'.join(out) or 'OTHER'


class H(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def creds(self):
        a = self.headers.get('Authorization')
        if a and a.lower().startswith('basic '):
            try:
                return a, base64.b64decode(a[6:]).decode(errors='replace')
            except Exception:
                pass
        return a, a

    def handle_any(self):
        host = (self.headers.get('Host') or '').split(':')[0]
        body = self.rfile.read(int(self.headers.get('Content-Length') or 0))
        raw, dec = self.creds()
        path = self.path.split('?')[0]
        # The value itself is printed so the host-side check can compare it; it is a fake.
        print('REQ host=%s %s %s auth=%s authvalue=%r body=%dB bodyclass=%s' % (
            host, self.command, path, classify(dec), dec, len(body), classify(body.decode(errors='replace')) if body else '-'), flush=True)
        if host == 'npm.test':
            if raw != 'Bearer ' + E['NPM_TOKEN']:
                return self.send(401, 'application/json', b'{"error":"bad token"}')
            if self.command == 'PUT':
                try:
                    doc = json.loads(body)
                    att = doc.get('_attachments', {})
                    print('PUBLISH name=%s versions=%s attachments=%s' % (doc.get('name'), list(doc.get('versions', {})),
                          {k: len(base64.b64decode(v['data'])) for k, v in att.items()}), flush=True)
                except Exception as e:
                    print('PUBLISH unparsable: %r' % e, flush=True)
                    return self.send(400, 'application/json', b'{"error":"bad body"}')
                return self.send(201, 'application/json', b'{"ok":true}')
            return self.send(404, 'application/json', b'{"error":"not found"}')
        if host in BASIC:
            u, p = BASIC[host]
            if dec != u + ':' + p:
                return self.send(401, 'text/plain', b'auth required', {'WWW-Authenticate': 'Basic realm="rpst"'})
            f = FILES[host].get(path)
            if f and self.command in ('GET', 'HEAD'):
                return self.send(200, f[0], f[1])
        self.send(404, 'text/plain', b'not found')

    do_GET = do_PUT = do_POST = do_HEAD = handle_any

    def send(self, code, ctype, out, extra=None):
        print('RESP %d' % code, flush=True)
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(out)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(out)

    def log_message(self, *a):
        pass


s = http.server.ThreadingHTTPServer(('0.0.0.0', 443), H)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
c.load_cert_chain('/certs/leaf.pem', '/certs/leaf.key')
s.socket = c.wrap_socket(s.socket, server_side=True)
print('listening', flush=True)
s.serve_forever()
