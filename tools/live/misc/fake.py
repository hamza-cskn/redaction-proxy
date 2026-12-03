# Fake upstreams for the rpst-misc live test: one HTTPS server, routed by Host.
# Every request is logged with what it carried: REAL:<name> (a planted fake
# secret arrived in clear), MARKER (a proxy marker arrived), or none.
import http.server, ssl, json, base64, re, hashlib, struct, secrets, urllib.parse
S = json.load(open('/up/secrets.json'))
MARK = re.compile(r'__redacted_[a-z]+_[0-9a-f]{32}__')
def cls(text):
    k = ['REAL:' + n for n, v in S.items() if v in text]
    if MARK.search(text): k.append('MARKER')
    return ','.join(k) or 'none'
def b64(s): return base64.b64encode(s.encode()).decode()
KUBECONFIG = '''apiVersion: v1
kind: Config
clusters:
- name: rpst-aks
  cluster:
    server: https://rpst-aks-dns-1a2b3c4d.hcp.westeurope.azmk8s.io:443
users:
- name: clusterUser_rg_rpst-aks
  user:
    token: %s
contexts:
- name: rpst-aks
  context:
    cluster: rpst-aks
    user: clusterUser_rg_rpst-aks
current-context: rpst-aks
''' % S['aks_token']
TFSTATE = {"version": 4, "terraform_version": "1.9.8", "serial": 12, "lineage": "5f0c9a1e-0b1d-4e2f-9a3b-7c8d9e0f1a2b",
  "outputs": {"db_password": {"value": S['tf_db_password'], "type": "string", "sensitive": True},
              "db_endpoint": {"value": "appdb.internal:5432", "type": "string"}},
  "resources": [{"mode": "managed", "type": "random_password", "name": "db", "provider": "provider[\"registry.terraform.io/hashicorp/random\"]",
     "instances": [{"schema_version": 3, "attributes": {"id": "none", "length": 28, "result": S['tf_db_password'], "special": False}}]}]}
def b64u(s): return base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))
def rs256_ok(jwt, n):
    # RS256 by hand (no library here): the signature, raised to e, is the padded SHA-256 of what was signed.
    try:
        h, p, sig = jwt.split('.')
        want = b'\x00\x01' + b'\xff' * 202 + b'\x00' + bytes.fromhex('3031300d060960864801650304020105000420') + hashlib.sha256((h + '.' + p).encode()).digest()
        return pow(int.from_bytes(b64u(sig), 'big'), 65537, n).to_bytes(256, 'big') == want
    except Exception:
        return False
REFRESH = {'device': secrets.token_urlsafe(48), 'current': None, 'n': 0}
def ws_send(w, payload, op=1):
    n = len(payload)
    w.write(bytes([0x80 | op]) + (bytes([n]) if n < 126 else b'\x7e' + struct.pack('>H', n)) + payload)
    w.flush()
def ws_recv(r):
    h = r.read(2)
    if len(h) < 2: return 8, b''
    op, n = h[0] & 0x0f, h[1] & 0x7f
    if n == 126: n = struct.unpack('>H', r.read(2))[0]
    key = r.read(4) if h[1] & 0x80 else b'\0\0\0\0'
    return op, bytes(b ^ key[i % 4] for i, b in enumerate(r.read(n)))
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def ws(self):
        # An echo over WebSocket that greets with a secret.
        accept = hashlib.sha1((self.headers['Sec-WebSocket-Key'] + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest()
        self.send_response(101)
        for k, v in (('Upgrade', 'websocket'), ('Connection', 'Upgrade'), ('Sec-WebSocket-Accept', base64.b64encode(accept).decode())):
            self.send_header(k, v)
        self.end_headers()
        self.close_connection = True
        ws_send(self.wfile, json.dumps({"event": "hello", "session_secret": S['kv_value']}).encode())
        while True:
            op, m = ws_recv(self.rfile)
            if op == 8:
                ws_send(self.wfile, m[:2], op=8)
                return
            if op == 1:
                print('    WS-MSG %s' % cls(m.decode(errors='replace')), flush=True)
                ws_send(self.wfile, b'echo: ' + m)
    def handle_any(self):
        host = (self.headers.get('Host') or '').split(':')[0].lower()
        body = self.rfile.read(int(self.headers.get('Content-Length') or 0)).decode(errors='replace')
        auth = self.headers.get('Authorization') or ''
        dec = auth
        if auth.lower().startswith('basic '):
            try: dec = 'Basic ' + base64.b64decode(auth[6:]).decode()
            except Exception: pass
        print('REQ %s %s %s | path=%s auth=%s body=%s' % (host, self.command, self.path[:160], cls(self.path), cls(dec), cls(body)), flush=True)
        print('    RAW auth=%r body=%r' % (dec[:120], body[:300]), flush=True)
        if host == 'ws.corp.test' and auth == 'Bearer ' + S['ws_token'] and (self.headers.get('Upgrade') or '').lower() == 'websocket':
            print('    -> 101', flush=True)
            return self.ws()
        code, ctype, out = self.route(host, auth, dec, body)
        print('    -> %d' % code, flush=True)
        out = out if isinstance(out, bytes) else (json.dumps(out) if not isinstance(out, str) else out).encode()
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(out)))
        self.end_headers()
        self.wfile.write(out)
    do_GET = do_POST = do_PUT = handle_any
    def route(self, host, auth, dec, body):
        J = 'application/json'
        bearer = auth.split(' ', 1)[1] if ' ' in auth else ''
        if host == 'hooks.slack.com':
            return (200, 'text/plain', 'ok') if self.path == S['slack_path'] else (404, 'text/plain', 'no_service')
        if host == 'hooks.corp.test':
            return (200, 'text/plain', 'ok') if self.path == S['ops_path'] else (404, 'text/plain', 'no_service')
        if host == 'ws.corp.test':
            return 401, J, {"error": "a bearer token and a WebSocket handshake, please"}
        if host == 'evil.test':
            return 200, 'text/plain', 'evil got it'
        if host == 'api.github.com':
            if bearer != S['gh_token']:
                return 401, J, {"message": "Bad credentials", "status": "401"}
            if self.command == 'POST' and self.path == '/repos/acme/app/pulls':
                return 201, J, {"number": 7, "html_url": "https://github.com/acme/app/pull/7", "title": json.loads(body).get('title')}
            if self.path.startswith('/repos/acme/app/pulls'):
                return 200, J, [{"number": 6, "title": "fix login", "state": "open", "html_url": "https://github.com/acme/app/pull/6"}]
            return 200, J, {"login": "rpst-bot"}
        if host == 'login.microsoftonline.com':
            form = dict(urllib.parse.parse_qsl(body))
            tokens = {"token_type": "Bearer", "expires_in": 3599, "ext_expires_in": 3599, "access_token": S['az_token']}
            if self.path.endswith('/devicecode'):
                return 200, J, {"user_code": "RPLIVE123", "device_code": REFRESH['device'], "verification_uri": "https://microsoft.com/devicelogin", "expires_in": 900, "interval": 1}
            if form.get('grant_type') in ('urn:ietf:params:oauth:grant-type:device_code', 'refresh_token'):
                # A refresh token is good once: each use gives the next one.
                first = form.get('grant_type') != 'refresh_token'
                if form.get('device_code') != REFRESH['device'] if first else form.get('refresh_token') != REFRESH['current']:
                    return 400, J, {"error": "invalid_grant", "error_description": "AADSTS70000: the grant is not valid."}
                REFRESH['current'] = '0.AXoA' + secrets.token_urlsafe(60)
                if not first:
                    REFRESH['n'] += 1
                    print('    REFRESH ok %d' % REFRESH['n'], flush=True)
                return 200, J, dict(tokens, refresh_token=REFRESH['current'])
            if form.get('client_secret') == S['az_secret']:
                if form.get('scope') == 'https://vault.azure.net/.default':
                    tokens['access_token'] = S['kv_token']
                return 200, J, tokens
            return 401, J, {"error": "invalid_client", "error_description": "AADSTS7000215: Invalid client secret provided."}
        if host == 'oauth2.googleapis.com':
            form = dict(urllib.parse.parse_qsl(body))
            a = form.get('assertion', '')
            try: hdr, claims = (json.loads(b64u(x)) for x in a.split('.')[:2])
            except Exception: hdr, claims = {}, {}
            if (form.get('grant_type') == 'urn:ietf:params:oauth:grant-type:jwt-bearer' and rs256_ok(a, int(S['sa_modulus'], 16))
                    and hdr.get('kid') == S['sa_key_id'] and claims.get('iss') == S['sa_email'] and claims.get('aud') == 'https://oauth2.googleapis.com/token'):
                print('    ASSERTION ok', flush=True)
                return 200, J, {"access_token": S['gcp_token'], "expires_in": 3599, "token_type": "Bearer"}
            return 400, J, {"error": "invalid_grant", "error_description": "Invalid JWT Signature."}
        if host == 'management.azure.com':
            if bearer != S['az_token']:
                return 401, J, {"error": {"code": "InvalidAuthenticationToken"}}
            return 200, J, {"kubeconfigs": [{"name": "clusterUser", "value": b64(KUBECONFIG)}]}
        if host == 'rpst-aks-dns-1a2b3c4d.hcp.westeurope.azmk8s.io':
            if bearer != S['aks_token']:
                return 401, J, {"kind": "Status", "apiVersion": "v1", "status": "Failure", "message": "Unauthorized", "reason": "Unauthorized", "code": 401}
            return 200, J, {"major": "1", "minor": "34", "gitVersion": "v1.34.1-fake-aks", "platform": "linux/arm64"}
        if host == 'rpstvault.vault.azure.net':
            if bearer != S['kv_token']:
                return 401, J, {"error": {"code": "Unauthorized"}}
            return 200, J, {"value": S['kv_value'], "id": "https://rpstvault.vault.azure.net/secrets/db-password/0f3a9c2b7d1e4f60", "attributes": {"enabled": True}}
        if host == 'tfstate.corp.test':
            if dec != 'Basic tf:' + S['tf_http_password']:
                return 401, J, {"error": "unauthorized"}
            return 200, J, json.dumps(TFSTATE, indent=2)
        return 404, 'text/plain', 'unknown host'
    def log_message(self, *a): pass
s = http.server.ThreadingHTTPServer(('0.0.0.0', 443), H)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
c.load_cert_chain('/up/leaf.pem', '/up/leaf.key')
s.socket = c.wrap_socket(s.socket, server_side=True)
print('fake upstream ready', flush=True)
s.serve_forever()
