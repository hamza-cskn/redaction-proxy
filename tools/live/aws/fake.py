# Fake AWS for the live test: one HTTPS server, routed by Host. It checks
# every request's Signature Version 4 with the real secret of the key the
# request names, as AWS does, with an implementation of its own, and logs
# what it found: sig=ok or why not, and which planted key signed.
import base64, hashlib, hmac, http.server, json, re, ssl, urllib.parse
S = json.load(open('/up/secrets.json'))
KEYS = {S[k + 'key_id']: (k + 'key', S[k + 'secret'], S.get(k + 'token')) for k in ('', 't_', 'w_', 'd_')}
MARK = re.compile(r'__redacted_[a-z]+_[0-9a-f]{32}__')
EMPTY = hashlib.sha256(b'').hexdigest()
REGION, CLUSTER, EKS_API = 'us-east-1', S['cluster'], S['eks_api']
def sign(secret, scope, date, canonical):
    k = ('AWS4' + secret).encode()
    for p in scope.split('/'):
        k = hmac.new(k, p.encode(), hashlib.sha256).digest()
    to_sign = 'AWS4-HMAC-SHA256\n%s\n%s\n%s' % (date, scope, hashlib.sha256(canonical.encode()).hexdigest())
    return hmac.new(k, to_sign.encode(), hashlib.sha256).hexdigest()
def canonical(method, path, query, headers, signed, payload, service):
    pairs = sorted(tuple((p + '=').split('=', 2)[:2]) for p in query.split('&') if p and not p.startswith('X-Amz-Signature='))
    lines = [method, (path if service == 's3' else urllib.parse.quote(path, safe='/~')) or '/', '&'.join('%s=%s' % p for p in pairs)]
    return '\n'.join(lines + ['%s:%s' % (n, headers.get(n, '<missing>')) for n in signed] + ['', ';'.join(signed), payload])
def check(method, path, query, headers, body, credential, signed, sig, date, token, payload):
    """Returns (who signed, 'ok' or what is wrong)."""
    parts = credential.split('/')
    if len(parts) != 5 or parts[4] != 'aws4_request':
        return 'none', 'bad:credential'
    key = KEYS.get(parts[0])
    if not key:
        return ('MARKER' if MARK.search(parts[0]) else 'unknown'), 'bad:key-id'
    if (token or None) != key[2]:
        return key[0], 'bad:session-token'
    scope = '/'.join(parts[1:])
    if sign(key[1], scope, date, canonical(method, path, query, headers, signed, payload, parts[3])) != sig:
        return key[0], 'bad:signature'
    return key[0], 'ok'
def eks_token(token):
    """A token as EKS checks it: a presigned STS GetCallerIdentity for this cluster."""
    if not token.startswith('k8s-aws-v1.'):
        return 'none', 'bad:no-eks-token'
    raw = token[len('k8s-aws-v1.'):]
    u = urllib.parse.urlsplit(base64.urlsafe_b64decode(raw + '=' * (-len(raw) % 4)).decode())
    q = dict(urllib.parse.parse_qsl(u.query))
    if u.netloc != 'sts.%s.amazonaws.com' % REGION or q.get('Action') != 'GetCallerIdentity':
        return 'none', 'bad:url'
    return check('GET', u.path, u.query, {'host': u.netloc, 'x-k8s-aws-id': CLUSTER}, b'', q.get('X-Amz-Credential', ''),
                 q.get('X-Amz-SignedHeaders', '').split(';'), q.get('X-Amz-Signature'), q.get('X-Amz-Date'), q.get('X-Amz-Security-Token'), EMPTY)
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def signature(self, body):
        u = urllib.parse.urlsplit(self.path)
        headers = {k.lower(): ','.join(' '.join(v.split()) for v in self.headers.get_all(k)) for k in self.headers.keys()}
        auth = self.headers.get('Authorization') or ''
        if auth.startswith('AWS4-HMAC-SHA256 '):
            f = dict(p.strip().split('=', 1) for p in auth[len('AWS4-HMAC-SHA256 '):].split(','))
            payload = self.headers.get('X-Amz-Content-Sha256') or hashlib.sha256(body).hexdigest()
            if re.fullmatch('[0-9a-f]{64}', payload) and payload != hashlib.sha256(body).hexdigest():
                return 'none', 'bad:payload-hash'
            return check(self.command, u.path, u.query, headers, body, f.get('Credential', ''), f.get('SignedHeaders', '').split(';'), f.get('Signature'),
                         self.headers.get('X-Amz-Date'), self.headers.get('X-Amz-Security-Token'), payload)
        q = dict(urllib.parse.parse_qsl(u.query))
        if 'X-Amz-Signature' in q:
            return check(self.command, u.path, u.query, headers, body, q.get('X-Amz-Credential', ''), q.get('X-Amz-SignedHeaders', '').split(';'),
                         q['X-Amz-Signature'], q.get('X-Amz-Date'), q.get('X-Amz-Security-Token'), 'UNSIGNED-PAYLOAD')
        return 'none', 'bad:unsigned'
    def handle_any(self):
        host = (self.headers.get('Host') or '').split(':')[0].lower()
        body = self.rfile.read(int(self.headers.get('Content-Length') or 0))
        auth = self.headers.get('Authorization') or ''
        try:
            who, sig = eks_token(auth[7:]) if host == EKS_API else self.signature(body)
        except Exception as e:
            who, sig = 'none', 'bad:%s' % type(e).__name__
        leak = 'MARKER' if MARK.search(self.path + auth + body.decode(errors='replace') + str(self.headers)) else 'none'
        print('REQ %s %s %s | sig=%s key=%s marker=%s' % (host, self.command, self.path[:120], sig, who, leak), flush=True)
        if sig != 'ok':
            print('    RAW %r %r' % (auth[:300], dict(self.headers)), flush=True)
            code, ctype, out = 403, 'application/json', {"__type": "SignatureDoesNotMatch", "message": sig}
        else:
            code, ctype, out = self.route(host, urllib.parse.urlsplit(self.path), body.decode(errors='replace'))
        print('    -> %d' % code, flush=True)
        out = out if isinstance(out, bytes) else (json.dumps(out) if not isinstance(out, str) else out).encode()
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(out)))
        if host.endswith('.s3.%s.amazonaws.com' % REGION):
            self.send_header('ETag', '"%s"' % hashlib.md5(S['object'].encode()).hexdigest())
            self.send_header('Last-Modified', 'Sat, 28 Nov 2026 10:00:00 GMT')
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(out)
    do_GET = do_POST = do_PUT = do_HEAD = handle_any
    def route(self, host, u, body):
        X, AJ = 'text/xml', 'application/x-amz-json-1.1'
        target = self.headers.get('X-Amz-Target') or ''
        if host == 'sts.%s.amazonaws.com' % REGION and 'Action=AssumeRole' in body:
            return 200, X, ('<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleResult><AssumedRoleUser><AssumedRoleId>AROAQ7XPLMNB4TR2WZ5K:rplive</AssumedRoleId>'
                            '<Arn>arn:aws:sts::123456789012:assumed-role/deploy/rplive</Arn></AssumedRoleUser><Credentials><AccessKeyId>%s</AccessKeyId><SecretAccessKey>%s</SecretAccessKey>'
                            '<SessionToken>%s</SessionToken><Expiration>2026-11-30T12:00:00Z</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>' % (S['d_key_id'], S['d_secret'], S['d_token']))
        if host in ('sts.%s.amazonaws.com' % REGION, 'aws.corp.test'):
            return 200, X, ('<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult>'
                            '<Arn>arn:aws:iam::123456789012:user/rplive</Arn><UserId>AIDAQ7XPLMNB4TR2WZ5K</UserId><Account>123456789012</Account>'
                            '</GetCallerIdentityResult><ResponseMetadata><RequestId>01234567-89ab-cdef-0123-456789abcdef</RequestId></ResponseMetadata></GetCallerIdentityResponse>')
        if host.startswith('secretsmanager.') and target == 'secretsmanager.GetSecretValue':
            name = json.loads(body)['SecretId']
            value = S['sm_value'] if name == 'prod/api-key' else json.dumps({"username": "admin", "password": S['sm_password'], "host": "db.corp.test"})
            return 200, AJ, {"ARN": "arn:aws:secretsmanager:us-east-1:123456789012:secret:" + name, "Name": name, "VersionId": "0f3a9c2b-7d1e-4f60-8a5b-2c4d6e8f0a1b",
                             "SecretString": value, "VersionStages": ["AWSCURRENT"], "CreatedDate": 1795953600.0}
        if host.startswith('ssm.') and target == 'AmazonSSM.GetParameter':
            name = json.loads(body)['Name']
            return 200, AJ, {"Parameter": {"Name": name, "Type": "SecureString", "Value": S['ssm_value'], "Version": 3, "LastModifiedDate": 1795953600.0,
                                           "ARN": "arn:aws:ssm:us-east-1:123456789012:parameter" + name, "DataType": "text"}}
        if host == 's3.%s.amazonaws.com' % REGION:
            return 200, 'application/xml', ('<?xml version="1.0" encoding="UTF-8"?>\n<ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Owner><ID>0123456789abcdef</ID></Owner>'
                                            '<Buckets><Bucket><Name>rplive-bucket</Name><CreationDate>2026-11-28T10:00:00.000Z</CreationDate></Bucket></Buckets></ListAllMyBucketsResult>')
        if host == 'rplive-bucket.s3.%s.amazonaws.com' % REGION:
            if self.command == 'PUT':
                print('    PUT %d bytes, encoding %s' % (len(body), self.headers.get('Content-Encoding')), flush=True)
                return 200, 'application/xml', ''
            if u.path == '/hello.txt':
                return 200, 'text/plain', S['object']
            return 200, 'application/xml', ('<?xml version="1.0" encoding="UTF-8"?>\n<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>rplive-bucket</Name><Prefix></Prefix>'
                                            '<KeyCount>1</KeyCount><MaxKeys>1000</MaxKeys><Delimiter>/</Delimiter><EncodingType>url</EncodingType><IsTruncated>false</IsTruncated><Contents><Key>hello.txt</Key>'
                                            '<LastModified>2026-11-28T10:00:00.000Z</LastModified><ETag>&quot;0&quot;</ETag><Size>%d</Size><StorageClass>STANDARD</StorageClass></Contents></ListBucketResult>' % len(S['object']))
        if host == EKS_API:
            return 200, 'application/json', {"kind": "PodList", "apiVersion": "v1", "metadata": {"resourceVersion": "1"},
                                             "items": [{"metadata": {"name": "web-5d9c7-abcde", "namespace": "default"}}]}
        return 404, 'text/plain', 'unknown host or operation'
    def log_message(self, *a): pass
s = http.server.ThreadingHTTPServer(('0.0.0.0', 443), H)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
c.load_cert_chain('/up/leaf.pem', '/up/leaf.key')
s.socket = c.wrap_socket(s.socket, server_side=True)
print('fake AWS ready', flush=True)
s.serve_forever()
