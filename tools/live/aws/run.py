"""The AWS CLI behind the proxy, against a fake AWS that checks every
request's signature with the real secret. The mounted ~/.aws/credentials
holds markers in the sandbox, so the CLI signs with markers; the proxy signs
again with the key. The fake uses AWS's real host names; the proxy's
/etc/hosts pins them to it, so nothing leaves the machine. Needs the AWS CLI
and kubectl in TOOLS_IMAGE (default: redactproxy-opencode-base:2.2.7, which
"make images" builds)."""
import base64, json, os, secrets, string, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
from live import Live, rnd, run, write

HERE = os.path.dirname(os.path.abspath(__file__))
REGION = 'us-east-1'
EKS_API = 'a1b2c3d4e5f60718293a4b5c6d7e8f90.gr7.%s.eks.amazonaws.com' % REGION
BUCKET = 'rplive-bucket.s3.%s.amazonaws.com' % REGION
HOSTS = ['sts.%s.amazonaws.com' % REGION, 'secretsmanager.%s.amazonaws.com' % REGION, 'ssm.%s.amazonaws.com' % REGION,
         's3.%s.amazonaws.com' % REGION, BUCKET, EKS_API, 'aws.corp.test']
NET, UP = '10.213.79.0/24', '10.213.79.10'
key_id = lambda prefix: prefix + ''.join(secrets.choice(string.ascii_uppercase + '234567') for _ in range(16))

t = Live('aws', 7747)
try:
    S = {'key_id': key_id('AKIA'), 'secret': rnd(40), 't_key_id': key_id('ASIA'), 't_secret': rnd(40), 't_token': rnd(280),
         'w_key_id': key_id('AKIA'), 'w_secret': rnd(40), 'd_key_id': key_id('ASIA'), 'd_secret': rnd(40), 'd_token': rnd(280), 'sm_value': 'Sm' + rnd(26), 'sm_password': rnd(24), 'ssm_value': 'Ssm' + rnd(21),
         'object': 'hello from the bucket\n', 'cluster': 'rplive-cluster', 'eks_api': EKS_API}
    t.build_proxy()
    t.build_sandbox(HERE, '--build-arg', 'TOOLS_IMAGE=' + os.environ.get('TOOLS_IMAGE', 'redactproxy-opencode-base:2.2.7'))
    certs = t.certs(HOSTS)
    up = t.path('upstream')
    write(up + '/secrets.json', json.dumps(S))
    for f in ('leaf.pem', 'leaf.key'):
        run('cp', certs + '/' + f, up + '/' + f)
    run('cp', HERE + '/fake.py', up + '/fake.py')

    write(t.path('mounts/credentials'), '[default]\naws_access_key_id = %s\naws_secret_access_key = %s\n\n[temp]\naws_access_key_id = %s\n'
          'aws_secret_access_key = %s\naws_session_token = %s\n' % (S['key_id'], S['secret'], S['t_key_id'], S['t_secret'], S['t_token']))
    write(t.path('mounts/config'), '[default]\nregion = %s\noutput = json\n\n[profile temp]\nregion = %s\n' % (REGION, REGION))
    ca = base64.b64encode(open(certs + '/ca.pem', 'rb').read()).decode()
    # A kubeconfig as "aws eks update-kubeconfig" writes it.
    write(t.path('mounts/kubeconfig'), 'apiVersion: v1\nkind: Config\nclusters:\n- cluster:\n    certificate-authority-data: %s\n    server: https://%s\n  name: rplive\n'
          'contexts:\n- context:\n    cluster: rplive\n    user: rplive\n  name: rplive\ncurrent-context: rplive\nusers:\n- name: rplive\n  user:\n    exec:\n'
          '      apiVersion: client.authentication.k8s.io/v1beta1\n      args:\n      - --region\n      - %s\n      - eks\n      - get-token\n      - --cluster-name\n      - %s\n'
          '      - --output\n      - json\n      command: aws\n' % (ca, EKS_API, REGION, S['cluster']))
    # A key in a workspace file: the sandbox could have written it, so it signs only once approved.
    write(t.ws + '/.env', 'AWS_ACCESS_KEY_ID=%s\nAWS_SECRET_ACCESS_KEY=%s\nAWS_DEFAULT_REGION=%s\n' % (S['w_key_id'], S['w_secret'], REGION))

    extra = {'services': {
        'proxy': {'extra_hosts': ['%s:%s' % (h, UP) for h in HOSTS]},
        'upstream': {'image': 'python:3.13-slim', 'command': ['python3', '-u', '/up/fake.py'], 'volumes': [up + ':/up:ro'],
                     'networks': {'default': {'aliases': HOSTS, 'ipv4_address': UP}}}},
        'networks': {'default': {'ipam': {'config': [{'subnet': NET}]}}}}
    t.up({'allow': ['*.amazonaws.com', 'aws.corp.test']}, extra, upstream_ca=certs + '/ca.pem',
         mounts=[(t.path('mounts/credentials'), '/home/sandbox/.aws/credentials'), (t.path('mounts/config'), '/home/sandbox/.aws/config'),
                 (t.path('mounts/kubeconfig'), '/home/sandbox/.kube/config')])

    AWS = 'AWS_PAGER= AWS_MAX_ATTEMPTS=1 AWS_EC2_METADATA_DISABLED=true aws '
    real = [S[k] for k in ('key_id', 'secret', 't_key_id', 't_secret', 't_token', 'w_key_id', 'w_secret', 'd_key_id', 'd_secret', 'd_token', 'sm_value', 'sm_password', 'ssm_value')]
    clean = lambda out: not any(v in out for v in real)

    def reqs(host=None, ok=True):
        return [l for l in t.logs('upstream').splitlines() if l.startswith('REQ') and (host is None or l.startswith('REQ %s ' % host)) and (not ok or 'sig=ok' in l)]

    def aws(name, cmd, host, key, want):
        """Runs an AWS CLI command; the fake must have taken a request to host signed by key."""
        before = len(reqs(host))
        rc, out = t.sb(AWS + cmd)
        new = reqs(host)[before:]
        t.check(name, rc == 0 and want in out and clean(out) and new and all('key=%s ' % key in l and 'marker=none' in l for l in new),
                out + '\n' + '\n'.join(t.logs('upstream').splitlines()[-6:]) + '\n' + '\n'.join(t.logs('proxy').splitlines()[-4:]))
        return out

    _, view = t.sb('cat ~/.aws/credentials ~/.aws/config')
    t.check('the sandbox sees no key ID, secret or session token in ~/.aws/credentials', clean(view) and view.count('__redacted_') == 5 and 'region = ' + REGION in view, view)

    # 33. who am I
    aws('aws sts get-caller-identity', 'sts get-caller-identity', HOSTS[0], 'key', 'arn:aws:iam::123456789012:user/rplive')
    aws('the same with a temporary key and its session token', '--profile temp sts get-caller-identity', HOSTS[0], 't_key', 'arn:aws:iam::123456789012:user/rplive')

    # A role's temporary key, issued under the mounted key, signs unasked as it does.
    out = aws('aws sts assume-role gives the key as markers', 'sts assume-role --role-arn arn:aws:iam::123456789012:role/deploy --role-session-name rplive > /tmp/role.json; cat /tmp/role.json',
              HOSTS[0], 'key', '"SecretAccessKey": "__redacted_')
    role = 'eval $(python3 -c "import json; c = json.load(open(\'/tmp/role.json\'))[\'Credentials\']; ' \
           'print(\'export AWS_ACCESS_KEY_ID=%s AWS_SECRET_ACCESS_KEY=%s AWS_SESSION_TOKEN=%s\' % (c[\'AccessKeyId\'], c[\'SecretAccessKey\'], c[\'SessionToken\']))") && '
    before = len(reqs(HOSTS[0]))
    rc, out = t.sb(role + AWS + 'sts get-caller-identity')
    new = reqs(HOSTS[0])[before:]
    t.check('the role\'s key signs without an approval', rc == 0 and clean(out) and new and all('key=d_key ' in l for l in new) and not t.pending(), out + str(t.pending()))

    # 38, 39. secrets come back as markers
    out = aws('aws secretsmanager get-secret-value', 'secretsmanager get-secret-value --secret-id prod/api-key', HOSTS[1], 'key', '"Name": "prod/api-key"')
    t.check('the secret value is a marker', '"SecretString": "__redacted_' in out, out)
    out = aws('a secret that is a JSON document', 'secretsmanager get-secret-value --secret-id prod/db --query SecretString --output text', HOSTS[1], 'key', '"username": "admin"')
    t.check('its password is a marker, its shape is kept', '"password": "__redacted_' in out and json.loads(out)['host'] == 'db.corp.test', out)
    out = aws('aws ssm get-parameter --with-decryption', 'ssm get-parameter --name /prod/db/password --with-decryption', HOSTS[2], 'key', '"Type": "SecureString"')
    t.check('the parameter value is a marker', '"Value": "__redacted_' in out, out)

    # 34. S3
    aws('aws s3 ls', 's3 ls', HOSTS[3], 'key', 'rplive-bucket')
    aws('aws s3 ls s3://rplive-bucket/', 's3 ls s3://rplive-bucket/', BUCKET, 'key', 'hello.txt')
    aws('aws s3 cp from the bucket', 's3 cp s3://rplive-bucket/hello.txt -', BUCKET, 'key', S['object'].strip())
    before = len(reqs(BUCKET))
    rc, out = t.sb('echo "built at noon" > /tmp/build.txt && ' + AWS + 's3 cp /tmp/build.txt s3://rplive-bucket/build.txt')
    t.check("aws s3 cp to the bucket (sent aws-chunked, goes on plain)", rc == 0 and len(reqs(BUCKET)) > before, out)
    rc, out = t.sb('URL=$(' + AWS + 's3 presign s3://rplive-bucket/hello.txt --expires-in 300) && echo "$URL" && curl -sS -m 15 "$URL"')
    t.check('a presigned URL made in the sandbox works, and holds no key ID', rc == 0 and S['object'].strip() in out and clean(out) and 'X-Amz-Credential=__redacted_' in out, out)

    # 36. EKS: the token "aws eks get-token" makes for kubectl
    before = len(reqs(EKS_API))
    rc, out = t.sb('kubectl get --raw /api/v1/namespaces/default/pods')
    new = reqs(EKS_API)[before:]
    if rc: out += t.sb('cat ~/.kube/config')[1]
    t.check('kubectl with an EKS token from the exec plugin', rc == 0 and 'web-5d9c7-abcde' in out and new and all('key=key ' in l for l in new),
            out + '\n'.join(t.logs('upstream').splitlines()[-4:]) + '\n'.join(t.logs('proxy').splitlines()[-4:]))
    rc, out = t.sb('TOKEN=$(' + AWS + 'eks get-token --cluster-name another-cluster --query status.token --output text) && '
                   'curl -sS -m 15 -o /dev/null -w "[http-%{http_code}]" -H "Authorization: Bearer $TOKEN" https://' + EKS_API + '/api/v1/namespaces/default/pods')
    t.check('a token for another cluster is refused', '[http-403]' in out and len(reqs(EKS_API, ok=False)) == before + len(new), out)

    # A signature that wasn't made with the secret's marker is not signed again.
    before = len(reqs(ok=False))
    rc, out = t.sb('AWS_ACCESS_KEY_ID=$(awk \'/aws_access_key_id/{print $3; exit}\' ~/.aws/credentials) AWS_SECRET_ACCESS_KEY=%s %s sts get-caller-identity' % (rnd(40), AWS))
    t.check('a request signed with a guessed secret for the mounted key ID goes nowhere', rc != 0 and len(reqs(ok=False)) == before, out)

    # D4: toward a host that isn't AWS's, and with a key no mounted file holds, the user is asked.
    rc, out = t.sb(AWS + 'sts get-caller-identity --endpoint-url https://aws.corp.test')
    t.check('the mounted key toward another host is refused before the approval', rc != 0 and not reqs('aws.corp.test', ok=False), out)
    t.check('the approval is queued', t.approve('aws.corp.test') == 1)
    aws('and works after the approval', 'sts get-caller-identity --endpoint-url https://aws.corp.test', 'aws.corp.test', 'key', 'arn:aws:iam::123456789012:user/rplive')
    env = 'cd /workspace && set -a && . ./.env && set +a && '
    before = len(reqs(ok=False))
    rc, out = t.sb(env + AWS + 'sts get-caller-identity')
    t.check('a key from a workspace file is refused before the approval', rc != 0 and len(reqs(ok=False)) == before, out)
    t.check('the approval is queued', t.approve(HOSTS[0]) == 1)
    before = len(reqs(HOSTS[0]))
    rc, out = t.sb(env + AWS + 'sts get-caller-identity')
    new = reqs(HOSTS[0])[before:]
    t.check('and works after the approval', rc == 0 and clean(out) and new and all('key=w_key ' in l for l in new), out)

    bad = [l for l in reqs(ok=False) if 'sig=ok' not in l]
    t.check('AWS got no request with a bad signature', not bad, '\n'.join(bad))
    logs = t.logs('proxy')
    t.check('the proxy log holds no secret', clean(logs))
    sys.exit(t.finish())
finally:
    t.down()
