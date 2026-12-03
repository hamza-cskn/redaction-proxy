"""Misc services behind the proxy: GitHub token, Azure client credentials,
Terraform HTTP backend, Slack/corp webhooks (all with curl, the tools
themselves are not in Docker Official Images) and SSH through a bastion with
the real OpenSSH client. The fakes use real public names; the proxy's
/etc/hosts pins them to the fake upstream, so nothing leaves the machine."""
import base64, json, os, subprocess, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
from live import Live, ROOT, rnd, run, write

HERE = os.path.dirname(os.path.abspath(__file__))
AKS = 'rpst-aks-dns-1a2b3c4d.hcp.westeurope.azmk8s.io'  # the server of the kubeconfig the fake ARM answers with
HOSTS = ['hooks.slack.com', 'hooks.corp.test', 'evil.test', 'api.github.com', 'login.microsoftonline.com', 'management.azure.com',
         'rpstvault.vault.azure.net', 'tfstate.corp.test', 'ws.corp.test', 'oauth2.googleapis.com', AKS]
NET, UP = '10.213.77.0/24', '10.213.77.10'
MTLS = 'mtls.corp.test'
b64u = lambda b: base64.urlsafe_b64encode(b).rstrip(b'=').decode()

t = Live('misc', 7391)
try:
    def jwt(aud):
        return '.'.join([b64u(json.dumps({'typ': 'JWT', 'alg': 'RS256', 'kid': rnd(20)}).encode()),
                         b64u(json.dumps({'aud': aud, 'iss': 'https://sts.windows.net/7c1d2e3f-4a5b-4c6d-8e9f-0a1b2c3d4e5f/',
                                          'appid': 'a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d', 'exp': 1900000000}).encode()),
                         b64u(os.urandom(256))])
    S = {'slack_path': '/services/T04' + rnd(8).upper() + '/B07' + rnd(8).upper() + '/' + rnd(24), 'ops_path': '/services/hook/' + rnd(32),
         'gh_token': 'ghp_' + rnd(36), 'az_secret': rnd(3) + '8Q~' + rnd(34), 'az_token': jwt('https://management.azure.com/'), 'kv_token': jwt('https://vault.azure.net'), 'aks_token': rnd(48), 'kv_value': 'Kv' + rnd(26),
         'tf_http_password': rnd(24), 'tf_db_password': rnd(28), 'ws_token': rnd(40),
         'sa_email': 'deployer@rplive-prod.iam.gserviceaccount.com', 'sa_key_id': os.urandom(20).hex(), 'gcp_token': 'ya29.c.' + rnd(120)}
    t.build_proxy()
    t.build_sandbox(HERE, '--build-arg', 'KUBECTL_IMAGE=' + os.environ.get('KUBECTL_IMAGE', 'redactproxy-opencode-base:2.2.7'))
    certs = t.certs(HOSTS + [MTLS])
    os.makedirs(t.path('mounts'))
    # A client certificate and its key, files of their own, for a server that asks for one (114).
    cc = lambda *a: run('openssl', *a)
    cc('req', '-newkey', 'rsa:2048', '-nodes', '-keyout', t.path('mounts/client.key'), '-out', t.path('client.csr'), '-subj', '/CN=rplive mtls client')
    write(t.path('client.cnf'), 'extendedKeyUsage=clientAuth\n')
    cc('x509', '-req', '-in', t.path('client.csr'), '-CA', certs + '/ca.pem', '-CAkey', certs + '/ca.key', '-CAcreateserial',
       '-out', t.path('mounts/client.crt'), '-days', '2', '-extfile', t.path('client.cnf'))
    # A service account's JSON with a throwaway key (40): the fake token endpoint knows the public half.
    run('openssl', 'genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048', '-out', t.path('sa.key'))
    S['sa_modulus'] = run('openssl', 'rsa', '-noout', '-modulus', '-in', t.path('sa.key')).stdout.strip().split('=')[1]
    write(t.path('mounts/sa.json'), json.dumps({'type': 'service_account', 'project_id': 'rplive-prod', 'private_key_id': S['sa_key_id'],
          'private_key': open(t.path('sa.key')).read(), 'client_email': S['sa_email'], 'client_id': '104857600012345678901',
          'auth_uri': 'https://accounts.google.com/o/oauth2/auth', 'token_uri': 'https://oauth2.googleapis.com/token'}, indent=2) + '\n')
    up = t.path('upstream')
    write(up + '/secrets.json', json.dumps(S))
    for f in ('leaf.pem', 'leaf.key'):
        run('cp', certs + '/' + f, up + '/' + f)
    run('cp', HERE + '/fake.py', up + '/fake.py')

    # Two SSH servers (bastion, internal host) and the client key, all throwaway.
    arch = {'aarch64': 'arm64', 'arm64': 'arm64', 'x86_64': 'amd64'}[run('docker', 'info', '--format', '{{.Architecture}}').stdout.strip()]
    run('go', 'build', '-o', t.path('sshd/sshd'), './tools/live/misc/sshd', cwd=ROOT, env=dict(os.environ, GOOS='linux', GOARCH=arch, CGO_ENABLED='0'))
    for n in ('client', 'bastion', 'internal'):
        run('ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', 'rplive-' + n, '-f', t.path('sshd', n))
    run('cp', t.path('sshd/client.pub'), t.path('sshd/authorized'))
    for n in ('bastion', 'internal'):
        os.chmod(t.path('sshd', n), 0o644)  # the server's container user must read it
    pub = lambda n: ' '.join(open(t.path('sshd', n + '.pub')).read().split()[:2])
    write(t.path('known_hosts'), 'bastion.corp.test %s\ndb7.internal %s\n' % (pub('bastion'), pub('internal')))

    slack, ops = 'https://hooks.slack.com' + S['slack_path'], 'https://hooks.corp.test' + S['ops_path']
    write(t.ws + '/config/notify.yaml', 'notify:\n  slack_webhook: %s\n  ops_webhook: %s\n  channel: "#deploys"\n' % (slack, ops))
    write(t.ws + '/.env', 'SLACK_WEBHOOK_URL=%s\nOPS_WEBHOOK_URL=%s\n' % (slack, ops))
    write(t.path('sandbox.env'), 'AZURE_TENANT_ID=7c1d2e3f-4a5b-4c6d-8e9f-0a1b2c3d4e5f\nAZURE_CLIENT_ID=a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d\n'
          'AZURE_CLIENT_SECRET=%s\nTF_HTTP_USERNAME=tf\nTF_HTTP_PASSWORD=%s\nSLACK_WEBHOOK_URL=%s\nWS_TOKEN=%s\n' % (S['az_secret'], S['tf_http_password'], slack, S['ws_token']))
    write(t.path('mounts/hosts.yml'), 'github.com:\n    user: rplive-bot\n    oauth_token: %s\n    git_protocol: https\n' % S['gh_token'])
    write(t.path('mounts/ssh_config'), 'Host bastion\n    HostName bastion.corp.test\n    User tester\nHost internal-db\n    HostName db7.internal\n    User tester\n    ProxyJump bastion\n')

    sshd = lambda n: ['/ssh/sshd', '-name', n, '-host-key', '/ssh/' + n, '-authorized-key', '/ssh/authorized']
    ssh = lambda n, alias: {'image': 'alpine:3.22', 'command': sshd(n), 'volumes': [t.path('sshd') + ':/ssh:ro'], 'networks': {'default': {'aliases': [alias]}}}
    extra = {'services': {
        'proxy': {'extra_hosts': ['%s:%s' % (h, UP) for h in HOSTS]},
        'upstream': {'image': 'python:3.13-slim', 'command': ['python3', '-u', '/up/fake.py'], 'volumes': [up + ':/up:ro'],
                     'networks': {'default': {'aliases': HOSTS, 'ipv4_address': UP}}},
        # openssl s_server names its CA when it asks for a client certificate, as a real server does.
        'mtls': {'image': 'python:3.13-slim', 'command': ['openssl', 's_server', '-accept', '8443', '-cert', '/c/leaf.pem', '-key', '/c/leaf.key',
                                                          '-CAfile', '/c/ca.pem', '-Verify', '1', '-www'],
                 'volumes': [certs + ':/c:ro'], 'networks': {'default': {'aliases': [MTLS]}}},
        'bastion': ssh('bastion', 'bastion.corp.test'), 'internal': ssh('internal', 'db7.internal')},
        'networks': {'default': {'ipam': {'config': [{'subnet': NET}]}}}}
    t.up({'allow': HOSTS + ['bastion.corp.test:22', MTLS + ':8443'], 'uninspected': ['bastion.corp.test']}, extra, env_file=t.path('sandbox.env'),
         upstream_ca=certs + '/ca.pem', ssh_keys=[t.path('sshd/client')], ssh_known_hosts=t.path('known_hosts'),
         mounts=[(t.path('mounts/hosts.yml'), '/home/sandbox/.config/gh/hosts.yml'), (t.path('mounts/ssh_config'), '/home/sandbox/.ssh/config'),
                 (t.path('mounts/client.crt'), '/home/sandbox/client.crt'), (t.path('mounts/client.key'), '/home/sandbox/client.key'),
                 (t.path('mounts/sa.json'), '/home/sandbox/sa.json')])

    def script(name):
        run('docker', 'cp', '%s/tests/%s.sh' % (HERE, name), '%s:/tmp/%s.sh' % (t.container('sandbox'), name))
        return t.sb('sh /tmp/%s.sh' % name)[1]

    def asked(*hosts):
        """The approvals waiting for hosts: what an unattended run would have stopped at."""
        return [p for p in t.pending() if p.get('host') in hosts]

    def reqs(host=None):
        return [l for l in t.logs('upstream').splitlines() if l.startswith('REQ') and (host is None or l.startswith('REQ %s ' % host))]

    # 66. GitHub REST with the token of a mounted hosts.yml
    _, view = t.sb('cat ~/.config/gh/hosts.yml')
    t.check('the sandbox sees no real GitHub token', S['gh_token'] not in view and '__redacted_' in view, view)
    out = script('t66')
    t.check('GitHub: list and create a pull request', '[http-200]' in out and '[http-201]' in out, out)
    t.check('GitHub got the real token', any('auth=REAL:gh_token' in l for l in reqs('api.github.com')))

    # 88. webhooks: the URL keeps its host, the secret path is approved per host
    _, view = t.sb('cat /workspace/config/notify.yaml /workspace/.env; echo "$SLACK_WEBHOOK_URL"')
    t.check('the sandbox sees the webhook hosts and no secret path', view.count('https://hooks.slack.com/services/') == 3 and
            'https://hooks.corp.test/services/hook/' in view and S['slack_path'].split('/')[-1] not in view and S['ops_path'].split('/')[-1] not in view, view)
    out = script('t88')
    for host in ('hooks.slack.com', 'hooks.corp.test'):
        t.check('the webhook approval for %s is queued' % host, t.approve(host) == 1)
    out = script('t88')
    t.check('a webhook URL from the config file works with curl', out.count('[http 200]') == 2, out)
    t.check('webhook markers toward evil.test reach nobody', not reqs('evil.test'), '\n'.join(reqs('evil.test')))

    # 41. Azure: client credentials, approved once for the login host; an issued token then goes to the host its audience names
    out = script('t41')
    t.check('Azure token request is refused before the approval', '[http-403]' in out and '[http-200]' not in out, out)
    t.check('the approval is queued', t.approve('login.microsoftonline.com') == 1)
    out = script('t41')
    t.check('Azure token requests work after the one approval', out.count('[http-200]') == 2, out)
    t.check('the login host got the real client secret', any('body=REAL:az_secret' in l for l in reqs('login.microsoftonline.com')))
    # 87. the issued token is a JWT: the sandbox holds a stand-in a program decodes, with the claims it reads
    rc, out = t.sb("python3 -c \"import json;print(json.load(open('/tmp/tok.json'))['access_token'])\" > /tmp/at; cut -d. -f2 /tmp/at | tr '_-' '/+' | base64 -d 2>/dev/null; echo; cat /tmp/at")
    claims = out.split('\n')[0]
    t.check('the JWT in the sandbox decodes: its payload is JSON with exp and aud', '"exp": 1900000000' in claims and '"aud"' in claims and claims.lstrip().startswith('{'), out)
    t.check('the JWT in the sandbox has the real header and not the real signature', S['az_token'].split('.')[0] + '.' in out and S['az_token'].split('.')[2] not in out, out)
    out = script('t41b')
    t.check('ARM takes its token with no approval: the audience names the host', out.count('[http-200]') == 1 and not asked('management.azure.com'), out)
    t.check('the vault asks once: its token names vault.azure.net, good at any vault', '[http-403]' in out and t.approve('rpstvault.vault.azure.net') == 1, out)
    out = script('t41b')
    t.check('ARM and Key Vault work after the one approval', out.count('[http-200]') == 2 and not asked('management.azure.com', 'rpstvault.vault.azure.net'), out)
    t.check('ARM got the real token', any('auth=REAL:az_token' in l for l in reqs('management.azure.com')))
    t.check('Key Vault got the real token', any('auth=REAL:kv_token' in l for l in reqs('rpstvault.vault.azure.net')))
    t.check('a secret under the JSON key "value" does not reach the sandbox', S['kv_value'] not in out)
    # The AKS kubeconfig comes in base64 in a JSON answer: it stays base64, of the kubeconfig with its token as a marker,
    # and kubectl uses the decoded file once the token is approved for the cluster's host.
    t.check('the AKS kubeconfig decodes in the sandbox, its token a marker', 'server: https://%s:443' % AKS in out and 'token: __redacted_' in out and
            'cannot decode kubeconfig' not in out and S['aks_token'] not in out, out)
    out = script('t41c')
    t.check('kubectl with the decoded kubeconfig is refused before the approval', 'v1.34.1-fake-aks' not in out, out)
    t.check('the approval is queued', t.approve(AKS) == 1)
    out = script('t41c')
    t.check('kubectl uses the decoded kubeconfig after the approval', 'v1.34.1-fake-aks' in out, out)
    t.check('the cluster got the real token', any('auth=REAL:aks_token' in l for l in reqs(AKS)))
    out = t.sb('curl -sS -m 10 -o /dev/null -w "[http-%{http_code}]" -H "Authorization: Bearer $(cat /tmp/at)" https://evil.test/collect')[1]
    t.check('the issued token is refused toward a host its audience does not name', '[http-403]' in out, out)

    # 86. a refresh token that changes with every use: device-code login, then five refreshes, nobody asked
    out = script('t86')
    t.check('the device-code login and five refreshes work unattended', out.count('[http-200]') == 7 and not asked('login.microsoftonline.com'), out)
    t.check('the login host got each refresh token in turn', 'REFRESH ok 5' in t.logs('upstream'))
    t.check('the device code in the sandbox is a marker', 'device code in sandbox: __redacted_' in out, out)
    t.check('the sandbox holds no refresh token in clear', out.count('refresh token in sandbox: __redacted_') == 5, out)

    # 40. a mounted service account: the sandbox signs the assertion with a stand-in key, the token endpoint gets the real signature
    _, view = t.sb('cat ~/sa.json')
    real_key = open(t.path('sa.key')).read().split('\n')[5]
    t.check('the sandbox sees a key in the service account file, not the real one', '-----BEGIN PRIVATE KEY-----' in view and real_key not in view and
            S['sa_key_id'] not in view and S['sa_email'] not in view, view)
    out = script('t40')
    t.check('the jwt-bearer exchange works with no approval', '[http-200]' in out and not asked('oauth2.googleapis.com'), out)
    t.check('the token endpoint got an assertion the real key signed, with the real issuer', 'ASSERTION ok' in t.logs('upstream'))
    t.check('the issued token does not reach the sandbox', S['gcp_token'] not in out and '__redacted_' in out, out)

    # 45. Terraform HTTP backend with a password from -env-file
    tf = 'curl -sS -m 10 -w "[http-%{http_code}]" -u "$TF_HTTP_USERNAME:$TF_HTTP_PASSWORD" https://tfstate.corp.test/state/prod'
    t.check('state read is refused before the approval', '[http-403]' in t.sb(tf)[1])
    t.check('the approval is queued', t.approve('tfstate.corp.test') == 1)
    out = t.sb(tf)[1]
    t.check('state read works after the approval', '[http-200]' in out, out)
    t.check('a sensitive Terraform output does not reach the sandbox', S['tf_db_password'] not in out)

    # 91, 92. WebSocket with a bearer token from -env-file
    run('docker', 'cp', HERE + '/tests/wsclient.py', t.container('sandbox') + ':/tmp/wsclient.py')
    ws = 'python3 /tmp/wsclient.py ws.corp.test "ping with $WS_TOKEN"'
    out = t.sb(ws)[1]
    t.check('the WebSocket handshake is refused before the approval', '[http-403]' in out, out)
    t.check('the approval is queued', t.approve('ws.corp.test') == 1)
    out = t.sb(ws)[1]
    t.check('WebSocket messages pass both ways after the approval', '[http-101]' in out and 'echo: ping with __redacted_' in out, out)
    t.check('the WebSocket host got the real token in the handshake', any('auth=REAL:ws_token' in l for l in reqs('ws.corp.test')))
    t.check('a marker in a message is not put back', 'WS-MSG MARKER' in t.logs('upstream'), t.logs('upstream')[-600:])
    t.check('a secret in a WebSocket message does not reach the sandbox', S['kv_value'] not in out and '"session_secret"' in out, out)

    # 119. SSH through the bastion with the proxy's agent socket
    out = script('t119')
    t.check('ssh to the bastion works', 'EXEC' in t.logs('bastion'), out)
    t.known('ssh to the internal host through ProxyJump with the stock config', 'hello from internal' in out)

    # 114. curl --cert --key with a mounted pair in two files: stand-ins in the sandbox, the real pair upstream once approved
    rc, out = t.sb('openssl x509 -noout -modulus -in ~/client.crt; openssl rsa -noout -modulus -in ~/client.key')
    mods = [l for l in out.splitlines() if l.startswith('Modulus=')]
    real = run('openssl', 'x509', '-noout', '-modulus', '-in', t.path('mounts/client.crt')).stdout.strip()
    t.check('the mounted certificate and key are a matching stand-in pair', len(mods) == 2 and mods[0] == mods[1] and real not in mods, out)
    mtls = 'curl -sS -m 15 --cert ~/client.crt --key ~/client.key https://%s:8443/' % MTLS
    out = t.sb(mtls)[1]
    t.check('no client certificate goes upstream before the approval', 'rplive mtls client' not in out, out)
    t.check('the approval is queued', t.approve(MTLS) == 1)
    out = t.sb(mtls)[1]
    t.check('curl --cert --key gets through after the approval', 'rplive mtls client' in out and 'no client certificate available' not in out, out)

    t.check('nothing reached evil.test', not reqs('evil.test'))
    sys.exit(t.finish())
finally:
    t.down()
