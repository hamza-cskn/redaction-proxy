# gcloud auth activate-service-account: an assertion signed with the key of the mounted file, traded for a token
cd /tmp && python3 - <<'PY'
import base64, json, subprocess, time
sa = json.load(open('/home/sandbox/sa.json'))
open('/tmp/sa.key', 'w').write(sa['private_key'])
b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b'=').decode()
now = int(time.time())
head = b64(json.dumps({'alg': 'RS256', 'typ': 'JWT', 'kid': sa['private_key_id']}).encode())
claims = b64(json.dumps({'iss': sa['client_email'], 'scope': 'https://www.googleapis.com/auth/cloud-platform', 'aud': sa['token_uri'], 'iat': now, 'exp': now + 3600}).encode())
sig = subprocess.run(['openssl', 'dgst', '-sha256', '-sign', '/tmp/sa.key'], input=(head + '.' + claims).encode(), capture_output=True, check=True).stdout
open('/tmp/assertion', 'w').write(head + '.' + claims + '.' + b64(sig))
print('claims as the sandbox signs them:', json.dumps({'iss': sa['client_email'], 'kid': sa['private_key_id']}))
PY
curl -sS -m 10 -w '\n[http-%{http_code}]\n' -X POST https://oauth2.googleapis.com/token \
  --data-urlencode grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer --data-urlencode "assertion=$(cat /tmp/assertion)"
