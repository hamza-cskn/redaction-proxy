import base64, os, sys, urllib.request, urllib.error
req = urllib.request.Request(sys.argv[1], headers={'Authorization': 'Basic ' + base64.b64encode(('helm:' + os.environ['CHART_PASSWORD']).encode()).decode()})
try:
    r = urllib.request.urlopen(req); b = r.read(); print(r.status, r.headers.get('Content-Type'), len(b), 'bytes'); print(b[:120])
except urllib.error.HTTPError as e:
    print(e.code, e.read()[:200])
