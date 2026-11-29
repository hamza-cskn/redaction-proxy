# A chart repository as helm sees one: static files behind HTTP basic auth. Prints the credentials it gets.
import base64, http.server, os
WANT = 'Basic ' + base64.b64encode(('helm:' + os.environ['CHARTPASS']).encode()).decode()
class H(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        a = self.headers.get('Authorization') or ''
        try:
            dec = base64.b64decode(a.split(' ', 1)[1]).decode()
        except Exception:
            dec = a
        print('REQ GET %s AUTH-DECODED %s' % (self.path, dec), flush=True)
        if a != WANT:
            self.send_response(401); self.send_header('WWW-Authenticate', 'Basic realm="charts"'); self.send_header('Content-Length', '0'); self.end_headers(); return
        super().do_GET()
    def log_message(self, *a): pass
os.chdir('/charts')
http.server.ThreadingHTTPServer(('0.0.0.0', 80), H).serve_forever()
