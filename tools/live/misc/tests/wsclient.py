# A WebSocket client from the standard library: handshake with the bearer
# token of $WS_TOKEN, print the server's greeting, send one text message,
# print the answer, close.
import base64, os, socket, ssl, struct, sys

host, text = sys.argv[1], sys.argv[2]
s = ssl.create_default_context().wrap_socket(socket.create_connection((host, 443), timeout=15), server_hostname=host)
s.sendall(('GET /ws HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n'
           'Sec-WebSocket-Key: %s\r\nAuthorization: Bearer %s\r\n\r\n' % (host, base64.b64encode(os.urandom(16)).decode(), os.environ['WS_TOKEN'])).encode())
r = s.makefile('rb')
code = r.readline().split()[1].decode()
print('[http-%s]' % code)
if code != '101':
    print(r.read(300).decode(errors='replace'))
    sys.exit(1)
while r.readline() not in (b'\r\n', b''):
    pass

def send(payload, op=1):
    key = os.urandom(4)
    n = len(payload)
    s.sendall(bytes([0x80 | op]) + (bytes([0x80 | n]) if n < 126 else b'\xfe' + struct.pack('>H', n)) + key + bytes(b ^ key[i % 4] for i, b in enumerate(payload)))

def recv():
    h = r.read(2)
    n = h[1] & 0x7f
    if n == 126:
        n = struct.unpack('>H', r.read(2))[0]
    return h[0] & 0x0f, r.read(n).decode(errors='replace')

print(recv()[1])
send(text.encode())
print(recv()[1])
send(struct.pack('>H', 1000), op=8)
