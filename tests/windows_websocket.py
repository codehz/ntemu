"""Wire-level WinHTTP WebSocket checks against a loopback RFC 6455 peer."""
import base64
import hashlib
import http.server
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
import threading

from http_policy import Proxy, serving


class Peer(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def frame(self):
        opcode, length = self.rfile.read(2)
        assert 128 <= length < 254, 'expected masked short frame'
        mask = self.rfile.read(4)
        data = self.rfile.read(length - 128)
        return opcode, bytes(b ^ mask[i % 4] for i, b in enumerate(data))

    def do_GET(self):
        self.close_connection = True
        self.connection.settimeout(5)
        assert self.headers['Upgrade'].lower() == 'websocket'
        assert 'upgrade' in self.headers['Connection'].lower()
        assert self.headers['Sec-WebSocket-Version'] == '13'
        assert 'Proxy-Authorization' not in self.headers
        key = self.headers['Sec-WebSocket-Key']
        assert len(base64.b64decode(key, validate=True)) == 16
        digest = hashlib.sha1((key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest()
        self.send_response_only(101, 'Switching Protocols')
        self.send_header('Upgrade', 'websocket')
        self.send_header('Connection', 'Upgrade')
        self.send_header('Sec-WebSocket-Accept', base64.b64encode(digest).decode())
        self.end_headers()
        self.server.requests.append(self.path)
        if self.path == '/cancel':
            assert not self.rfile.read(1)
        elif self.path == '/echo':
            for _ in range(8):
                assert self.frame() == (1, b'hel')
                assert self.frame() == (128, b'lo')
                # A control frame inside a fragmented text message isn't user data.
                self.wfile.write(b'\x01\x02wo\x89\x01?\x80\x03rld')
                assert self.frame() == (138, b'?')
                assert self.frame() == (2, b'n\0t')
                assert self.frame() == (128, b'\xffemu')
                self.wfile.write(b'\x02\x03n\0t\x80\x04\xffemu')
            self.wfile.write(b'\x88\x04\x03\xe8ok')
            assert self.frame() == (136, b'\x03\xe8')
        self.server.done.set()


def run(server, mode, path, *, proxy=None, error=None):
    server.requests.clear()
    server.done = threading.Event()
    env = os.environ.copy()
    env.pop('SSL_CERT_FILE', None)
    if (mode.endswith('s') and not error) or mode.endswith('i'):
        env['SSL_CERT_FILE'] = str(cert)
    if proxy:
        proxy.origin, proxy.protected, proxy.auth = server, True, []
        mode = ('a' if mode.startswith('a') else '') + f'p{proxy.server_port}:' + mode.lstrip('a')
    log = Path(f'build/websocket-{mode}-{path}.log')
    with log.open('wb') as errors:
        result = subprocess.run(['build/ntemu', '--log', '3', 'build/tests/websocket.exe',
                                 f'{mode}{server.server_port}/{path}'], env=env, stdout=subprocess.PIPE,
                                stderr=errors, timeout=12)
    if error:
        ok = result.returncode == 1 and result.stdout == error and not server.requests
    else:
        ok = not result.returncode and server.done.wait(2) and server.requests == ['/' + path]
    if not ok:
        raise RuntimeError((result, server.requests, log))
    if proxy:
        assert proxy.auth == ['missing', 'ok'], proxy.auth
    print(f'PASS WebSocket {mode or "plain"} {path} {error or ""}')


with tempfile.TemporaryDirectory(dir='build') as tmp:
    cert = Path(tmp).resolve() / 'localhost.pem'
    key = cert.with_suffix('.key')
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
                    '-nodes', '-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost,DNS:origin.test',
                    '-keyout', key, '-out', cert], check=True)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    for mode, context in [('', None), ('s', tls)]:
        with serving(Peer, context) as server:
            run(server, mode, 'echo')
            run(server, mode, 'drop')
            run(server, 'a' + mode, 'echo')
            run(server, 'a' + mode, 'cancel')
            if context:
                run(server, mode, 'echo', error=b'send 0x80090325\n')
                run(server, 'i', 'echo', error=b'send 0x80090322\n')
                with serving(Proxy) as proxy:
                    run(server, mode, 'echo', proxy=proxy)
                    run(server, 'a' + mode, 'echo', proxy=proxy)
