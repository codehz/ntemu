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
import time

from http_policy import Proxy, serving
from paths import BUILD, NTEMU, fixture


class Peer(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def frame(self):
        first = self.rfile.read(2)
        assert len(first) == 2
        opcode, length = first
        final, masked, length = opcode >> 7, length >> 7, length & 127
        if length == 126:
            length = int.from_bytes(self.rfile.read(2), 'big')
        elif length == 127:
            length = int.from_bytes(self.rfile.read(8), 'big')
        mask = self.rfile.read(4) if masked else b''
        data = self.rfile.read(length)
        self.last_final = final
        return opcode & 15, bytes(b ^ mask[i % 4] for i, b in enumerate(data)) if masked else data

    def do_GET(self):
        self.close_connection = True
        self.connection.settimeout(45)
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
                assert self.frame() == (0, b'lo')
                self.wfile.write(b'\x01\x02wo\x89\x01?\x80\x03rld')
                assert self.frame() == (10, b'?')
                assert self.frame() == (2, b'n\0t')
                assert self.frame() == (0, b'\xffemu')
                self.wfile.write(b'\x02\x03n\0t\x80\x04\xffemu')
            self.wfile.write(b'\x88\x04\x03\xe8ok')
            assert self.frame() == (8, b'\x03\xe8')
        elif self.path == '/large':
            for index, size in enumerate((2, 125, 126, 65535, 65536, 131071)):
                opcode, payload = self.frame()
                assert opcode == 2 and not self.last_final
                while not self.last_final:
                    opcode, chunk = self.frame()
                    assert opcode == 0
                    payload += chunk
                expected = bytes((i * 31 + index) & 255 for i in range(size))
                assert payload == expected, (size, len(payload))
                length = (bytes([size]) if size <= 125 else b'\x7e' + size.to_bytes(2, 'big') if size <= 65535 else
                          b'\x7f' + size.to_bytes(8, 'big'))
                self.connection.sendall(bytes([0x82]) + length + expected)
        elif self.path == '/half':
            assert self.frame() == (8, b'\x03\xe8bye')
            self.connection.sendall(b'\x88\x04\x03\xe8ok')
        elif self.path == '/keepalive':
            time.sleep(15.5)
            self.connection.sendall(b'\x89\x01K')
            while True:
                opcode, payload = self.frame()
                if opcode == 9:
                    self.connection.sendall(bytes([0x8a, len(payload)]) + payload)
                elif opcode == 10 and payload == b'K':
                    break
                else:
                    assert opcode == 10, (opcode, payload)
            self.connection.sendall(b'\x81\x05alive')
            while True:
                opcode, payload = self.frame()
                if opcode == 9:
                    self.connection.sendall(bytes([0x8a, len(payload)]) + payload)
                elif opcode == 1:
                    assert payload == b'alive'
                    break
                else:
                    assert opcode == 10, (opcode, payload)
            self.connection.sendall(b'\x88\x04\x03\xe8ok')
            assert self.frame() == (8, b'\x03\xe8')
        self.server.done.set()


def run(server, mode, path, *, proxy=None, error=None):
    server.requests.clear()
    server.done = threading.Event()
    env = os.environ.copy()
    env.pop('SSL_CERT_FILE', None)
    if (mode.endswith('s') and not error) or mode.endswith('i'):
        env['SSL_CERT_FILE'] = str(cert)
    env['NTEMU_INSTANCE'] = str(Path(tmp) / ('trusted' if 'SSL_CERT_FILE' in env else 'default'))
    if proxy:
        proxy.origin, proxy.protected, proxy.auth = server, True, []
        mode = ('a' if mode.startswith('a') else '') + f'p{proxy.server_port}:' + mode.lstrip('a')
    log = BUILD / f'websocket-{mode}-{path}.log'
    with log.open('wb') as errors:
        result = subprocess.run([NTEMU, 'run', '--log', '3', fixture('websocket'),
                                 f'{mode}{server.server_port}/{path}'], env=env, stdout=subprocess.PIPE,
                                stderr=errors, timeout=55)
    if error:
        ok = result.returncode == 1 and result.stdout == error and not server.requests
    else:
        ok = not result.returncode and server.done.wait(2) and server.requests == ['/' + path]
    if not ok:
        raise RuntimeError((result, server.requests, log))
    if proxy:
        assert proxy.auth == ['missing', 'ok'], proxy.auth
    print(f'PASS WebSocket {mode or "plain"} {path} {error or ""}')


with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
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
            run(server, mode, 'large')
            run(server, 'a' + mode, 'large')
            run(server, mode, 'half')
            run(server, 'a' + mode, 'half')
            if mode:
                run(server, 'a' + mode, 'keepalive')
            else:
                run(server, mode, 'keepalive')
            run(server, 'a' + mode, 'echo')
            run(server, 'a' + mode, 'cancel')
            if context:
                run(server, mode, 'echo', error=b'INVALID_CA\nsend 0x00002f8f\n')
                run(server, 'i', 'echo', error=b'CN_INVALID\nsend 0x00002f8f\n')
                with serving(Proxy) as proxy:
                    run(server, mode, 'echo', proxy=proxy)
                    run(server, 'a' + mode, 'echo', proxy=proxy)
                    run(server, 'a' + mode, 'large', proxy=proxy)
                    run(server, 'a' + mode, 'half', proxy=proxy)
