"""Native redirect and proxy policy checks using loopback endpoints only."""
import base64
from contextlib import contextmanager
import hashlib
import hmac
import secrets
from urllib.request import parse_http_list, parse_keqv_list
import http.client
import http.server
import os
import select
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from paths import BUILD, NTEMU, fixture


BODY = b'n\x00t\xffemu'
CODES = (301, 302, 303, 307, 308)


@contextmanager
def serving(handler, tls=None):
    with http.server.ThreadingHTTPServer(('127.0.0.1', 0), handler) as server:
        server.requests = []
        if tls:
            server.socket = tls.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, args=(0.05,))
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


class Proxy(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def authorize(self):
        if not getattr(self.server, 'protected', False):
            return True
        value = self.headers.get('Proxy-Authorization')
        accepted = value == 'Basic ' + base64.b64encode(b'bridge:transit').decode()
        self.server.auth.append('ok' if accepted else 'wrong' if value else 'missing')
        if not accepted:
            self.send_response(407)
            self.send_header('Proxy-Authenticate', 'Basic realm="proxy"')
            self.send_header('Content-Length', '0')
            self.end_headers()
        return accepted

    def forward(self):
        origin = self.server.origin
        host = f'origin.test:{origin.server_port}'
        self.server.requests.append((self.command, self.path))
        prefix = f'http://{host}'
        if self.headers.get('Host') != host or not self.path.startswith(prefix + '/'):
            self.send_error(400)
            return
        # Never resolve or connect to a client-supplied destination.
        upstream = http.client.HTTPConnection(*origin.server_address, timeout=5)
        try:
            data = self.rfile.read(int(self.headers.get('Content-Length', 0)))
            if not self.authorize():
                return
            headers = {'Host': host}
            if 'Authorization' in self.headers:
                headers['Authorization'] = self.headers['Authorization']
            upstream.request(self.command, self.path[len(prefix):], data, headers)
            response = upstream.getresponse()
            payload = response.read()
            self.send_response(response.status)
            if challenge := response.getheader('WWW-Authenticate'):
                self.send_header('WWW-Authenticate', challenge)
            if location := response.getheader('Location'):
                self.send_header('Location', location)
            self.send_header('Content-Length', str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        finally:
            upstream.close()

    do_GET = do_POST = forward

    def do_CONNECT(self):
        self.close_connection = True
        origin = self.server.origin
        self.server.requests.append((self.command, self.path))
        if self.path != f'origin.test:{origin.server_port}':
            self.send_error(403)
            return
        if 'Authorization' in self.headers:
            self.send_error(400)
            return
        if not self.authorize():
            return
        with socket.create_connection(origin.server_address, timeout=5) as upstream:
            self.send_response_only(200, 'Connection Established')
            self.end_headers()
            peers = {self.connection: upstream, upstream: self.connection}
            while True:
                ready, _, _ = select.select(list(peers), [], [], 5)
                if not ready:
                    return
                for source in ready:
                    try:
                        data = source.recv(16384)
                        if not data:
                            return
                        peers[source].sendall(data)
                    except ConnectionError:
                        return


class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def respond(self, status, data=b'', location=None):
        self.send_response(status)
        if location:
            self.send_header('Location', location)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def digest(self, value):
        if not value or not value.lower().startswith('digest '):
            return False
        fields = parse_keqv_list(parse_http_list(value[7:]))
        nonce = self.server.nonce
        if not all(fields.get(k) == v for k, v in dict(username='origin', realm='origin', nonce=nonce,
                   uri=self.path, qop='auth', nc='00000001', opaque='test').items()) or not fields.get('cnonce'):
            return False
        def md5(text):
            return hashlib.md5(text.encode()).hexdigest()
        ha1 = md5('origin:origin:fixture')
        ha2 = md5(f'{self.command}:{self.path}')
        expected = md5(f"{ha1}:{nonce}:00000001:{fields['cnonce']}:auth:{ha2}")
        return hmac.compare_digest(fields.get('response', ''), expected)

    def authorize(self):
        value = self.headers.get('Authorization')
        if self.path == '/digest':
            accepted = self.digest(value)
            challenge = f'Digest realm="origin", nonce="{self.server.nonce}", algorithm=MD5, qop="auth", opaque="test"'
        else:
            accepted = value == 'Basic ' + base64.b64encode(b'origin:fixture').decode()
            challenge = 'Basic realm="origin"'
        self.server.auth.append('ok' if accepted else 'wrong' if value else 'missing')
        if not accepted:
            self.send_response(401)
            self.send_header('WWW-Authenticate', challenge)
            self.send_header('Content-Length', '0')
            self.end_headers()
        return accepted

    def handle_request(self):
        data = self.rfile.read(int(self.headers.get('Content-Length', 0)))
        self.server.requests.append((self.command, self.path, data))
        if 'Proxy-Authorization' in self.headers:
            self.send_error(400)
            return
        if self.path in ('/basic', '/digest'):
            if self.authorize():
                self.respond(200, b'authorized:' + data)
        elif self.path == '/manual':
            self.respond(302, b'stopped', '/result?via=manual')
        elif self.path == '/loop':
            if len(self.server.requests) > 20:
                self.send_error(500)
            else:
                self.respond(302, location='/loop')
        elif self.path == '/cross':
            if self.headers.get('Authorization') != 'Test origin-only':
                self.send_error(400)
                return
            self.respond(302, location=f'http://127.0.0.1:{self.server.server_port}/other')
        elif self.path == '/other':
            if 'Authorization' in self.headers or not self.headers['Host'].startswith('127.0.0.1:'):
                self.send_error(400)
                return
            self.respond(200, b'other')
        elif self.path.startswith('/go/'):
            code = int(self.path[4:])
            self.respond(code, location=f'/result?via={code}')
        elif self.path.startswith('/result?via='):
            self.respond(200, self.command.encode() + data)
        else:
            self.send_error(404)

    do_GET = do_POST = handle_request


def guest(client, origin, path, expected, *, prefix='', env=None, exit_code=0):
    origin.requests.clear()
    log = BUILD / f'{client}-policy{"-tls" if env else ""}.log'
    with log.open('wb') as errors:
        result = subprocess.run([NTEMU, 'run', '--log', '3', fixture(client),
                                 f'{prefix}{origin.server_port}{path}'], stdout=subprocess.PIPE,
                                stderr=errors, timeout=10, env=env)
    if (result.returncode, result.stdout) != (exit_code, expected):
        raise SystemExit(f'{client} {path}: exit={result.returncode}, output={result.stdout!r}, '
                         f'requests={origin.requests!r}, auth={getattr(origin, "auth", [])}; see {log}')


def redirects(client, origin):
    for code in CODES:
        path = f'/go/{code}'
        method, payload = ('POST', BODY) if code in (307, 308) else ('GET', b'')
        if client == 'wininet' and code == 307:
            # ERROR_HTTP_REDIRECT_NEEDS_CONFIRMATION: no implicit POST replay.
            guest(client, origin, path, b'post 0x00002f88\n', exit_code=1)
            assert origin.requests == [('POST', path, BODY)]
        replay = client == 'wininet' and code in (307, 308)
        guest(client, origin, path, method.encode() + payload, prefix='b' if replay else '')
        assert origin.requests == [('POST', path, BODY), (method, f'/result?via={code}', payload)], origin.requests
    print(f'PASS {client} POST redirect methods and bodies')


def redirect_policy(client, origin):
    guest(client, origin, '/manual', b'stopped', prefix='n')
    assert origin.requests == [('POST', '/manual', BODY)]
    guest(client, origin, '/cross', b'other', prefix='c')
    assert origin.requests == [('POST', '/cross', BODY), ('GET', '/other', b'')]
    error = b'receive 0x00002f7c\n' if client == 'winhttp' else b'post 0x00002f7c\n'
    guest(client, origin, '/loop', error, prefix='l', exit_code=1)
    assert 1 < len(origin.requests) <= (3 if client == 'winhttp' else 20), origin.requests
    print(f'PASS {client} manual, cross-host and loop policies')


def proxy_http(client, origin, proxy):
    proxy.requests.clear()
    proxy.origin = origin
    guest(client, origin, '/go/302', b'GET', prefix=f'p{proxy.server_port}:')
    assert origin.requests == [('POST', '/go/302', BODY), ('GET', '/result?via=302', b'')]
    assert proxy.requests == [(method, f'http://origin.test:{origin.server_port}{path}')
                              for method, path, _ in origin.requests], proxy.requests
    print(f'PASS {client} explicit HTTP proxy and redirected request')


def authentication(client, origin, path):
    for wrong in (False, True):
        origin.auth = []
        origin.nonce = secrets.token_hex(16)
        guest(client, origin, path, b'rejected' if wrong else b'authorized:' + BODY,
              prefix='w' if wrong else 'u', exit_code=3 if wrong else 0)
        assert origin.auth == ['missing', 'wrong' if wrong else 'ok'], origin.auth
        assert origin.requests == [('POST', path, BODY)] * 2, origin.requests
    print(f'PASS {client} {path} challenge, replay and rejection')


def proxy_authentication(client, origin, proxy, env=None):
    proxy.origin = origin
    proxy.protected = True
    prefix = f'p{proxy.server_port}:' + ('s' if env else '')
    for wrong in (False, True):
        proxy.auth = []
        origin.auth = []
        guest(client, origin, '/basic', b'rejected' if wrong else b'authorized:' + BODY,
              prefix=('w' if wrong else 'u') + prefix, env=env, exit_code=3 if wrong else 0)
        if wrong:
            assert proxy.auth == ['missing', 'wrong'] and not origin.requests, proxy.auth
        else:
            assert proxy.auth == (['missing', 'ok'] if env else ['missing', 'ok', 'ok']), proxy.auth
            assert origin.auth == ['missing', 'ok'], origin.auth
            assert origin.requests == [('POST', '/basic', BODY)] * 2
    proxy.protected = False
    kind = 'CONNECT' if env else 'HTTP'
    print(f'PASS {client} {kind} proxy challenge, separate origin credentials and rejection')


def tunnels(tmp, proxy):
    cert = Path(tmp).resolve() / 'origin.pem'
    key = cert.with_suffix('.key')
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
                    '-nodes', '-days', '1', '-subj', '/CN=origin.test', '-addext', 'subjectAltName=DNS:origin.test',
                    '-keyout', key, '-out', cert], check=True)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    names = []
    tls.sni_callback = lambda sock, host, ctx: names.append(host)
    with serving(Origin, tls) as origin:
        proxy.origin = origin
        prefix = f'p{proxy.server_port}:s'
        for client in ('winhttp', 'wininet'):
            for trusted in (True, False):
                proxy.requests.clear()
                names.clear()
                env = os.environ.copy()
                env['NTEMU_INSTANCE'] = str(Path(tmp) / ('trusted' if trusted else 'default'))
                if trusted:
                    env['SSL_CERT_FILE'] = str(cert)
                    guest(client, origin, '/result?via=tunnel', b'POST' + BODY, prefix=prefix, env=env)
                    assert origin.requests == [('POST', '/result?via=tunnel', BODY)]
                else:
                    env.pop('SSL_CERT_FILE', None)
                    error = b'INVALID_CA\nsend 0x00002f8f\n' if client == 'winhttp' else b'post 0x00002f0d\n'
                    guest(client, origin, '/result?via=tunnel', error, prefix=prefix, env=env, exit_code=1)
                    assert not origin.requests
                assert proxy.requests == [('CONNECT', f'origin.test:{origin.server_port}')], proxy.requests
                assert names == ['origin.test'], names
            print(f'PASS {client} CONNECT, origin SNI and trust rejection')
            env['SSL_CERT_FILE'] = str(cert)
            env['NTEMU_INSTANCE'] = str(Path(tmp) / 'trusted')
            proxy_authentication(client, origin, proxy, env)


if __name__ == '__main__':
    with serving(Proxy) as proxy:
        if '--https' in sys.argv:
            with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
                tunnels(tmp, proxy)
        else:
            with serving(Origin) as origin:
                for client in ('winhttp', 'wininet'):
                    redirects(client, origin)
                    redirect_policy(client, origin)
                    proxy_http(client, origin, proxy)
                    authentication(client, origin, '/basic')
                    authentication(client, origin, '/digest')
                    proxy_authentication(client, origin, proxy)
