"""Native redirect and proxy policy checks using loopback endpoints only."""
from contextlib import contextmanager
import http.client
import http.server
import subprocess
import threading
from pathlib import Path


BODY = b'n\x00t\xffemu'
CODES = (301, 302, 303, 307, 308)


@contextmanager
def serving(handler):
    with http.server.ThreadingHTTPServer(('127.0.0.1', 0), handler) as server:
        server.requests = []
        thread = threading.Thread(target=server.serve_forever, args=(0.05,))
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


class Proxy(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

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
            upstream.request(self.command, self.path[len(prefix):], data, {'Host': host})
            response = upstream.getresponse()
            payload = response.read()
            self.send_response(response.status)
            if location := response.getheader('Location'):
                self.send_header('Location', location)
            self.send_header('Content-Length', str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        finally:
            upstream.close()

    do_GET = do_POST = forward


class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def respond(self, status, data=b'', location=None):
        self.send_response(status)
        if location:
            self.send_header('Location', location)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def handle_request(self):
        data = self.rfile.read(int(self.headers.get('Content-Length', 0)))
        self.server.requests.append((self.command, self.path, data))
        if self.path == '/manual':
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
    log = Path(f'build/{client}-policy.log')
    with log.open('wb') as errors:
        result = subprocess.run(['build/ntemu', '--log', '3', f'build/tests/{client}.exe',
                                 f'{prefix}{origin.server_port}{path}'], stdout=subprocess.PIPE,
                                stderr=errors, timeout=10, env=env)
    if (result.returncode, result.stdout) != (exit_code, expected):
        raise SystemExit(f'{client} {path}: exit={result.returncode}, output={result.stdout!r}, '
                         f'requests={origin.requests!r}; see {log}')


def redirects(client, origin):
    for code in CODES:
        path = f'/go/{code}'
        method, payload = ('POST', BODY) if code in (307, 308) else ('GET', b'')
        guest(client, origin, path, method.encode() + payload)
        assert origin.requests == [('POST', path, BODY), (method, f'/result?via={code}', payload)], origin.requests
    print(f'PASS {client} POST redirect methods and bodies')


def redirect_policy(client, origin):
    guest(client, origin, '/manual', b'stopped', prefix='n')
    assert origin.requests == [('POST', '/manual', BODY)]
    guest(client, origin, '/cross', b'other', prefix='c')
    assert origin.requests == [('POST', '/cross', BODY), ('GET', '/other', b'')]
    error = b'receive 0x00002f7c\n' if client == 'winhttp' else b'post 0x00002f70\n'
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


with serving(Origin) as origin, serving(Proxy) as proxy:
    for client in ('winhttp', 'wininet'):
        redirects(client, origin)
        redirect_policy(client, origin)
        proxy_http(client, origin, proxy)
