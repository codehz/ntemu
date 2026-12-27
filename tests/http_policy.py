"""Native redirect and proxy policy checks using loopback endpoints only."""
from contextlib import contextmanager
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
        if self.path.startswith('/go/'):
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


with serving(Origin) as origin:
    for client in ('winhttp', 'wininet'):
        redirects(client, origin)
