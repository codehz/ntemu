"""WinHTTP PAC selection, script errors and transport failures on loopback."""
import http.server
import subprocess
import threading
from paths import BUILD, NTEMU, fixture


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        requests.append(self.path)
        if self.path == '/missing':
            self.send_error(404)
            return
        script = b'''function FindProxyForURL(url, host) {
            if (shExpMatch(host, "app.*") && dnsDomainIs(host, ".test")) return "PROXY 127.0.0.1:4567";
            return "DIRECT";
        }''' if self.path == '/proxy.pac' else b'function FindProxyForURL( {'
        self.send_response(200)
        self.send_header('Content-Type', 'application/x-ns-proxy-autoconfig')
        self.send_header('Content-Length', str(len(script)))
        self.end_headers()
        self.wfile.write(script)


with http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler) as server:
    thread = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
    thread.start()
    try:
        for path, code, expected in [('/proxy.pac', 0, b'127.0.0.1:4567\nDIRECT\n'),
                                     ('/invalid', 1, b'error 00002f86\n'),
                                     ('/missing', 1, b'error 00002f87\n')]:
            requests = []
            with open(BUILD / 'autoproxy.log', 'wb') as log:
                result = subprocess.run([NTEMU, 'run', '--log', '3', fixture('autoproxy'),
                                         f'http://127.0.0.1:{server.server_port}{path}'],
                                        stderr=log, stdout=subprocess.PIPE, timeout=15)
            if (result.returncode, result.stdout) != (code, expected) or set(requests) != {path}:
                raise SystemExit(f'{path} exit={result.returncode}, {result.stdout!r}, {requests}; see {BUILD}/autoproxy.log')
            print('PASS WinHttpGetProxyForUrl', path)
    finally:
        server.shutdown()
        thread.join()
