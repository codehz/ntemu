"""An offline HTTPS origin with a short-lived, localhost-only certificate."""
import http.server
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import threading

from python_guest import check_guest
from paths import BUILD, NTEMU


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != '/ntemu':
            self.send_error(404)
            return
        requests.append(self.path)
        body = b'ntemu HTTPS\n'
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)


with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
    cert = Path(tmp).resolve() / 'localhost.pem'
    key = cert.with_suffix('.key')
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
                    '-nodes', '-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
                    '-keyout', key, '-out', cert], check=True)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    tls.set_alpn_protocols(['http/1.1'])
    names = []
    requests = []
    tls.sni_callback = lambda sock, host, ctx: names.append(host)
    os.environ['SSL_CERT_FILE'] = os.path.relpath(cert)
    os.environ['NTEMU_INSTANCE'] = str(Path(tmp) / 'trusted')
    with http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler) as server:
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        worker = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        worker.start()
        try:
            if '--curl-only' not in sys.argv:
                check_guest('https', ['verified HTTPS', 'hostname and trust rejection'], str(server.server_port))
                assert names == ['localhost', None, 'localhost'], names
                names.clear()
                requests.clear()
            for host, mode in [('localhost', 'trusted'), ('127.0.0.1', 'trusted'),
                               ('localhost', 'default'), ('localhost', 'rotated')]:
                env = os.environ.copy()
                env['NTEMU_INSTANCE'] = str(Path(tmp) / mode)
                if mode == 'default':
                    env.pop('SSL_CERT_FILE')
                elif mode == 'rotated':
                    # Same path, different trust anchors. The server keeps its original leaf.
                    subprocess.run(['openssl', 'req', '-x509', '-key', key, '-days', '1',
                                    '-subj', '/CN=other', '-out', cert], check=True)
                result = subprocess.run([NTEMU, 'run', '--log', '0', r'C:\Windows\System32\curl.exe',
                                         '-q', '--noproxy', '*', '-fsS', '--max-time', '5',
                                         f'https://{host}:{server.server_port}/ntemu'],
                                        capture_output=True, timeout=9, env=env)
                if host == 'localhost' and mode == 'trusted':
                    if result.returncode or result.stdout != b'ntemu HTTPS\n':
                        raise SystemExit(f'curl TLS failure: {result.returncode} {result.stderr!r}')
                else:
                    reason = b'0x80090322' if mode == 'trusted' else b'0x80090325'
                    if result.returncode not in (35, 60) or result.stdout or reason not in result.stderr.lower():
                        raise SystemExit(f'curl certificate rejection: {result.returncode} {result.stderr!r}')
            assert names == ['localhost', None, 'localhost', 'localhost'], names
            assert requests == ['/ntemu'], requests
            print('PASS Windows curl HTTPS and certificate rejection')
        finally:
            server.shutdown()
            worker.join()
