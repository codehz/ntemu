"""An offline HTTPS origin with a short-lived, localhost-only certificate."""
import http.server
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
import threading

from python_guest import check_guest


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != '/ntemu':
            self.send_error(404)
            return
        body = b'ntemu HTTPS\n'
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)


with tempfile.TemporaryDirectory(dir='build') as tmp:
    cert = Path(tmp).resolve() / 'localhost.pem'
    key = cert.with_suffix('.key')
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
                    '-nodes', '-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
                    '-keyout', key, '-out', cert], check=True)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    names = []
    tls.sni_callback = lambda sock, host, ctx: names.append(host)
    os.environ['SSL_CERT_FILE'] = os.path.relpath(cert)
    with http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler) as server:
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        worker = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        worker.start()
        try:
            check_guest('https', ['verified HTTPS', 'hostname and trust rejection'], str(server.server_port))
            assert names == ['localhost', None, 'localhost'], names
        finally:
            server.shutdown()
            worker.join()
