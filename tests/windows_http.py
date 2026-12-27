"""Exercise native Windows HTTP/1.1 clients against a local persistent server."""
import http.server
import os
import ssl
import sys
import tempfile
import subprocess
import threading
from pathlib import Path


chunks = [b'nt', b'emu\x00binary\xff', b'\r\n']
body = b'n\x00t\xffemu'
expected = ['/redirect', '/ntemu?via=302', '/post', '/stream']


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def do_GET(self):
        requests.append((self.path, self.client_address))
        if self.path == '/redirect':
            self.send_response(302)
            self.send_header('Location', '/ntemu?via=302')
            self.send_header('Content-Length', '0')
            self.end_headers()
            return
        if self.path != '/ntemu?via=302':
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header('Transfer-Encoding', 'chunked')
        self.end_headers()
        for chunk in chunks:
            self.wfile.write(b'%x\r\n%s\r\n' % (len(chunk), chunk))
        self.wfile.write(b'0\r\n\r\n')

    def do_POST(self):
        requests.append((self.path, self.client_address))
        if (self.path not in ('/post', '/stream') or self.headers.get('X-Upload') != 'binary'
                or self.headers.get_all('Content-Length') != [str(len(body))]
                or self.rfile.read(len(body)) != body):
            self.send_error(400)
            return
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)


secure = '--https' in sys.argv
with tempfile.TemporaryDirectory(dir='build') as tmp, http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler) as server:
    names = []
    requests = []
    if secure:
        cert = Path(tmp).resolve() / 'localhost.pem'
        key = cert.with_suffix('.key')
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
                        '-nodes', '-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
                        '-keyout', key, '-out', cert], check=True)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        tls.set_alpn_protocols(['http/1.1'])
        tls.sni_callback = lambda sock, host, ctx: names.append(host)
        server.socket = tls.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
    thread.start()
    try:
        for client in ['winhttp', 'wininet']:
            for mode in (['trusted', 'mismatch', 'untrusted'] if secure else ['plain']):
                names.clear()
                requests.clear()
                env = os.environ.copy()
                prefix = ''
                if secure:
                    prefix = 'i' if mode == 'mismatch' else 's'
                    if mode == 'untrusted':
                        env.pop('SSL_CERT_FILE', None)
                    else:
                        env['SSL_CERT_FILE'] = str(cert)
                log = Path(f'build/{client}-{mode}.log')
                with log.open('wb') as errors:
                    result = subprocess.run(['build/ntemu', '--log', '3', f'build/tests/{client}.exe',
                                             prefix + str(server.server_port)], stdout=subprocess.PIPE,
                                            stderr=errors, timeout=8, env=env)
                if mode in ('plain', 'trusted'):
                    ok = (result.returncode == 0 and result.stdout == b''.join(chunks) + body * 2
                          and [path for path, peer in requests] == expected
                          and len({peer for path, peer in requests}) == 1)
                else:
                    # A transport error alone is not proof of certificate rejection.
                    reason = b'80090322' if mode == 'mismatch' else b'80090325'
                    with log.open('rb') as trace:
                        rejected = any(line.startswith(b'[tls] op 222004 ') and line.rstrip().endswith(reason)
                                       for line in trace)
                    # WinINet maps both SSPI failures to ERROR_INTERNET_SECURITY_CHANNEL_ERROR.
                    code = reason if client == 'winhttp' else b'00002f7d'
                    ok = (result.returncode == 1 and result.stdout == b'send 0x' + code + b'\n'
                          and not requests and rejected)
                if secure:
                    ok = ok and names == [None if mode == 'mismatch' else 'localhost']
                if not ok:
                    raise SystemExit(f'{client} {mode} exit={result.returncode}, stdout={result.stdout[:128]!r}, '
                                     f'SNI={names}, requests={requests}; see {log}')
                detail = f' ({result.stdout.decode().strip()})' if result.returncode else ''
                print(f'PASS {client} {mode}{detail}')
    finally:
        server.shutdown()
        thread.join()
