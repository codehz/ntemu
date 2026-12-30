"""Exercise native Windows HTTP/1.1 clients against a local persistent server."""
import http.server
import os
import socket
import ssl
import struct
import sys
import tempfile
import subprocess
import threading
from pathlib import Path
from paths import BUILD, NTEMU, fixture


chunks = [b'nt', b'emu\x00binary\xff', b'\r\n']
body = b'n\x00t\xffemu'


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def do_GET(self):
        requests.append((self.path, self.client_address))
        if self.path == '/reset':
            self.send_response(200)
            self.send_header('Content-Length', '1024')
            self.end_headers()
            # Only reset after the guest has issued its read and sent /release.
            if release.wait(5):
                self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
                self.connection.close()
            self.close_connection = True
            return
        if self.path in ('/hold', '/release'):
            held = self.path == '/hold'
            payload = b'held\0response' if held else b'released'
            self.send_response(200)
            self.send_header('Content-Length', str(len(payload)))
            self.end_headers()
            # A blocking read or a serialized connection pool cannot complete this pair.
            if held and not release.wait(5):
                self.close_connection = True
                return
            self.wfile.write(payload)
            if not held:
                release.set()
            return
        if self.path in ('/cancel', '/timeout', '/pending'):
            self.send_response(200)
            self.send_header('Content-Length', '1048576')
            self.end_headers()
            if self.path != '/pending':
                self.wfile.write(b'x')
            # Leave the response unfinished. Wait for the client to abandon it.
            self.close_connection = True
            self.connection.settimeout(6)
            try:
                self.rfile.read(1)
            except (ConnectionError, TimeoutError):
                pass
            return
        if self.path == '/redirect':
            self.send_response(302)
            self.send_header('Location', '/ntemu?via=302')
            self.send_header('Content-Length', '0')
            self.end_headers()
            return
        if self.path not in ('/ntemu?via=302', '/recover'):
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
        if self.path in ('/bulk', '/abort', '/stall'):
            gate = release
            block = bytearray(range(256)) * 1024
            if self.headers.get_all('Content-Length') != [str(32 * len(block))] or 'Transfer-Encoding' in self.headers:
                self.send_error(400)
                return
            self.connection.settimeout(5)
            if self.rfile.read(1) != b'\0':
                return
            started.set()
            if self.path != '/bulk':
                self.close_connection = True
                gate.wait(10)  # Do not drain until the guest has reported the write error.
                return
            gate.wait(0.25)
            for index in range(32):
                block[0] = index
                expected_block = memoryview(block)[int(index == 0):]
                if self.rfile.read(len(expected_block)) != expected_block:
                    self.send_error(400)
                    return
            self.send_response(200)
            self.send_header('Content-Length', '4')
            self.end_headers()
            self.wfile.write(b'bulk')
            return
        if self.path == '/chunked':
            # Require exactly three binary chunks and the empty trailer section.
            wire = b'3\r\n' + body[:3] + b'\r\n3\r\n' + body[3:6] + b'\r\n1\r\n' + body[6:] + b'\r\n0\r\n\r\n'
            valid = (self.request_version == 'HTTP/1.1' and self.headers.get_all('Transfer-Encoding') == ['chunked']
                     and 'Content-Length' not in self.headers and self.rfile.read(len(wire)) == wire)
        else:
            valid = (self.path in ('/post', '/stream') and 'Transfer-Encoding' not in self.headers
                     and self.headers.get_all('Content-Length') == [str(len(body))]
                     and self.rfile.read(len(body)) == body)
        if not valid or self.headers.get('X-Upload') != 'binary':
            self.log_error('invalid upload headers: %s', self.headers)
            self.send_error(400)
            return
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)


secure = '--https' in sys.argv
with (tempfile.TemporaryDirectory(dir=BUILD) as tmp,
      http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler) as server,
      socket.socket() as refused):
    # Keep the port reserved but never listen on it.
    refused.bind(('127.0.0.1', 0))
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
            streams = ['/stream', '/chunked'] if client == 'winhttp' else ['/stream']
            expected = ['/redirect', '/ntemu?via=302', '/post', *streams, '/cancel', '/timeout', '/recover']
            modes = ['trusted', 'mismatch', 'untrusted'] if secure else ['plain']
            failures = ['mismatch', 'untrusted'] if secure else ['dns', 'refused']
            cases = [] if '--async-only' in sys.argv else [(m, False) for m in modes]
            cases.extend((m, True) for m in ['async', *failures, 'timeout', 'reset'])
            uploads = {'bulk': 'g', 'abort': 'x', 'stall': 'z'}
            if '--uploads-only' in sys.argv:
                cases.clear()
            cases.extend((m, True) for m in uploads)
            for mode, asynchronous in cases:
                release = threading.Event()
                started = threading.Event()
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
                port = refused.getsockname()[1] if mode == 'refused' else server.server_port
                suffix = mode
                if asynchronous:
                    if mode == 'async':
                        suffix = 'async-tls' if secure else 'async'
                    else:
                        suffix = 'async-' + mode + ('-tls' if secure else '')
                        prefix = {'dns': 'd', 'timeout': 't', 'reset': 'r', **uploads}.get(mode, 'e') + prefix
                    prefix = 'a' + prefix
                log = BUILD / f'{client}-{suffix}.log'
                with log.open('wb') as errors:
                    result = subprocess.run([NTEMU, '--log', '3', fixture(client),
                                             prefix + str(port)], stdout=subprocess.PIPE,
                                            stderr=errors, timeout=8, env=env)
                if mode in uploads:
                    release.set()
                    output = {'bulk': b'bulk', 'abort': b'write 0x00002ef1\n', 'stall': b'write 0x00002ee2\n'}
                    ok = (started.is_set() and [p for p, peer in requests] == ['/' + mode]
                          and result.returncode == int(mode != 'bulk') and result.stdout == output[mode])
                elif mode == 'async':
                    paths = ['/hold', '/release', *streams, '/pending']
                    ok = (result.returncode == 0 and result.stdout == b'releasedheld\0response' + body * len(streams)
                          and [path for path, peer in requests] == paths
                          and requests[0][1] != requests[1][1]
                          and len({peer for path, peer in requests}) == 2)
                elif mode in ('timeout', 'reset'):
                    reset = mode == 'reset'
                    paths = ['/reset', '/release'] if reset else ['/pending']
                    code = (12030 if client == 'winhttp' else 12031) if reset else 12002
                    output = (b'released' if reset else b'') + f'callback 0x{code:08x}\n'.encode()
                    ok = (result.returncode == 1 and result.stdout == output
                          and [path for path, peer in requests] == paths)
                elif mode in ('dns', 'refused'):
                    code = 12007 if mode == 'dns' else 12029
                    ok = (result.returncode == 1 and not requests
                          and result.stdout == f'callback 0x{code:08x}\n'.encode())
                elif mode in ('plain', 'trusted'):
                    output = b''.join(chunks) + body * (1 + len(streams)) + b''.join(chunks)
                    ok = (result.returncode == 0 and result.stdout == output
                          and [path for path, peer in requests] == expected
                          and len({peer for path, peer in requests[:-3]}) == 1
                          and len({peer for path, peer in requests[-3:]}) == 3)
                else:
                    # A transport error alone is not proof of certificate rejection.
                    reason = b'80090322' if mode == 'mismatch' else b'80090325'
                    with log.open('rb') as trace:
                        rejected = any(line.startswith(b'[tls] op 222004 ') and line.rstrip().endswith(reason)
                                       for line in trace)
                    # WinINet maps both SSPI failures to ERROR_INTERNET_SECURITY_CHANNEL_ERROR.
                    code = reason if client == 'winhttp' else b'00002f7d'
                    stage = b'callback' if asynchronous else b'send'
                    ok = (result.returncode == 1 and result.stdout == stage + b' 0x' + code + b'\n'
                          and not requests and rejected)
                if secure:
                    if mode in ('trusted', 'async', 'timeout', 'reset') or mode in uploads:
                        ok = ok and names == ['localhost'] * len({peer for path, peer in requests})
                    else:
                        ok = ok and names == [None if mode == 'mismatch' else 'localhost']
                if not ok:
                    raise SystemExit(f'{client} {mode} exit={result.returncode}, stdout={result.stdout[:128]!r}, '
                                     f'SNI={names}, requests={requests}; see {log}')
                detail = f' ({result.stdout.decode().strip()})' if result.returncode else ''
                print(f'PASS {client} {suffix}{detail}')
    finally:
        server.shutdown()
        thread.join()
