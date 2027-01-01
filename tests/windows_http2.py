"""Exercise native HTTP negotiation, multiplexing and recovery against local TLS peers."""
import base64
import http.server
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
from http_policy import Proxy, serving

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import DataReceived, RequestReceived, StreamEnded, StreamReset
from h2.errors import ErrorCodes
from paths import BUILD, NTEMU, fixture


body = b'n\0t\xffemu'
expected = [('GET', '/recover', b''), ('POST', '/post', body), ('POST', '/stream', body)]


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def handle(self):
        protocol = self.connection.selected_alpn_protocol()
        self.server.protocols.append(protocol)
        if protocol != 'h2':
            return super().handle()
        conn = H2Connection(config=H2Configuration(client_side=False, header_encoding='utf-8'))
        conn.initiate_connection()
        self.connection.sendall(conn.data_to_send())
        streams = {}
        pending = {}
        while data := self.connection.recv(65536):
            for event in conn.receive_data(data):
                if isinstance(event, StreamReset):
                    if event.stream_id != pending.pop('/pending') or event.error_code != ErrorCodes.CANCEL:
                        raise AssertionError(event)
                    conn.send_data(pending.pop('/survive'), b'alive', end_stream=True)
                if isinstance(event, RequestReceived):
                    streams[event.stream_id] = dict(event.headers), bytearray()
                elif isinstance(event, DataReceived):
                    streams[event.stream_id][1].extend(event.data)
                    conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                elif isinstance(event, StreamEnded):
                    stream = event.stream_id
                    headers, payload = streams.pop(stream)
                    path = headers[':path']
                    if path == '/bulk':
                        # Every block must arrive across multiple window replenishments.
                        block = bytes(range(256)) * 1024
                        assert len(payload) == 32 * len(block)
                        for i in range(32):
                            offset = i * len(block)
                            assert payload[offset] == i and payload[offset+1:offset+len(block)] == block[1:]
                        payload = b''
                    self.server.requests.append((headers[':method'], path, bytes(payload)))
                    if path in ('/hold', '/pending', '/survive', '/reset'):
                        pending[path] = stream
                        conn.send_headers(stream, [(':status', '200')])
                        continue
                    if path == '/release':
                        conn.send_headers(stream, [(':status', '200')])
                        if '/hold' in pending:
                            conn.send_data(stream, b'first', end_stream=True)
                            conn.send_data(pending.pop('/hold'), b'second', end_stream=True)
                        else:
                            conn.reset_stream(pending.pop('/reset'), ErrorCodes.INTERNAL_ERROR)
                            conn.send_data(stream, b'intact', end_stream=True)
                        continue
                    if path == '/basic':
                        if 'authorization' not in headers:
                            conn.send_headers(stream, [(':status', '401'), ('www-authenticate', 'Basic realm="origin"')],
                                              end_stream=True)
                            continue
                        assert headers['authorization'] == 'Basic ' + base64.b64encode(b'origin:fixture').decode()
                    if path == '/redirect':
                        location = f'https://localhost:{self.server.destination}/result'
                        conn.send_headers(stream, [(':status', '302'), ('location', location)], end_stream=True)
                        continue
                    if path == '/result':
                        assert 'authorization' not in headers
                    conn.send_headers(stream, [(':status', '200'), ('content-length', str(len(body)))])
                    conn.send_data(stream, body[:2])
                    conn.send_data(stream, body[2:], end_stream=True)
                    if getattr(self.server, 'goaway', False) and path == '/recover':
                        conn.close_connection(last_stream_id=stream)
                        self.connection.sendall(conn.data_to_send())
                        return
            self.connection.sendall(conn.data_to_send())

    def do_GET(self):
        payload = self.rfile.read(int(self.headers.get('Content-Length', 0)))
        self.server.requests.append((self.command, self.path, payload))
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET


def run(client, protocol='h2', version=ssl.TLSVersion.TLSv1_3, *, case='baseline', proxy=None):
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    tls.minimum_version = tls.maximum_version = version
    if protocol:
        tls.set_alpn_protocols(['h2', 'http/1.1'] if protocol == 'h2' else [protocol])
    with serving(Handler, tls) as server, serving(Handler, tls) as destination:
        server.protocols, destination.protocols = [], []
        server.destination = destination.server_port
        server.goaway = case == 'goaway'
        mode = 'hs' if protocol == 'h2' else 'fs'
        requests, output, suffix = expected, body * 3, ''
        if case == 'multiplex':
            mode = 'has'
            paths = ['/hold', '/release', '/pending', '/survive', '/reset', '/release']
            requests = [('GET', path, b'') for path in paths] + [('POST', '/stream', body)]
            output = b'firstsecondaliveintact' + body
        elif case == 'flow':
            mode, requests, output = 'hags', [('POST', '/bulk', b'')], body
        elif case == 'auth':
            mode, suffix, requests, output = 'hus', '/basic', [('POST', '/basic', body)] * 2, body
        elif case == 'redirect':
            suffix, requests, output = '/redirect', [('POST', '/redirect', body)], body
        elif proxy:
            proxy.origin = server
            proxy.requests.clear()
            mode = f'hp{proxy.server_port}:s'
        log = BUILD / f'{client}-http2-{case}.log'
        with log.open('wb') as errors:
            result = subprocess.run([NTEMU, 'run', '--log', '3', fixture(client),
                                     mode + str(server.server_port) + suffix], env=dict(os.environ, SSL_CERT_FILE=str(cert)),
                                    stdout=subprocess.PIPE, stderr=errors, timeout=15)
        if (result.returncode or result.stdout != output or server.protocols != [protocol] * (2 if server.goaway else 1)
                or server.requests != requests):
            raise RuntimeError((result, server.protocols, server.requests, log))
        if proxy:
            assert proxy.requests == [('CONNECT', f'origin.test:{server.server_port}')], proxy.requests
        if case == 'redirect':
            assert destination.protocols == ['h2'] and destination.requests == [('GET', '/result', b'')]
        print(f'PASS {client} {version.name} ALPN={protocol}: {case}')


with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
    cert = Path(tmp).resolve() / 'localhost.pem'
    key = cert.with_suffix('.key')
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
                    '-nodes', '-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost,DNS:origin.test',
                    '-keyout', key, '-out', cert], check=True)
    for client in ['winhttp', 'wininet']:
        run(client, 'h2', ssl.TLSVersion.TLSv1_3)
        run(client, 'h2', ssl.TLSVersion.TLSv1_2)
        run(client, 'http/1.1', ssl.TLSVersion.TLSv1_3)
        run(client, None, ssl.TLSVersion.TLSv1_3)
        for case in ('multiplex', 'flow', 'goaway', 'auth', 'redirect'):
            run(client, case=case)
        with serving(Proxy) as proxy:
            run(client, case='CONNECT', proxy=proxy)
