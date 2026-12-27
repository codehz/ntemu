"""Check native HTTPS protocol selection on both sides of a single TLS connection."""
import http.server
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
import threading

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import DataReceived, RequestReceived, StreamEnded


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
        while data := self.connection.recv(65536):
            for event in conn.receive_data(data):
                if isinstance(event, RequestReceived):
                    streams[event.stream_id] = dict(event.headers), bytearray()
                elif isinstance(event, DataReceived):
                    streams[event.stream_id][1].extend(event.data)
                    conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                elif isinstance(event, StreamEnded):
                    stream = event.stream_id
                    headers, payload = streams.pop(stream)
                    self.server.requests.append((headers[':method'], headers[':path'], bytes(payload)))
                    conn.send_headers(stream, [(':status', '200'), ('content-length', str(len(body)))])
                    conn.send_data(stream, body[:2])
                    conn.send_data(stream, body[2:], end_stream=True)
            self.connection.sendall(conn.data_to_send())

    def do_GET(self):
        payload = self.rfile.read(int(self.headers.get('Content-Length', 0)))
        self.server.requests.append((self.command, self.path, payload))
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET


def run(client, protocol, version):
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    tls.minimum_version = tls.maximum_version = version
    if protocol:
        tls.set_alpn_protocols(['h2', 'http/1.1'] if protocol == 'h2' else [protocol])
    with http.server.HTTPServer(('127.0.0.1', 0), Handler) as server:
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        server.protocols, server.requests = [], []
        thread = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        thread.start()
        mode = 'hs' if protocol == 'h2' else 'fs'
        log = Path(f'build/{client}-http2.log')
        try:
            with log.open('wb') as errors:
                result = subprocess.run(['build/ntemu', '--log', '3', f'build/tests/{client}.exe',
                                         mode + str(server.server_port)], env=dict(os.environ, SSL_CERT_FILE=str(cert)),
                                        stdout=subprocess.PIPE, stderr=errors, timeout=8)
        finally:
            server.shutdown()
            thread.join()
        if (result.returncode or result.stdout != body * 3 or server.protocols != [protocol]
                or server.requests != expected):
            raise RuntimeError((result, server.protocols, server.requests, log))
        print(f'PASS {client} {version.name} ALPN={protocol}: GET, POST, streaming upload on one connection')


with tempfile.TemporaryDirectory(dir='build') as tmp:
    cert = Path(tmp).resolve() / 'localhost.pem'
    key = cert.with_suffix('.key')
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
                    '-nodes', '-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
                    '-keyout', key, '-out', cert], check=True)
    for client in ['winhttp', 'wininet']:
        run(client, 'h2', ssl.TLSVersion.TLSv1_3)
        run(client, 'h2', ssl.TLSVersion.TLSv1_2)
        run(client, 'http/1.1', ssl.TLSVersion.TLSv1_3)
        run(client, None, ssl.TLSVersion.TLSv1_3)
