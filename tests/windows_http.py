"""Exercise the Windows inbox HTTP clients against a local chunked response."""
import http.server
import subprocess
import threading
from pathlib import Path


chunks = [b'nt', b'emu\x00binary\xff', b'\r\n']


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def do_GET(self):
        if self.path != '/ntemu':
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header('Transfer-Encoding', 'chunked')
        self.send_header('Connection', 'close')
        self.end_headers()
        for chunk in chunks:
            self.wfile.write(b'%x\r\n%s\r\n' % (len(chunk), chunk))
        self.wfile.write(b'0\r\n\r\n')


with http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler) as server:
    thread = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
    thread.start()
    try:
        for client in ['winhttp', 'wininet']:
            log = Path(f'build/{client}.log')
            with log.open('wb') as errors:
                result = subprocess.run(['build/ntemu', '--log', '3', f'build/tests/{client}.exe',
                                         str(server.server_port)], stdout=subprocess.PIPE, stderr=errors, timeout=8)
            if result.returncode or result.stdout != b''.join(chunks):
                raise SystemExit(f'{client} exit={result.returncode}, stdout={result.stdout[:128]!r}; see {log}')
            print(f'PASS {client} chunked HTTP')
    finally:
        server.shutdown()
        thread.join()
