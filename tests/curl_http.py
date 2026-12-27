"""Run the Windows inbox curl against a temporary loopback-only HTTP server."""
import http.server
import subprocess
import threading
from pathlib import Path


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != '/ntemu':
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)


body = b'ntemu HTTP loopback\n'
log = Path('build/curl-http.log')
with http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler) as server, log.open('wb') as errors:
    thread = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
    thread.start()
    url = f'http://127.0.0.1:{server.server_port}/ntemu'
    try:
        result = subprocess.run(['./build/ntemu', '--log', '3', r'C:\Windows\System32\curl.exe',
                                 '-q', '--noproxy', '*', '-fsS', '--max-time', '4', url],
                                stdout=subprocess.PIPE, stderr=errors, timeout=8)
    except subprocess.TimeoutExpired:
        raise SystemExit(f'curl timed out; see {log}')
    finally:
        server.shutdown()
        thread.join()
if result.returncode or result.stdout != body:
    raise SystemExit(f'curl exit={result.returncode}, stdout={result.stdout[:256]!r}; see {log}')
print('PASS curl.exe HTTP GET /ntemu')
