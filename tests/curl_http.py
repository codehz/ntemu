"""Run the Windows inbox curl against a temporary local HTTP server."""
import http.server
import sys
import subprocess
import threading
from pathlib import Path
from paths import BUILD, NTEMU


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
log = BUILD / 'curl-http.log'
host = sys.argv[1] if len(sys.argv) > 1 else '127.0.0.1'
with http.server.ThreadingHTTPServer((host, 0), Handler) as server, log.open('wb') as errors:
    thread = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
    thread.start()
    url = f'http://{host}:{server.server_port}/ntemu'
    try:
        result = subprocess.run([NTEMU, 'run', '--log', '3', r'C:\Windows\System32\curl.exe',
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
