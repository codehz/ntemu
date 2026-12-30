"""Hold a loopback PAC download until a second guest queries the SCM."""
import http.server
import os
from pathlib import Path
import re
import subprocess
import tempfile
import threading
from paths import NTEMU, fixture

started = threading.Event()
release = threading.Event()


class Pac(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        started.set()
        if not release.wait(12):
            self.send_error(504)
            return
        script = b'function FindProxyForURL(url,host){return "DIRECT";}'
        self.send_response(200)
        self.send_header('Content-Type', 'application/x-ns-proxy-autoconfig')
        self.send_header('Content-Length', str(len(script)))
        self.end_headers()
        self.wfile.write(script)

    def log_message(self, *args):
        pass


def workers(url):
    found = set()
    for path in Path('/proc').glob('[0-9]*/cmdline'):
        try:
            args = path.read_bytes().split(b'\0')
        except OSError:
            continue
        if args[:2] == [b'ntpac', url.encode()]:
            found.add(path.parent)
    return found


with tempfile.TemporaryDirectory() as tmp, http.server.ThreadingHTTPServer(('127.0.0.1', 0), Pac) as server:
    env = dict(os.environ, NTEMU_SERVER=tmp + '/socket')
    url = f'http://127.0.0.1:{server.server_port}/slow.pac'
    threading.Thread(target=server.serve_forever, daemon=True).start()
    command = [NTEMU, '--log', '0']
    client = subprocess.Popen(command + [fixture('autoproxy'), url], env=env,
                              stdout=subprocess.PIPE, text=True)
    try:
        assert started.wait(8), 'PAC worker did not reach local HTTP server'
        active = workers(url)
        assert active, 'missing ntpac child'
        result = subprocess.check_output(command + [fixture('scm_observe')], env=env, timeout=6, text=True)
        assert len(re.findall(r'full=ok needed=0 type=(?:16|32) state=4 service_pid=[1-9]\d*', result)) == 3, result
        assert client.poll() is None and active == workers(url), 'PAC finished before SCM'
        print('SCM status queries completed while PAC download held')
    finally:
        release.set()
        output, _ = client.communicate(timeout=10)
        server.shutdown()
    assert client.returncode == 0 and output.splitlines() == ['DIRECT', 'DIRECT'], output
    assert not workers(url) and not any(p.exists() for p in active), 'PAC worker not reaped'
    print('PAC: DIRECT twice, worker reaped')
