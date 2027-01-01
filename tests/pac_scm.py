"""Hold a real WinHTTP PAC download and check the owning service and its worker."""
import http.server
import os
from pathlib import Path
import re
import subprocess
import tempfile
import threading
from paths import NTEMU, fixture
from runtime import ps, runtime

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


with tempfile.TemporaryDirectory() as tmp, http.server.ThreadingHTTPServer(('127.0.0.1', 0), Pac) as server:
    instance = Path(tmp) / 'instance'
    env = dict(os.environ, NTEMU_LOG='3', NTEMU_DISPLAY='headless')
    url = f'http://127.0.0.1:{server.server_port}/slow.pac'
    with runtime(instance, env=env) as broker:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        client = None
        try:
            command = [NTEMU, 'exec', '--instance', instance, '--log', '0']
            client = subprocess.Popen(command + [fixture('autoproxy'), url], env=env,
                                      stdout=subprocess.PIPE, text=True)
            assert started.wait(8), 'PAC service did not reach local HTTP server'
            result = subprocess.check_output(command + [fixture('scm_observe')], env=env, timeout=6, text=True)
            pids = re.findall(r'full=ok needed=(?:\d+|unchanged) type=(?:16|32) state=4 service_pid=(\d+)', result)
            assert len(pids) == 3 and len(set(pids)) == 1 and pids[0] != '0', result
            service = int(pids[0])
            assert ps(instance)[service][1] > 0, result
            assert client.poll() is None, 'PAC finished before SCM'
            print('SCM status queries completed while PAC download held')
            release.set()
            output, _ = client.communicate(timeout=15)
            assert client.returncode == 0 and output.splitlines() == ['DIRECT', 'DIRECT'], output
            # A short-lived worker may already have left the live process table.
            trace = os.pread(broker.log.fileno(), broker.log.tell(), 0).decode(errors='replace')
            workers = re.findall(rf'\[scm\] service={service} child=\d+ host=(\d+) image=.*?\\pacjsworker\.exe',
                                 trace, re.I)
            assert workers, 'no native PAC worker attached to the observed service'
        finally:
            release.set()
            if client is not None and client.poll() is None:
                client.kill()
                client.wait(timeout=5)
            server.shutdown()
    assert not any(Path('/proc', pid).exists() for pid in workers), 'PAC worker not reaped'
    print('PAC: DIRECT twice, native worker reaped')
