"""Hold a real WinHTTP PAC download and check the owning service and its worker."""
import http.server
import os
from pathlib import Path
import re
import subprocess
import tempfile
import threading
import time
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


with tempfile.TemporaryDirectory() as tmp, http.server.ThreadingHTTPServer(('127.0.0.1', 0), Pac) as server:
    socket = tmp + '/socket'
    root = Path(os.getenv('NTEMU_ROOT') or 'rootfs').resolve()
    env = dict(os.environ, NTEMU_SERVER=socket, NTEMU_ROOT=str(root),
               NTEMU_LOG='3', NTEMU_DISPLAY='headless')
    env.pop('NTEMU_INSTANCE', None)
    # Exercise the Windows client's own demand start unless comparing the
    # built-in dispatcher explicitly. No service observer runs before GET.
    env.setdefault('NTEMU_NATIVE_SCM', '1')
    url = f'http://127.0.0.1:{server.server_port}/slow.pac'
    with open(tmp + '/server.log', 'wb') as log:
        broker = subprocess.Popen([NTEMU, '--server', socket], env=env,
                                  stdin=subprocess.DEVNULL, stdout=log, stderr=log)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        client = None
        try:
            deadline = time.monotonic() + 10
            while not Path(socket).is_socket():
                assert broker.poll() is None and time.monotonic() < deadline, 'explicit server did not start'
                time.sleep(0.02)
            command = [NTEMU, '--log', '0']
            client = subprocess.Popen(command + [fixture('autoproxy'), url], env=env,
                                      stdout=subprocess.PIPE, text=True)
            assert started.wait(8), 'PAC service did not reach local HTTP server'
            result = subprocess.check_output(command + [fixture('scm_observe')], env=env, timeout=6, text=True)
            pids = re.findall(r'full=ok needed=(?:\d+|unchanged) type=(?:16|32) state=4 service_pid=(\d+)', result)
            assert len(pids) == 3 and len(set(pids)) == 1 and pids[0] != '0', result
            assert client.poll() is None, 'PAC finished before SCM'
            print('SCM status queries completed while PAC download held')
            release.set()
            output, _ = client.communicate(timeout=15)
            assert client.returncode == 0 and output.splitlines() == ['DIRECT', 'DIRECT'], output
            # Broker shutdown stops the service and reaps its workers.
            assert broker.wait(timeout=15) == 0, 'broker did not exit after idle shutdown'
            assert not Path(socket).exists(), 'broker left socket behind'
            trace = Path(log.name).read_text(errors='replace')
            workers = re.findall(rf'\[scm\] service={pids[0]} child=\d+ host=(\d+) image=.*?\\pacjsworker\.exe',
                                 trace, re.I)
            assert workers, 'no native PAC worker attached to the observed service'
            assert not any(Path('/proc', pid).exists() for pid in workers), 'PAC worker not reaped'
            print('PAC: DIRECT twice, native worker reaped')
        finally:
            release.set()
            if client is not None and client.poll() is None:
                client.kill()
                client.wait(timeout=5)
            if broker.poll() is None:
                broker.kill()
                broker.wait(timeout=5)
            server.shutdown()
