from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
from paths import BUILD, NTEMU, fixture


@contextmanager
def endpoint(marker):
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            requests.append((self.path, self.headers.get('Host')))
            self.send_response(200)
            self.send_header('Content-Length', '1')
            self.end_headers()
            self.wfile.write(marker)

    with ThreadingHTTPServer(('127.0.0.1', 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, args=(0.05,))
        thread.start()
        try:
            yield server.server_port, requests
        finally:
            server.shutdown()
            thread.join()


with tempfile.TemporaryDirectory(dir=BUILD) as tmp, tempfile.TemporaryDirectory(dir='/tmp') as sockets, endpoint(b'P') as proxy, endpoint(b'D') as origin:
    root = Path(tmp)
    source = Path(os.environ.get('NTEMU_ROOT', 'rootfs')).resolve()
    system = root / 'Windows/System32'
    (system / 'config').mkdir(parents=True)
    for path in (source / 'Windows/System32').iterdir():
        if path.suffix.lower() in {'.dll', '.nls'} or path.name.lower() in {'lsass.exe', 'svchost.exe'}:
            try:
                os.link(path, system / path.name)
            except OSError:
                shutil.copyfile(path, system / path.name)
    for hive in ('SYSTEM', 'SOFTWARE', 'DEFAULT', 'SAM', 'SECURITY'):
        (system / 'config' / hive).symlink_to(source / 'Windows/System32/config' / hive)
    (root / 'Users/Default').mkdir(parents=True)
    (root / 'Users/Default/NTUSER.DAT').symlink_to(source / 'Users/Default/NTUSER.DAT')
    for directory in ('Windows/SystemResources', 'Windows/System32/zh-CN'):
        shutil.copytree(source / directory, root / directory)
    hosts = system / 'drivers/etc/hosts'
    hosts.parent.mkdir(parents=True)
    hosts.write_text('127.0.0.1 proxy.test skip.test WPAD. # guest-only aliases\n')
    port, proxied = proxy
    target, direct = origin
    env = {k: v for k, v in os.environ.items() if not k.lower().endswith('_proxy')}
    env.update(NTEMU_ROOT=tmp, NTEMU_SERVER=sockets + '/server.sock')
    command = [NTEMU, '--root', tmp, '--log', '3', fixture('proxy_settings')]
    with open(BUILD / 'proxy-settings.log', 'wb') as log:
        subprocess.run([*command, f's{port}:{target}'], stderr=log, env=env, timeout=20, check=True)
        # A guest profile must win over the process-local Linux default.
        env.update(http_proxy='http://127.0.0.1:1', no_proxy='*')
        result = subprocess.run([*command, f'{port}:{target}'], stdout=subprocess.PIPE,
                                stderr=log, env=env, timeout=20)
    if result.returncode:
        raise RuntimeError(f'{result.returncode}: {result.stdout!r} {proxied=} {direct=}; see {BUILD}/proxy-settings.log')
    paths = ['/wininet', '/winhttp']
    authority = f'proxy.test:{target}'
    if proxied != [(f'http://{authority}{path}', authority) for path in paths]:
        raise AssertionError(proxied)
    if direct != [(path, f'skip.test:{target}') for path in paths]:
        raise AssertionError(direct)
    print('PASS Internet Settings proxy and bypass for WinHTTP and WinINet')
    print('PASS WinHTTP DNS WPAD discovery')
