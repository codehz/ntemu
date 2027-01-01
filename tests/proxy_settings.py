from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
from paths import BUILD, NTEMU, fixture
from with_session import private_instance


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


with (tempfile.TemporaryDirectory(dir=BUILD) as tmp, endpoint(b'P') as proxy,
      endpoint(b'D') as origin, private_instance() as instance):
    root = Path(tmp)
    source = Path(os.environ.get('NTEMU_ROOT', 'rootfs')).resolve()
    system = root / 'Windows/System32'
    # Resolve the private aliases through the image's Winsock catalog and
    # SCM-hosted Dnscache. Keep the template's service images and metadata.
    shutil.copytree(source / 'Windows/System32', system, copy_function=os.symlink)
    (root / 'Users/Default').mkdir(parents=True)
    (root / 'Users/Default/NTUSER.DAT').symlink_to(source / 'Users/Default/NTUSER.DAT')
    for directory in ('Windows/SystemResources', 'Windows/Globalization'):
        shutil.copytree(source / directory, root / directory, copy_function=os.symlink)
    hosts = system / 'drivers/etc/hosts'
    hosts.unlink(missing_ok=True)
    # Give WPAD its own entry so the returned URL names wpad, not proxy.test.
    hosts.write_text('127.0.0.1 proxy.test SKIP.test # guest-only aliases\n127.0.0.1 wpad\n')
    port, proxied = proxy
    target, direct = origin
    env = {k: v for k, v in os.environ.items() if not k.lower().endswith('_proxy')}
    env.update(NTEMU_ROOT=tmp, NTEMU_INSTANCE=instance)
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
