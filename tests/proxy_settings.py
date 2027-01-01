from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
import subprocess
import threading
from paths import BUILD, NTEMU, fixture
from runtime import runtime
from with_session import private_instance
from with_template import with_hosts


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


# Give WPAD its own entry so the returned URL names wpad, not proxy.test.
with_hosts('127.0.0.1 proxy.test SKIP.test # guest-only aliases\n127.0.0.1 wpad\n')
with endpoint(b'P') as proxy, endpoint(b'D') as origin, private_instance() as instance:
    port, proxied = proxy
    target, direct = origin
    env = {k: v for k, v in os.environ.items() if not k.lower().endswith('_proxy')}
    env['NTEMU_INSTANCE'] = instance
    command = [NTEMU, 'exec', '--instance', instance, '--log', '3',
               '--trace', BUILD / 'proxy-settings.trace', fixture('proxy_settings')]
    env.update(http_proxy='http://127.0.0.1:1', no_proxy='*')
    with runtime(instance, env=env), open(BUILD / 'proxy-settings.log', 'wb') as log:
        subprocess.run([*command, f's{port}:{target}'], stderr=log, env=env, timeout=20, check=True)
        # The guest profile must win over the runtime's Linux default.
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
