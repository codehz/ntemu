from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import shutil
import subprocess
import socket
import tempfile
import threading
from paths import BUILD, NTEMU, fixture


@contextmanager
def endpoint(marker):
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_CONNECT(self):
            requests.append(('CONNECT', self.path))
            self.send_error(502)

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


with (tempfile.TemporaryDirectory(dir=BUILD) as tmp, tempfile.TemporaryDirectory(dir='/tmp') as sockets, endpoint(b'D') as origin,
      endpoint(b'P') as first, endpoint(b'P') as second):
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
    target, direct = origin
    env = {k: v for k, v in os.environ.items() if not k.lower().endswith('_proxy')}
    env.update(NTEMU_ROOT=tmp, NTEMU_INSTANCE=sockets + '/instance', NTEMU_SERVER=sockets + '/server.sock')
    env['GIO_USE_PROXY_RESOLVER'] = 'dummy'
    command = [NTEMU, '--root', tmp, '--log', '0', fixture('host_proxy')]

    def run(mode, **settings):
        trace = BUILD / f'host-proxy-{mode}.log'
        with trace.open('wb') as log:
            result = subprocess.run([*command, mode], stdout=subprocess.PIPE, stderr=log,
                                    env=env | settings, timeout=20)
        if result.returncode:
            raise RuntimeError(f'{mode}: {result.returncode}: {result.stdout!r} see {trace}; '
                               f'{first=} {second=} {origin=}')

    authority = f'proxy.test:{target}'
    paths = ['/winhttp', '/winhttp', '/wininet']
    bypass = [(path, f'skip.test:{target}') for path in paths]
    explicit = [(path, authority) for path in ['/winhttp', '/wininet']]
    run(f'n{target}')
    expected = [(path, authority) for path in paths] + bypass + explicit
    if sorted(direct) != sorted(expected):
        raise AssertionError(direct)
    direct.clear()

    # Same root and kernel server, independent process environments.
    def configured(port):
        run(f'r{target}:{port}', http_proxy=f'http://user@127.0.0.1:{port}', HTTP_PROXY='http://127.0.0.1:1',
            no_proxy='skip.test')

    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(configured, [first[0], second[0]]))
    expected = [(f'http://{authority}{path}', authority) for path in paths]
    for _, requests in (first, second):
        if requests != expected:
            raise AssertionError(requests)
        requests.clear()
    if sorted(direct) != sorted((bypass + explicit) * 2):
        raise AssertionError(direct)
    direct.clear()
    print('PASS host proxy inheritance, process isolation, default, automatic, preconfig and direct routes')

    rules = '192.0.2.0/25,port.test:8080,2001:db8::1,.example.test'
    run('a', http_proxy='http://127.0.0.1:8181', no_proxy=rules)
    run('a', ALL_PROXY='http://127.0.0.1:8181', NO_PROXY=rules,
        REQUEST_METHOD='GET', HTTP_PROXY='http://127.0.0.1:1')
    run('s', all_proxy='socks5://127.0.0.1:1080')
    print('PASS AUTO_DETECT bypass decisions and unsupported SOCKS')

    # Reserve a non-listening TCP port so connection refusal cannot race a listener.
    with socket.socket() as refused:
        refused.bind(('127.0.0.1', 0))
        run(f'f{target}', http_proxy=f'http://127.0.0.1:{refused.getsockname()[1]}')
    run(f't{target}', https_proxy=f'http://127.0.0.1:{first[0]}')
    if direct or first[1] != [('CONNECT', authority)] or second[1]:
        raise AssertionError((direct, first, second))
    print('PASS HTTPS proxy CONNECT and no direct fallback on proxy failure')
    first[1].clear()

    # Optional real GNOME backend, with settings confined to this test's keyfile.
    desktop = dict(XDG_CONFIG_HOME=sockets + '/config', GSETTINGS_BACKEND='keyfile',
                   XDG_CURRENT_DESKTOP='GNOME', GIO_USE_PROXY_RESOLVER='gnome')
    def setting(section, key, value):
        subprocess.run(['gsettings', 'set', 'org.gnome.system.proxy' + section, key, value],
                       env=env | desktop, timeout=5, check=True)

    available = shutil.which('gsettings') and 'org.gnome.system.proxy' in subprocess.check_output(
        ['gsettings', 'list-schemas'], env=env | desktop, text=True, timeout=5).splitlines()
    if available:
        setting('', 'mode', 'manual')
        setting('', 'ignore-hosts', "['skip.test']")
        setting('.http', 'host', '127.0.0.1')
        setting('.http', 'port', str(first[0]))
        probe = subprocess.run([BUILD / 'ntpac', '--desktop', 'http://proxy.test/'],
                               env=env | desktop, capture_output=True, timeout=12)
    if not available or probe.returncode == 3:
        print('SKIP optional GNOME resolver unavailable')
    else:
        if probe.returncode or f'127.0.0.1:{first[0]}'.encode() not in probe.stdout:
            raise AssertionError(probe)
        # The WinHTTP service inherits GIO settings from its server. Keep the
        # same C: and registry, but start that host with the GNOME resolver.
        run(f'g{target}', NTEMU_SERVER=sockets + '/desktop.sock', **desktop)
        if first[1] != expected[1:] or sorted(direct) != sorted([('/winhttp', authority)] + bypass + explicit):
            raise AssertionError((direct, first))
        print('PASS desktop GIO proxy and bypass through WinHTTP automatic and WinINet PRECONFIG')
        first[1].clear()
        direct.clear()

    run(f'd{target}')
    run(f'n{target}', http_proxy=f'http://127.0.0.1:{first[0]}')
    if first[1] or sorted(direct) != sorted([(path, authority) for path in paths] + bypass + explicit):
        raise AssertionError((direct, first))
    print('PASS guest explicitly disabled proxy overrides host environment')
