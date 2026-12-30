"""Run after building user_font_host.exe; --bench PATH also supports per-client hosts."""
import argparse
import os
from pathlib import Path
import select
import signal
import struct
import subprocess as sp
import tempfile
import time
from paths import NTEMU, fixture

ROOT = str(Path(os.getenv('NTEMU_ROOT') or 'rootfs').resolve())
RESULT = struct.Struct('<5I')


def require(condition, detail):
    if not condition:
        raise AssertionError(detail)


def until(predicate, detail):
    end = time.monotonic() + 10
    while not predicate():
        require(time.monotonic() < end, detail)
        time.sleep(.01)


def receive(client, size):
    data = b''
    while len(data) < size:
        ready, _, _ = select.select([client.stdout], [], [], 10)
        require(ready, f'guest {client.pid} timeout: {data!r}')
        chunk = client.stdout.read(size - len(data))
        require(chunk, f'guest {client.pid} EOF: {data!r}')
        data += chunk
    return data


def sample(client, op):
    client.stdin.write(op)
    return RESULT.unpack(receive(client, RESULT.size))


def parallel(clients, op, expected):
    for client in clients:
        client.stdin.write(op)
    actual = [RESULT.unpack(receive(c, RESULT.size)) for c in clients]
    require(actual == expected, (op, actual, expected))


def finish(client):
    client.stdin.write(b'X')
    require(client.wait(timeout=10) == 0, (client.pid, client.returncode))


def hosts(parent):
    # A worker thread may have spawned the child. Never enumerate global PIDs.
    require(parent.poll() is None, f'{parent.pid} exited: {parent.returncode}')
    found = set()
    for task in Path(f'/proc/{parent.pid}/task').iterdir():
        try:
            children = (task / 'children').read_text().split()
        except FileNotFoundError:
            continue
        for child in children:
            proc = Path('/proc') / child
            try:
                args = (proc / 'cmdline').read_bytes().split(b'\0')
                if args[1:2] == [b'--font-host']:
                    env = (proc / 'environ').read_bytes().split(b'\0')
                    instance = next(v.split(b'=', 1)[1] for v in env if v.startswith(b'NTEMU_INSTANCE='))
                    require(args[2] == instance + b'/rootfs', args)
                    require((proc / 'exe').samefile(f'/proc/{parent.pid}/exe'), args)
                    found.add(int(child))
            except (FileNotFoundError, ProcessLookupError):
                continue
    return found


def crash(server, pid):
    fd = os.pidfd_open(pid)
    try:
        require(hosts(server) == {pid}, 'font host changed before kill')
        signal.pidfd_send_signal(fd, signal.SIGKILL)
        require(select.select([fd], [], [], 10)[0], 'font host did not die')
        until(lambda: not Path(f'/proc/{pid}').exists(), 'font host not reaped')
    finally:
        os.close(fd)
    require(not hosts(server), 'host restarted before next request')


def regression(server, start):
    a, b, ref_a, ref_b = [start() for _ in range(4)]
    clients = [a, b, ref_a, ref_b]

    def shared(expected):
        actual = hosts(server)
        require(actual == expected, (actual, expected))
        for client in clients:
            require(not hosts(client), f'private host under {client.pid}')

    shared(set())
    wa = sample(a, b'A')
    old, = hosts(server)
    wb = sample(b, b'B')
    require(wa[0] != wb[0] and wa[1] != wb[1], (wa, wb))
    shared({old})
    require(sample(ref_a, b'A') == wa and sample(ref_b, b'B') == wb, 'reference mismatch')
    # Only the reference processes have seen Q and maxp before the crash.
    qa = sample(ref_a, b'Q')
    qb = sample(ref_b, b'Q')
    require(qa[1] != qb[1], (qa, qb))
    parallel(clients, b'W', [wa, wb, wa, wb])
    shared({old})
    finish(ref_a)
    clients.remove(ref_a)
    parallel(clients, b'W', [wa, wb, wb])
    shared({old})
    ref_b.kill()
    require(ref_b.wait(timeout=10) == -signal.SIGKILL, 'reference guest survived kill')
    clients.remove(ref_b)
    parallel(clients, b'W', [wa, wb])
    shared({old})
    # Alternate the evicting client while its peer keeps the original font selected.
    batches = []
    for client in (a, b):
        client.stdin.write(b'C')
        batches.append(receive(client, 4))
        parallel(clients, b'W', [wa, wb])
        shared({old})
    require(batches[0] == batches[1], ('CJK raster mismatch', batches))


    crash(server, old)
    # Rebuild in B,A order so reusing the original numeric IDs cannot work.
    require(sample(b, b'Q') == qb, 'B lost selected font')
    new, = hosts(server)
    require(new != old, 'expected replacement host')
    require(sample(a, b'Q') == qa, 'A lost selected font')
    for _ in range(4):
        parallel(clients, b'W', [wa, wb])
        parallel(clients, b'Q', [qa, qb])
        shared({new})
    finish(b)
    clients.remove(b)
    require(sample(a, b'W') == wa, 'last client lost font')
    shared({new})
    finish(a)
    return {new}


def pss(pid):
    for line in Path(f'/proc/{pid}/smaps_rollup').read_text().splitlines():
        if line.startswith('Pss:'):
            return int(line.split()[1])
    raise AssertionError(f'missing PSS for {pid}')


def benchmark(server, start):
    clients = []
    for face in (b'A', b'B', b'A', b'B'):
        before = time.perf_counter()
        client = start()
        ready = time.perf_counter()
        sample(client, face)
        done = time.perf_counter()
        clients.append(client)
        print(f'client {len(clients)} first font from launch {(done-before)*1000:.2f} ms, '
              f'from ready {(done-ready)*1000:.2f} ms')
    helpers = hosts(server).union(*(hosts(c) for c in clients))
    guests = sum(pss(c.pid) for c in clients)
    fonts = sum(pss(pid) for pid in helpers)
    print(f'PSS KiB: guests={guests} font-hosts({len(helpers)})={fonts} total={guests+fonts}')

    # Prepare all four bitmaps before timing the same two runs in each process.
    for client in clients:
        client.stdin.write(b'T')
        require(receive(client, 1) == b'R', 'bitmap setup failed')
    times = []
    for client in clients:
        before = time.perf_counter()
        client.stdin.write(b'T')
        require(receive(client, 1) == b'D', 'TextOutW failed')
        times.append((time.perf_counter() - before) * 1000)
    print(f'TextOutW 256 CJK ms: cold={times[0]:.2f} repeats=' +
          ', '.join(f'{ms:.2f}' for ms in times[1:]))
    for client in clients:
        finish(client)
    return helpers


def run(binary, directory, bench):
    socket = Path(directory) / 'session.sock'
    instance = Path(directory) / 'instance'
    env = dict(os.environ, NTEMU_SERVER=str(socket), NTEMU_ROOT=ROOT,
               NTEMU_INSTANCE=str(instance), NTEMU_DISPLAY='headless')
    for key in ('NTEMU_THEME', 'NTEMU_FRAME', 'NTEMU_SERVER_STATS'):
        env.pop(key, None)
    server = sp.Popen([binary, '--server', socket, ROOT], env=env, stdin=sp.DEVNULL)
    guests = []

    def start():
        require(server.poll() is None, 'explicit server exited')
        client = sp.Popen([binary, '--log', '0', fixture('user_font_host')],
                          env=env, stdin=sp.PIPE, stdout=sp.PIPE, bufsize=0)
        guests.append(client)
        require(receive(client, 1) == b'R', 'guest failed before font request')
        return client

    try:
        until(socket.is_socket, 'server socket timeout')
        helpers = (benchmark if bench else regression)(server, start)
        require(server.wait(timeout=10) == 0, f'idle server exit {server.returncode}')
        require(not socket.exists(), 'server left socket behind')
        for pid in helpers:
            until(lambda: not Path(f'/proc/{pid}').exists(), f'host {pid} still present')
    finally:
        for client in guests:
            if client.poll() is None:
                client.kill()
            client.wait(timeout=5)
            client.stdin.close()
            client.stdout.close()
        try:
            server.wait(timeout=6)
        except sp.TimeoutExpired:
            server.kill()
            server.wait(timeout=5)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bench', metavar='NTEMU', help='measure four sequential guests instead')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='ntemu-font-', dir='/tmp') as tmp:
        run(args.bench or NTEMU, tmp, args.bench is not None)
    if not args.bench:
        print('shared font host: ok')
