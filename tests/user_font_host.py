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
from runtime import runtime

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


def children(pid):
    # A worker thread may have spawned the child. Never enumerate global PIDs.
    found = set()
    for task in Path(f'/proc/{pid}/task').iterdir():
        try:
            found.update(map(int, (task / 'children').read_text().split()))
        except FileNotFoundError:
            continue
    return found


def crash(hosts, pid):
    fd = os.pidfd_open(pid)
    try:
        require(hosts() == {pid}, 'font host changed before kill')
        signal.pidfd_send_signal(fd, signal.SIGKILL)
        require(select.select([fd], [], [], 10)[0], 'font host did not die')
        until(lambda: not Path(f'/proc/{pid}').exists(), 'font host not reaped')
    finally:
        os.close(fd)
    require(not hosts(), 'host restarted before next request')


def regression(hosts, start):
    a, b, ref_a, ref_b = [start() for _ in range(4)]
    clients = [a, b, ref_a, ref_b]

    def shared(expected):
        actual = hosts()
        require(actual == expected, (actual, expected))
        for client in clients:
            require(not hosts(client), f'private host under {client.host_pid}')

    shared(set())
    wa = sample(a, b'A')
    old, = hosts()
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
    signal.pidfd_send_signal(ref_b.host_fd, signal.SIGKILL)
    require(select.select([ref_b.host_fd], [], [], 10)[0], 'reference guest survived kill')
    ref_b.wait(timeout=10)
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

    crash(hosts, old)
    # Rebuild in B,A order so reusing the original numeric IDs cannot work.
    require(sample(b, b'Q') == qb, 'B lost selected font')
    new, = hosts()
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


def benchmark(hosts, start, identify):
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
        identify(client)
    helpers = hosts().union(*(hosts(c) for c in clients))
    guests = sum(pss(c.host_pid) for c in clients)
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
    instance = Path(directory) / 'instance'
    env = dict(os.environ, NTEMU_ROOT=ROOT, NTEMU_INSTANCE=str(instance), NTEMU_DISPLAY='headless')
    for key in ('NTEMU_THEME', 'NTEMU_FRAME', 'NTEMU_SERVER_STATS'):
        env.pop(key, None)

    def processes(image):
        table = sp.check_output([binary, 'ps', '--instance', instance], text=True, timeout=5)
        return {int(row[2]) for row in (line.split('\t', 3) for line in table.splitlines()[1:])
                if row[3].replace('\\', '/').split('/')[-1].lower() == image}

    def hosts(client=None):
        parent = client.host_pid if client else server.pid
        workers = processes('fonthost.exe') & children(parent)
        for pid in workers:
            environment = Path(f'/proc/{pid}/environ').read_bytes().split(b'\0')
            require(b'NTEMU_INSTANCE=' + os.fsencode(instance) in environment, f'wrong font host instance: {pid}')
            require(Path(f'/proc/{pid}/exe').samefile(Path(binary).with_name('ntemu-host')), pid)
        return workers

    guests = []

    def start():
        require(server.poll() is None, 'runtime exited')
        client = sp.Popen([binary, 'exec', '--instance', instance, '--log', '0', fixture('user_font_host')],
                          env=env, stdin=sp.PIPE, stdout=sp.PIPE, bufsize=0)
        guests.append(client)
        require(receive(client, 1) == b'R', 'guest failed before font request')
        if not bench:
            identify(client)
        return client

    def identify(client):
        client.host_pid, = processes('user_font_host.exe') - {c.host_pid for c in guests[:-1]}
        client.host_fd = os.pidfd_open(client.host_pid)
        require(client.host_pid in children(server.pid), 'guest not owned by runtime')

    with runtime(instance, root=ROOT, env=env, ntemu=binary) as server:
        try:
            helpers = benchmark(hosts, start, identify) if bench else regression(hosts, start)
        finally:
            for client in guests:
                if client.poll() is None:
                    client.kill()
                client.wait(timeout=5)
                client.stdin.close()
                client.stdout.close()
                if hasattr(client, 'host_fd'):
                    os.close(client.host_fd)
    for pid in helpers:
        until(lambda: not Path(f'/proc/{pid}').exists(), f'host {pid} still present')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bench', metavar='NTEMU', help='measure four sequential guests instead')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='ntemu-font-', dir='/tmp') as tmp:
        run(args.bench or NTEMU, tmp, args.bench is not None)
    if not args.bench:
        print('shared font host: ok')
