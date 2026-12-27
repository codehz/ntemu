#!/bin/sh
set -eu
make -j4 build/ntemu
mkdir -p build/tests
base=build/tests/scm_lifecycle
clang --target=x86_64-pc-windows-msvc -O1 -fno-builtin -c tests/guest/scm_observe.c -o "$base.obj"
lld-link /nologo /subsystem:console /entry:mainCRTStartup /nodefaultlib \
    /usr/lib/wine/x86_64-windows/libkernel32.a /usr/lib/wine/x86_64-windows/librpcrt4.a \
    "$base.obj" /out:"$base.exe"

tmp=$(mktemp -d /tmp/ntemu-life.XXXXXXXX)
trap 'rm -rf "$tmp"' EXIT
python3 -u - "$tmp" "$base.exe" <<'PY'
import os, re, signal, subprocess, sys, time
from pathlib import Path

tmp, guest = sys.argv[1:]
root = Path(os.getenv('NTEMU_ROOT') or 'rootfs').resolve()
binary = './build/ntemu'
a, b = (tmp + '/' + x + '.sock' for x in 'ab')
children = []
failed = False


def check(condition, detail):
    if not condition:
        raise RuntimeError(detail)


def processes():
    # Count the entire root, but target only processes with our private socket.
    result = {}
    for p in Path('/proc').glob('[0-9]*'):
        try:
            if not (p / 'exe').samefile(binary):
                continue
            args = (p / 'cmdline').read_bytes().rstrip(b'\0').split(b'\0')
            env = dict(x.split(b'=', 1) for x in (p / 'environ').read_bytes().split(b'\0') if b'=' in x)
            kind = 'guest'
            path = env.get(b'NTEMU_ROOT') or b'rootfs'
            sock = env.get(b'NTEMU_SERVER', b'')
            if args[1:2] == [b'--server']:
                kind, sock, path = 'server', args[2], args[3]
            elif args[1:3] == [b'--system-process', b'services']:
                kind, path = 'host', args[5]
            elif b'--root' in args:
                path = args[args.index(b'--root') + 1]
            if args[0] and (p / 'cwd' / os.fsdecode(path)).resolve() == root:
                result[int(p.name)] = (kind, os.fsdecode(sock))
        except (OSError, IndexError):
            continue
    return result


def ids(kind, sock=a):
    return [pid for pid, item in processes().items() if item == (kind, sock)]


def one(kind, sock=a):
    found = ids(kind, sock)
    check(len(found) == 1, f'{kind} pids={found}')
    return found[0]


def kill(kind):
    pid = one(kind)
    with os.fdopen(os.pidfd_open(pid), 'rb', buffering=0) as fd:
        check(one(kind) == pid, 'target changed')
        signal.pidfd_send_signal(fd.fileno(), signal.SIGKILL)
    return pid


def counts():
    listeners = {f[7] for row in Path('/proc/net/unix').read_text().splitlines()
                 if len(f := row.split(None, 7)) == 8 and f[3] == '00010000'}
    return len(processes()), len({a, b} & listeners)


def settle():
    start = time.monotonic()
    previous = None
    for step in range(31):
        time.sleep(max(0, start + step / 10 - time.monotonic()))
        current = counts()
        if step >= 2 and previous == current == (0, 0):
            return f'procs:start=0 procs:end=0 listeners=0 settled={step*100}ms'
        previous = current
    raise RuntimeError(f'procs:start=0 procs:end={current[0]} listeners={current[1]} settle timeout')


def launch(role='1', sock=a):
    log = Path(tmp) / str(len(children))
    with log.open('wb') as out:
        p = subprocess.Popen([binary, '--root', str(root), '--log', '0', guest, '-' + role], stdout=out,
                             env=dict(os.environ, NTEMU_SERVER=sock))
    children.append((p, log))
    return p, log


def until(predicate, detail):
    deadline = time.monotonic() + 15
    while not predicate():
        check(time.monotonic() < deadline, 'timeout: ' + detail)
        time.sleep(.005)


def holding(sock=a):
    p, log = launch('P' if sock == b else 'H', sock)
    until(lambda: p.poll() is not None or 'holding ' in log.read_text(), 'guest readiness')
    check(p.poll() is None, log.read_text() or 'early exit')
    return p, log


def finish(job):
    p, log = job
    rc = p.wait(timeout=15)
    output = log.read_text().strip()
    check(not rc, f'exit={rc} {output}')
    return output


def observe(job=None):
    output = finish(job or launch())
    match = re.search(r'scm=ok service=ok .*full=ok .*service_pid=([1-9]\d*)', output)
    check(match, output or 'empty observation')
    return match[1]


def concurrent():
    # Popen is the equivalent of three shell background launches; no serial waits.
    jobs = [launch() for _ in range(3)]
    seen = set()
    def done():
        seen.update(ids('host'))
        return all(p.poll() is not None for p, _ in jobs)
    until(done, 'cold start')
    pids = [observe(job) for job in jobs]
    check(len(seen) == len(set(pids)) == 1, f'hosts={seen} service_pid={pids}')
    return f'hosts=1 clients=3 service_pid={pids[0]}'


def trigger():
    first = observe()
    host = one('host')
    second = observe()
    check(first == second and host == one('host'), f'restarted {first}->{second}')
    return 'service_pid=' + first


def startup():
    error = finish(launch('C'))
    server = one('server')
    check(not ids('host'), 'failed listener still running')
    new = observe()
    check(server == one('server'), 'server restarted')
    return f'NTSVCS occupied; {error}; recovered service_pid={new}'


def runtime():
    job = holding()
    server = one('server')
    kill('host')
    output = finish(job)
    new = observe()
    old = re.search(r'old=err:([1-9]\d*).*service_pid=([1-9]\d*)', output)
    check(old and old[2] != new and server == one('server'), f'{output}; next={new}')
    return f'old=err:{old[1]} service_pid={old[2]}->{new}'


def idle():
    observe()
    time.sleep(.275)
    return 'reconnected service_pid=' + observe()


def death():
    finish(launch())
    host = one('host')
    server = kill('server')
    detail = settle()
    return f'server={server} host={host} gone; {detail}'


def peer():
    finish(launch())
    owner = one('server')
    job = holding(b)
    other = one('server', b)
    time.sleep(.6)
    check(owner == one('server') and other == one('server', b), 'server changed')
    check(job[0].poll() is None, 'peer exited early')
    finish(job)
    return f'owner={owner} peer={other} alive past idle grace'


initial = counts()
for case in (concurrent, trigger, startup, runtime, idle, death, peer, settle):
    name = 'no-leftovers' if case == settle else case.__name__
    try:
        check(initial == (0, 0), f'root already active: {initial}')
        if case not in (concurrent, settle):
            settle()
        print(f'case {name}: pass {case()}')
    except Exception as e:
        failed = True
        print(f'case {name}: fail', ' '.join(str(e).split()))
        for p, _ in children:
            if p.poll() is None:
                p.kill()
                p.wait(timeout=2)
sys.exit(int(failed))
PY
