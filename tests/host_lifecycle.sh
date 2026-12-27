#!/bin/sh
set -eu
make -j4 build/ntemu
mkdir -p build/tests
base=build/tests/scm_lifecycle
# Bootstrap the collision via another LocalSystem endpoint, not the separately
# hosted EPMAPPER. Only change the collision probe in this private build.
sed 's/EPMAPPER/NTEMU-WINHTTP/g' tests/guest/scm_observe.c > "$base.c"
clang --target=x86_64-pc-windows-msvc -O1 -fno-builtin -Itests/guest -c "$base.c" -o "$base.obj"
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
            elif args[1:2] == [b'--system-process']:
                identity = os.fsdecode(args[2]).removeprefix('services:')
                kind, path = (identity, args[3].decode()), args[5]
            elif b'--root' in args:
                path = args[args.index(b'--root') + 1]
            if args[0] and (p / 'cwd' / os.fsdecode(path)).resolve() == root:
                result[int(p.name)] = (kind, os.fsdecode(sock))
        except (OSError, IndexError):
            continue
    return result


def hosts():
    result = {}
    for pid, (key, sock) in processes().items():
        if sock == a and isinstance(key, tuple):
            check(key not in result, f'duplicate host {key}')
            result[key] = pid
    return result


def demanded(keys, scm_pid, epm):
    # A failed lookup can stop before bootstrap or after starting a host.
    scm = [key for key in keys if key[1] == scm_pid]
    check(len(scm) == 1, f'hosts={keys} service_pid={scm_pid}')
    roles = {'SCM'}
    if len(keys) > 1 or not epm.startswith('err:'):
        roles.add('EPM')
    check(len(keys) == len({identity for identity, _ in keys}) == len(roles),
          f'demanded={roles} hosts={keys}')
    return scm[0]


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


def observation(job=None):
    output = finish(job or launch())
    match = re.search(r'scm=ok service=ok .*full=ok .*service_pid=([1-9]\d*)', output)
    check(match, output or 'empty observation')
    epm = re.search(r' epm:(err:\d+|ncacn_np:\S+)', output)
    check(epm, output)
    return match[1], epm[1]


def observe():
    return observation()[0]


def concurrent():
    # Popen is the equivalent of three shell background launches; no serial waits.
    jobs = [launch() for _ in range(3)]
    seen = set()
    def done():
        seen.update(hosts())
        return all(p.poll() is not None for p, _ in jobs)
    until(done, 'cold start')
    results = [observation(job) for job in jobs]
    pids = [pid for pid, _ in results]
    current = set(hosts())
    seen.update(current)
    check(len(set(pids)) == 1 and current == seen, f'hosts={seen} service_pid={pids}')
    for pid, epm in results:
        demanded(seen, pid, epm)
    return f'hosts={sorted(seen)} clients=3 service_pid={pids[0]}'


def trigger():
    first, epm = observation()
    before = hosts()
    demanded(set(before), first, epm)
    second = observe()
    check(first == second and before == hosts(), f'restarted {first}->{second}')
    return 'service_pid=' + first


def startup():
    error = finish(launch('C'))
    server = one('server')
    check(not hosts(), 'failed listener still running')
    new = observe()
    check(server == one('server'), 'server restarted')
    return f'NTSVCS occupied; {error}; recovered service_pid={new}'


def runtime():
    first, epm = observation()
    scm = demanded(set(hosts()), first, epm)
    job = holding()
    server = one('server')
    kill(scm)
    output = finish(job)
    new = observe()
    old = re.search(r'old=err:([1-9]\d*).*service_pid=([1-9]\d*)', output)
    check(old and old[2] == first != new and server == one('server'), f'{output}; next={new}')
    return f'old=err:{old[1]} service_pid={old[2]}->{new}'


class Skip(Exception):
    pass


def split():
    first, binding = observation()
    before = hosts()
    scm = demanded(set(before), first, binding)
    if len(before) == 1:
        raise Skip(f'epm:{binding}; no non-SCM host observed after lookup')
    epm, = set(before) - {scm}
    # -H retries the retained SCM handle, then performs a fresh EPM lookup.
    job = holding()
    kill(epm)
    output = finish(job)
    check(' old=ok ' in output and f' service_pid={first} ' in output and
          ' epm:ncacn_np:' in output, output)
    after = hosts()
    demanded(set(after), first, binding)
    replacement, = set(after) - {scm}
    check(after[scm] == before[scm] and replacement[0] == epm[0] and replacement != epm,
          f'hosts={before}->{after}')
    return f'service_pid={first} EPM={epm[1]}->{replacement[1]}'


def idle():
    observe()
    time.sleep(.275)
    return 'reconnected service_pid=' + observe()


def death():
    first, epm = observation()
    running = hosts()
    demanded(set(running), first, epm)
    server = kill('server')
    detail = settle()
    return f'server={server} hosts={sorted(running)} gone; {detail}'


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
for case in (concurrent, trigger, startup, runtime, split, idle, death, peer, settle):
    name = 'no-leftovers' if case == settle else case.__name__
    try:
        check(initial == (0, 0), f'root already active: {initial}')
        if case not in (concurrent, settle):
            settle()
        print(f'case {name}: pass {case()}')
    except Skip as e:
        print(f'case {name}: skip {e}')
    except Exception as e:
        failed = True
        print(f'case {name}: fail', ' '.join(str(e).split()))
        for p, _ in children:
            if p.poll() is None:
                p.kill()
                p.wait(timeout=2)
sys.exit(int(failed))
PY
