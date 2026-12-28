#!/bin/sh
set -eu
make -j4 build/ntemu build/tests/autoproxy.exe
mkdir -p build/tests
base=build/tests/scm_lifecycle
# A collision alone cannot prevent startup once each endpoint has its own host.
# Keep the split probes SCM-only so only epm_resolve can restart the mapper.
sed -e 's/EPMAPPER/NTEMU-WINHTTP/g' \
    -e 's/    endpoint();/    if (role[0] == '\''s'\'' ) endpoint();/' \
    -e 's/: "single"/: arg[-1] == '\''S'\'' ? "probe" : "single"/' \
    tests/guest/scm_observe.c > "$base.c"
clang --target=x86_64-pc-windows-msvc -O1 -fno-builtin -Itests/guest -c "$base.c" -o "$base.obj"
lld-link /nologo /subsystem:console /entry:mainCRTStartup /nodefaultlib \
    /usr/lib/wine/x86_64-windows/libkernel32.a /usr/lib/wine/x86_64-windows/librpcrt4.a \
    "$base.obj" /out:"$base.exe"

tmp=$(mktemp -d /tmp/ntemu-life.XXXXXXXX)
trap 'rm -rf "$tmp"' EXIT
# Record the resolver's NT PID on stderr without changing its stdout contract.
clang --target=x86_64-pc-windows-msvc -O1 -fno-builtin -c tests/guest/epm_resolve.c -o "$tmp/epm.obj"
clang --target=x86_64-pc-windows-msvc -O1 -fno-builtin -Itests/guest -x c -c - -o "$tmp/entry.obj" <<'C'
#include "win.h"
__declspec(dllimport) DWORD __stdcall GetCurrentProcessId(void);
void mainCRTStartup(void);
void entry(void) {
    DWORD pid = GetCurrentProcessId(), written;
    WriteFile(GetStdHandle((DWORD)-12), &pid, sizeof(pid), &written, 0);
    mainCRTStartup();
}
C
wine=/usr/lib/wine/x86_64-windows
lld-link /nologo /subsystem:console /entry:entry /nodefaultlib \
    "$wine/libkernel32.a" "$wine/librpcrt4.a" "$wine/libadvapi32.a" \
    "$tmp/entry.obj" "$tmp/epm.obj" /out:"$tmp/epm_resolve.exe"
# Hold only the test instance's LocalService before it publishes its ports.
cc -shared -fPIC -x c -o "$tmp/gate.so" - <<'C'
#include <signal.h>
#include <string.h>
__attribute__((constructor)) static void gate(int argc, char** argv, char** env) {
    if (argc > 2 && !strcmp(argv[1], "--system-process") && !strcmp(argv[2], "LocalService"))
        raise(SIGSTOP);
}
C
python3 -u - "$tmp" "$base.exe" <<'PY'
import os, re, signal, subprocess, sys, time
import http.server, shutil, threading
from pathlib import Path

tmp, guest = sys.argv[1:]
root = Path(os.getenv('NTEMU_ROOT') or 'rootfs').resolve()
binary = './build/ntemu'
private = Path(tmp) / 'ntemu'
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
            if not (p / 'exe').samefile(binary) and not (p / 'exe').samefile(private):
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


def demanded(keys, service_pid, epm=None):
    system = [key for key in keys if key[0] == 'System']
    check(len(system) == 1 and ('LocalService', service_pid) in keys and
          (not epm or any(k == 'NetworkService' for k, _ in keys)) and
          len({k for k, _ in keys}) == len({pid for _, pid in keys}) == len(keys),
          f'service_pid={service_pid} EPM={epm} hosts={keys}')
    return system[0]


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


def launch(role='1', sock=a, stderr=None, *, url=None, executable=binary, gate=False):
    env = dict(os.environ, NTEMU_SERVER=sock)
    if gate:
        env['LD_PRELOAD'] = tmp + '/gate.so'
    if url:
        args = ['build/tests/autoproxy.exe', url]
    else:
        args = [guest, '-' + role] if role else [tmp + '/epm_resolve.exe']
    log = Path(tmp) / str(len(children))
    with log.open('wb') as out:
        p = subprocess.Popen([executable, '--root', str(root), '--log', '0', *args], stdout=out, stderr=stderr,
                             env=env)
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
    epm = re.search(r' epm:(ncalrpc:\[NTSVCS\])', output)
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
    # The server execs /proc/self/exe for every host. Deny exec on just its
    # disposable copy, never on the client binary or anything in the root.
    shutil.copy(binary, private)
    anchor = launch('P', executable=str(private))
    until(lambda: 'holding peer' in anchor[1].read_text(), 'private server')
    server = one('server')
    private.chmod(0o600)
    try:
        error = finish(launch('C'))
        check(not hosts(), 'failed host still running')
    finally:
        private.chmod(0o700)
    new = observe()
    check(server == one('server'), 'server restarted')
    finish(anchor)
    return f'host exec denied; {error}; recovered service_pid={new}'


def stalled():
    first = launch('S', gate=True)
    until(lambda: any(k == 'LocalService' for k, _ in hosts()), 'LocalService exec')
    local, = [key for key in hosts() if key[0] == 'LocalService']
    pid = one(local)
    try:
        until(lambda: '\nState:\tT' in Path(f'/proc/{pid}/status').read_text(), 'LocalService gate')
        second = launch('S')
        probe = launch(None, stderr=subprocess.DEVNULL)
        probe[0].wait(timeout=4)
        check(finish(probe) == 'ncalrpc:[NTSVCS] scm ok', 'independent SCM request failed')
        check(all(p.poll() is None for p, _ in (first, second)), 'premature activation reply')
    finally:
        os.kill(pid, signal.SIGCONT)
    for job in (first, second):
        output = finish(job)
        check(f'service_pid={local[1]}' in output.split(), output)
    return f'SCM responsive during cold start; shared service_pid={local[1]}'


def runtime():
    first, epm = observation()
    before = hosts()
    scm = demanded(before, first, epm)
    job = holding()
    server = one('server')
    kill(scm)
    output = finish(job)
    new, epm = observation()
    after = hosts()
    replacement = demanded(after, new, epm)
    local = ('LocalService', first)
    old = re.search(r'old=err:([1-9]\d*).*service_pid=([1-9]\d*)', output)
    check(old and old[2] == first == new and replacement != scm and
          before[local] == after[local] and server == one('server'), f'{output}; hosts={before}->{after}')
    return f'old=err:{old[1]} System={scm[1]}->{replacement[1]} service_pid={new}'


def split():
    guests = set()

    def scm_query():
        output = finish(launch('S'))
        match = re.search(r' pid=(\d+) scm=ok service=ok .*full=ok .*service_pid=(\d+)', output)
        check(match and ' epm:' not in output, output)
        guests.add(match[1])
        return match[2]

    first = scm_query()
    initial = hosts()
    system = demanded(initial, first)

    def resolve():
        pidfile = Path(tmp) / 'resolver.pid'
        with pidfile.open('wb') as err:
            job = launch(None, stderr=err)
        until(lambda: any(k == 'NetworkService' for k, _ in hosts()) or job[0].poll() is not None,
              'NetworkService startup')
        output = finish(job)
        live = hosts()
        network = [key for key in live if key[0] == 'NetworkService']
        check(output == 'ncalrpc:[NTSVCS] scm ok' and len(network) == 1 and
              live.get(system) == initial[system], f'hosts={live} guest={output}')
        data = pidfile.read_bytes()
        check(len(data) == 4, f'resolver stderr={data!r}')
        guests.add(str(int.from_bytes(data, 'little')))
        return network[0]

    old = resolve()
    held = holding()
    kill(old)
    output = finish(held)
    guests.add(re.search(r' pid=(\d+)', output)[1])
    check(' old=ok ' in output and f'service_pid={first}' in output.split() and
          f'retry_pid={first}' in output.split(), output)
    check(scm_query() == first and hosts().get(system) == initial[system], f'SCM changed: {hosts()}')
    check(not any(k == 'NetworkService' for k, _ in hosts()), 'mapper restarted before lookup')
    new = resolve()
    pids = {system[1], first, old[1], new[1]}
    check(len(pids) == 4 and pids.isdisjoint(guests), f'hosts={initial} EPM={old}->{new} guests={guests}')
    return f'System={system[1]} service_pid={first} old=ok NetworkService={old[1]}->{new[1]}'


class Skip(Exception):
    pass


class Pac(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        script = b'function FindProxyForURL(url, host) { return "DIRECT"; }'
        self.send_response(200)
        self.send_header('Content-Type', 'application/x-ns-proxy-autoconfig')
        self.send_header('Content-Length', str(len(script)))
        self.end_headers()
        self.wfile.write(script)

    def log_message(self, *args):
        pass


def wsplit():
    with http.server.ThreadingHTTPServer(('127.0.0.1', 0), Pac) as server:
        threading.Thread(target=server.serve_forever, args=(.05,), daemon=True).start()
        try:
            p, log = launch(url=f'http://127.0.0.1:{server.server_port}/proxy.pac')
            rc = p.wait(timeout=15)
            output = log.read_text().strip()
            local = [key for key in hosts() if key[0] == 'LocalService']
            if not local:
                if rc == 1 and re.fullmatch(r'error [0-9a-f]{8}', output):
                    raise Skip(output)
                check(rc == 0 and output == 'DIRECT\nDIRECT', f'exit={rc} {output}')
                raise Skip('autoproxy returned DIRECT twice; no LocalService host observed')
            check(len(local) == 1, f'LocalService hosts={local}')
            first, binding = observation()
            before = hosts()
            system = demanded(set(before), first, binding)
            check(local[0][1] == first, f'PAC host={local} service_pid={first}')
            network, = [key for key in before if key[0] == 'NetworkService']
            held = holding()
            kill(local[0])
            result = finish(held)
            check(' old=ok ' in result and f'service_pid={first}' in result.split() and
                  ' retry_state=1 retry_pid=0 retry_exit=1067 ' in result, result)
            after = hosts()
            check(all(after.get(key) == before[key] for key in (system, network)) and
                  not any(k == 'LocalService' for k, _ in after), f'hosts={before}->{after}')
            new, binding = observation()
            restarted = hosts()
            check(demanded(restarted, new, binding) == system and new != first and
                  all(restarted.get(key) == before[key] for key in (system, network)),
                  f'hosts={before}->{restarted}')
            return f'LocalService={first}->{new} System={system[1]} old=ok NetworkService={network[1]}'
        finally:
            server.shutdown()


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


def registry_owner():
    lock = root / '.ntemu/registry/owner.lock'
    rows = subprocess.check_output(['lslocks', '-n', '-u', '-o', 'PID,COMMAND,PATH'],
                                   stderr=subprocess.DEVNULL, text=True, timeout=3)
    for row in rows.splitlines():
        if row.endswith(' ' + str(lock)):
            return int(row.split()[0])
    return None


def check_owner():
    # Servers detach from the launching guest; identify ours by private socket.
    for attempt in range(2):
        pid = registry_owner()
        if pid is None:
            return None
        try:
            args = Path(f'/proc/{pid}/cmdline').read_bytes().rstrip(b'\0')
        except ProcessLookupError:
            args = b''
        except FileNotFoundError:
            args = b''
        if not args:
            continue
        cmd = os.fsdecode(args.replace(b'\0', b' '))
        print(f'registry owner pid={pid}: {cmd}')
        if pid in ids('server') + ids('server', b):
            return pid
        if registry_owner() == pid:
            raise Skip(f'registry owner held by {cmd}')
    raise RuntimeError('registry owner changed twice during probe')


def peer():
    check_owner()
    finish(launch())
    owner = one('server')
    check(check_owner() == owner, f'server A pid={owner} does not own registry')
    job = holding(b)
    other = one('server', b)
    time.sleep(.6)
    check(owner == one('server') and other == one('server', b), 'server changed')
    check(job[0].poll() is None, 'peer exited early')
    finish(job)
    return f'owner={owner} peer={other} alive past idle grace'


initial = counts()
for case in (concurrent, trigger, startup, stalled, runtime, split, wsplit, idle, death, peer, settle):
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
