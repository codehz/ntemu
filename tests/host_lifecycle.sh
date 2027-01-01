#!/bin/sh
set -eu
b=${NTEMU_BUILD_DIR:-build}
b=$(realpath -m -- "$b") || exit 1
dir=$b/tests
support=$dir/lifecycle
for artifact in "$b/ntemu" "$dir/scm_lifecycle.exe" "$dir/autoproxy.exe" \
                "$support/gate.exe" "$support/epm_resolve.exe"; do
    [ -f "$artifact" ] || { echo "missing artifact: $artifact" >&2; exit 1; }
done

tmp=$(mktemp -d "${TMPDIR:-/tmp}/ntemu-life.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
python3 -u - "$tmp" "$b/ntemu" "$dir/scm_lifecycle.exe" "$dir/autoproxy.exe" "$support" <<'PY'
import os, re, signal, subprocess, sys, time
import http.server, select, shutil, threading
from contextlib import contextmanager, ExitStack
from pathlib import Path

tmp, binary, guest, autoproxy, support = sys.argv[1:]
root = Path(tmp) / 'template'
subprocess.run(['cp', '-a', '--reflink=auto', Path(os.getenv('NTEMU_ROOT') or 'rootfs').resolve(), root], check=True)
for image in (guest, autoproxy, support + '/epm_resolve.exe', support + '/gate.exe'):
    shutil.copy(image, root)
instance = Path(tmp) / 'instance'
drive = instance / 'rootfs'
a, b = (tmp + '/' + x + '.sock' for x in 'ab')
children = []
failed = False


def check(condition, detail):
    if not condition:
        raise RuntimeError(detail)


def processes():
    # Include both servers and their helpers, never unrelated instances.
    result = {}
    for p in Path('/proc').glob('[0-9]*'):
        try:
            if not (p / 'exe').samefile(binary):
                continue
            args = (p / 'cmdline').read_bytes().rstrip(b'\0').split(b'\0')
            env = dict(x.split(b'=', 1) for x in (p / 'environ').read_bytes().split(b'\0') if b'=' in x)
            kind = 'guest'
            if env.get(b'NTEMU_INSTANCE') != os.fsencode(instance):
                continue
            sock = env.get(b'NTEMU_SERVER', b'')
            if args[1:2] == [b'--server']:
                kind, sock = 'server', args[2]
            elif args[1:2] == [b'--child']:
                kind = ('PE', args[2].decode())
            if args[0]:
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


def states(output):
    result = {name: (int(state), pid, int(error)) for name, state, pid, error in
              re.findall(r' (rpcss|mapper|dcom|nsi|dns|winhttp)=(\d+):(\d+):(\d+)', output)}
    check('scm=ok' in output and len(result) == 6, output)
    return result


def running(snapshot):
    check(snapshot['rpcss'] == snapshot['mapper'], snapshot)
    for state, pid, error in snapshot.values():
        check(state == 4 and pid != '0' and error == 0, snapshot)
    return {name: ('PE', pid) for name, (_, pid, _) in snapshot.items() if name != 'mapper'}


def demanded(keys, service_pid, group):
    children = {('PE', service_pid), *group.values()}
    check(children <= set(keys), f'service_pid={service_pid} workers={group} hosts={keys}')


def ids(kind, sock=a):
    return [pid for pid, item in processes().items() if item == (kind, sock)]


def one(kind, sock=a):
    found = ids(kind, sock)
    check(len(found) == 1, f'{kind} pids={found}')
    return found[0]


@contextmanager
def pin(kind):
    pid = one(kind)
    fd = os.pidfd_open(pid)
    try:
        check(one(kind) == pid, 'target changed')
        if isinstance(kind, tuple):
            server = one('server')
            direct = Path(f'/proc/{server}/task/{server}/children').read_text().split()
            check(str(pid) in direct, f'{kind} host={pid} not owned by server={server}')
        yield fd
    finally:
        os.close(fd)


def exited(fd):
    check(select.select([fd], [], [], 5)[0], 'pinned process failed to exit')


def kill(kind):
    pid = one(kind)
    with pin(kind) as fd:
        signal.pidfd_send_signal(fd, signal.SIGKILL)
        exited(fd)
    return pid


def listeners():
    return {f[7] for row in Path('/proc/net/unix').read_text().splitlines()
            if len(f := row.split(None, 7)) == 8 and f[3] == '00010000'}


def counts():
    return len(processes()), len({a, b} & listeners())


def settle():
    start = time.monotonic()
    previous = None
    # Server shutdown includes idle grace, a 2s service deadline and two
    # 500ms host deadlines. Require two consecutive empty samples after it.
    for step in range(41):
        time.sleep(max(0, start + step / 10 - time.monotonic()))
        current = counts()
        if step >= 2 and previous == current == (0, 0):
            return f'procs:start=0 procs:end=0 listeners=0 settled={step*100}ms'
        previous = current
    raise RuntimeError(f'procs:start=0 procs:end={current[0]} listeners={current[1]} settle timeout')


def environment(sock):
    return dict(os.environ, NTEMU_ROOT=str(root), NTEMU_SERVER=sock, NTEMU_INSTANCE=str(instance))


def launch(role='1', sock=a, stderr=None, *, url=None, gate=None):
    env = environment(sock)
    if url:
        args = [r'C:\autoproxy.exe', url]
    elif gate:
        args = [r'C:\gate.exe', '-' + gate]
    else:
        args = [r'C:\scm_lifecycle.exe', '-' + role] if role else [r'C:\epm_resolve.exe']
    log = Path(tmp) / str(len(children))
    with log.open('wb') as out:
        p = subprocess.Popen([binary, '--root', str(root), '--log', '0', *args], stdout=out, stderr=stderr,
                             env=env)
    children.append((p, log))
    return p, log


def until(predicate, detail):
    deadline = time.monotonic() + 15
    while not predicate():
        check(time.monotonic() < deadline, 'timeout: ' + detail)
        time.sleep(.005)


def holding(sock=a):
    if sock == a:
        (drive / 'retry.handle').unlink(missing_ok=True)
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
    # pcbBytesNeeded is defined for the short buffer, not a successful call.
    match = re.search(r'scm=ok service=ok .*short=err:122 needed=36 full=ok needed=(?:\d+|unchanged) '
                      r'type=(?:16|32) state=4 service_pid=([1-9]\d*)', output)
    check(match, output or 'empty observation')
    check('epm:ncalrpc:[NTSVCS]' in output.split(), output)
    group = running(states(output))
    check(group.pop('winhttp') == ('PE', match[1]), output)
    return match[1], group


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
    check(len(set(pids)) == 1 and all(group == results[0][1] for _, group in results),
          f'hosts={seen} clients={results}')
    for pid, epm in results:
        demanded(current, pid, epm)
    return f'hosts={sorted(seen)} clients=3 service_pid={pids[0]}'


def trigger():
    first, epm = observation()
    before = hosts()
    demanded(set(before), first, epm)
    second, again = observation()
    after = hosts()
    # Unrelated auto-start services may appear while the probes run.
    check(first == second and epm == again and
          all(before[key] == after.get(key) for key in (('PE', first), *epm.values())),
          f'restarted {first}->{second} workers={epm}->{again} hosts={before}->{after}')
    return 'service_pid=' + first


@contextmanager
def session():
    # Keep a non-SCM client connected until every assertion on this generation
    # has completed. An explicit private server gives us its own host trace.
    trace = Path(tmp) / 'server.log'
    release = drive / 'release.anchor'
    release.unlink(missing_ok=True)
    with trace.open('wb') as log:
        server = subprocess.Popen([binary, '--server', a], stderr=log,
                                  env=dict(environment(a), NTEMU_LOG='3'))
    anchor = None
    try:
        until(lambda: server.poll() is not None or a in listeners(), 'server socket')
        check(server.poll() is None, 'server failed to start')
        anchor = launch('A')
        until(lambda: anchor[0].poll() is not None or 'holding anchor' in anchor[1].read_text(), 'anchor')
        check(anchor[0].poll() is None and one('server') == server.pid, 'lost private server')
        resolve()
        match = re.search(rb'kind=services\.exe generation=\d+ pid=(\d+)', trace.read_bytes())
        check(match, 'no services.exe reservation')
        manager = ('PE', match[1].decode())
        with pin(manager) as fd:
            yield manager, fd
        check(server.poll() is None and anchor[0].poll() is None, 'generation ended early')
        release.touch()
        finish(anchor)
        check(server.wait(timeout=10) == 0, 'server shutdown failed')
    finally:
        if anchor and anchor[0].poll() is None:
            anchor[0].kill()
            anchor[0].wait(timeout=2)
        if server.poll() is None:
            server.kill()
            server.wait(timeout=5)
    settle()


def resolve():
    pidfile = Path(tmp) / 'resolver.pid'
    with pidfile.open('wb') as err:
        job = launch(None, stderr=err)
    output = finish(job)
    check(output == 'ncalrpc:[NTSVCS] scm ok', output)
    data = pidfile.read_bytes()
    check(len(data) == 4, f'resolver stderr={data!r}')
    return str(int.from_bytes(data, 'little'))


def gate(mode):
    return finish(launch(gate=mode))


def gated_start(missing):
    with session() as (manager, fd):
        image = drive / 'gate-service.exe'
        marker = drive / 'gate.pid'
        release = drive / 'gate.release'
        stop = drive / 'gate.stop'
        for path in (marker, release, stop, image):
            path.unlink(missing_ok=True)
        if not missing:
            shutil.copy(support + '/gate.exe', image)
        created = gate('C')
        check(created.startswith('state=1 pid=0 '), created)
        if missing:
            # The registered ImagePath is absent, not a disabled service or an
            # artificial failure of the server's own launch machinery.
            failure = gate('S')
            check(failure.startswith('start=2 state=1 pid=0 '), failure)
            check(not marker.exists(), 'missing service image executed')
            shutil.copy(support + '/gate.exe', image)
            release.touch()
        first = launch(gate='S')
        until(lambda: marker.exists() and marker.stat().st_size == 4, 'service dispatcher')
        pid = str(int.from_bytes(marker.read_bytes(), 'little'))
        with pin(('PE', pid)) as service:
            try:
                if not missing:
                    # StartService may return as soon as the dispatcher connects.
                    # START_PENDING, not a blocked caller, proves it is stalled.
                    pending = gate('Q')
                    check(re.fullmatch(rf'state=2 pid=(?:0|{pid}) exit=0', pending), pending)
                    second = launch(gate='S')
                    resolve()
                    result = finish(second)
                    check(result == 'start=1056 ' + pending, result)
                    check(gate('Q') == pending, 'premature RUNNING transition')
                release.touch()
                result = finish(first)
                check(result.startswith('start=0 '), result)
                until(lambda: gate('Q') == f'state=4 pid={pid} exit=0', 'gate RUNNING')
                check(not select.select([fd, service], [], [], 0)[0], 'manager or service replaced')
            finally:
                release.touch()
                stop.touch()
            exited(service)
        until(lambda: gate('Q') == 'state=1 pid=0 exit=0', 'gate STOPPED')
        gate('D')
        return f'{manager} service_pid={pid} ' + ('missing image recovered' if missing else 'pending -> running')


def startup():
    return gated_start(True)


def stalled():
    return gated_start(False)


def retry(job, first):
    (drive / 'retry.handle').touch()
    output = finish(job)
    check(f'service_pid={first}' in output.split() and ' state=4 ' in output, output)
    return output


def fresh():
    # Windows need not restart critical infrastructure in place. Only inspect
    # recovery after the damaged generation and its listener are gone.
    with session() as (manager, fd):
        first, group = observation()
        demanded(hosts(), first, group)
        check(not select.select([fd], [], [], 0)[0], 'fresh SCM exited')
        return f'fresh services.exe={manager[1]} RpcSs={group["rpcss"][1]} WinHTTP={first}'


def runtime():
    with session() as (manager, fd), ExitStack() as stack:
        first, group = observation()
        job = holding()
        workers = [stack.enter_context(pin(key)) for key in {('PE', first), *group.values()}]
        signal.pidfd_send_signal(fd, signal.SIGKILL)
        exited(fd)
        output = retry(job, first)
        # A dead SCM context is an invalid handle or an RPC transport/context failure.
        old = re.search(r' old=err:(6|1722|1726|1727|1775|1778|1917) ', output)
        check(old, output)
        for worker in workers:
            exited(worker)
    return f'services.exe={manager[1]} old=err:{old[1]} workers reclaimed; {fresh()}'


def crashed(names, before, *, recover=False):
    deadline = time.monotonic() + 6
    while True:
        output = finish(launch('Q'))
        status = states(output)
        for name in status.keys() - names:
            check(status[name] == before[name], output)
        if recover:
            # FailureActions restarts WinHTTP immediately. A stopped
            # transition need not be observable by a polling client.
            if all(status[n][0] == 4 and status[n][1] not in ('0', before[n][1]) and
                   status[n][2] == 0 for n in names):
                return output
        elif all(status[name] == (1, '0', 1067) for name in names):
            return output
        check(time.monotonic() < deadline, output)
        time.sleep(.025)


def split():
    with session() as (manager, fd):
        first, group = observation()
        before = states(finish(launch('Q')))
        check(running(before) == dict(group, winhttp=('PE', first)), before)
        initial = hosts()
        held = holding()
        kill(group['rpcss'])
        stopped = crashed({'rpcss', 'mapper'}, before)
        output = retry(held, first)
        check(' old=ok ' in output and f' retry_state=4 retry_pid={first} retry_exit=0 ' in output, output)
        resolver = resolve()
        clients = [resolver, re.search(r' pid=(\d+)', stopped)[1], re.search(r' pid=(\d+)', output)[1]]
        check(len(set(clients)) == len(clients) and set(clients).isdisjoint(pid for _, pid in initial), clients)
        # Verify through an independent SCM connection after the resolver
        # client exits, not just the held context from before the crash.
        final = states(finish(launch('Q')))
        after = hosts()
        for name in ('winhttp', 'dcom', 'nsi', 'dns'):
            key = ('PE', before[name][1])
            check(final[name] == before[name] and after.get(key) == initial[key], f'{name}: {before}->{final}')
        check(not select.select([fd], [], [], 0)[0], 'SCM terminated after RpcSs crash')
    return f'RpcSs/mapper stopped; services.exe={manager[1]} WinHTTP={first} old=ok; {fresh()}'


class Skip(Exception):
    pass


class Pac(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.downloads.add(self.path)
        script = b'function FindProxyForURL(url, host) { return "DIRECT"; }'
        self.send_response(200)
        self.send_header('Content-Type', 'application/x-ns-proxy-autoconfig')
        self.send_header('Content-Length', str(len(script)))
        self.end_headers()
        self.wfile.write(script)

    def log_message(self, *args):
        pass


def wsplit():
    with session() as (manager, fd), http.server.ThreadingHTTPServer(('127.0.0.1', 0), Pac) as server:
        server.downloads = set()
        threading.Thread(target=server.serve_forever, args=(.05,), daemon=True).start()
        try:
            def pac(path):
                result = finish(launch(url=f'http://127.0.0.1:{server.server_port}/{path}.pac'))
                check(result == 'DIRECT\nDIRECT' and f'/{path}.pac' in server.downloads,
                      f'PAC result={result} requests={server.downloads}')

            pac('before')
            # The PAC client can release its demand-start service on exit.
            # Hold a live service context across the fault, as in split().
            first, group = observation()
            local = ('PE', first)
            before = states(finish(launch('Q')))
            check(running(before) == dict(group, winhttp=local), before)
            initial = hosts()
            held = holding()
            kill(local)
            restarted = running(states(crashed({'winhttp'}, before, recover=True)))
            new = restarted['winhttp'][1]
            result = retry(held, first)
            check(' old=ok ' in result and f' retry_state=4 retry_pid={new} retry_exit=0 ' in result, result)
            after = hosts()
            check(restarted == dict(group, winhttp=('PE', new)) and local not in after and ('PE', new) in after and
                  not select.select([fd], [], [], 0)[0] and
                  # The manager is pinned above. Its leader may have exited,
                  # making /proc/<pid>/exe unavailable while RPC threads live.
                  all(after.get(key) == initial[key] for key in group.values()),
                  f'hosts={initial}->{after}')
            pac('after')
            return f'WinHTTP={first}->{new} services.exe={manager[1]} old=ok PAC recovered'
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
    lock = instance / 'registry/owner.lock'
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
for case in (concurrent, trigger, idle, death, peer, startup, stalled, runtime, split, wsplit, settle):
    name = 'no-leftovers' if case == settle else case.__name__
    try:
        check(initial == (0, 0), f'instance already active: {initial}')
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
