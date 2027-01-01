#!/bin/sh
set -eu
b=${NTEMU_BUILD_DIR:-build}
b=$(realpath -m -- "$b") || exit 1
dir=$b/tests
support=$dir/lifecycle
for artifact in "$b/ntemu" "$dir/scm_lifecycle.exe" "$dir/autoproxy.exe" \
                "$support/gate.so" "$support/epm_resolve.exe"; do
    [ -f "$artifact" ] || { echo "missing artifact: $artifact" >&2; exit 1; }
done

tmp=$(mktemp -d "${TMPDIR:-/tmp}/ntemu-life.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
python3 -u - "$tmp" "$b/ntemu" "$dir/scm_lifecycle.exe" "$dir/autoproxy.exe" "$support" <<'PY'
import os, re, signal, subprocess, sys, time
import http.server, shutil, threading
from pathlib import Path

tmp, binary, guest, autoproxy, support = sys.argv[1:]
root = Path(tmp) / 'template'
subprocess.run(['cp', '-a', '--reflink=auto', Path(os.getenv('NTEMU_ROOT') or 'rootfs').resolve(), root], check=True)
for image in (guest, autoproxy, support + '/epm_resolve.exe'):
    shutil.copy(image, root)
instance = Path(tmp) / 'instance'
private = Path(tmp) / 'ntemu'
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
            if not (p / 'exe').samefile(binary) and not (p / 'exe').samefile(private):
                continue
            args = (p / 'cmdline').read_bytes().rstrip(b'\0').split(b'\0')
            env = dict(x.split(b'=', 1) for x in (p / 'environ').read_bytes().split(b'\0') if b'=' in x)
            kind = 'guest'
            if env.get(b'NTEMU_INSTANCE') != os.fsencode(instance):
                continue
            sock = env.get(b'NTEMU_SERVER', b'')
            if args[1:2] == [b'--server']:
                kind, sock = 'server', args[2]
            elif args[1:2] == [b'--system-process']:
                identity = os.fsdecode(args[2]).removeprefix('services:')
                kind = (identity, args[3].decode())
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
            check(key[0] != 'NetworkService', f'unexpected system-process mapper: {key}')
            check(key not in result, f'duplicate host {key}')
            result[key] = pid
    return result


def workers(output, *, crashed=False, dns=False):
    states = {name: (state, pid, error) for name, state, pid, error in
              re.findall(r' (rpcss|mapper|dcom|nsi|dns)=(\d+):(\d+):(\d+)', output)}
    check(len(states) == 5 and states['rpcss'] == states['mapper'], output)
    if crashed:
        check(states['rpcss'] == ('1', '0', '1067'), output)
        check(states['dcom'] == ('1', '0', '1067'), output)
    result = {}
    for name, (state, pid, error) in states.items():
        if name == 'mapper' or (crashed and name in ('rpcss', 'dcom')):
            continue
        if not dns and name in ('nsi', 'dns') and state == '1' and pid == '0':
            continue
        check(state == '4' and pid != '0' and error == '0', output)
        result[name] = ('PE', pid)
    return result


def demanded(keys, service_pid, group):
    system = [key for key in keys if key[0] == 'System']
    children = {('PE', service_pid), *group.values()}
    # services.exe is itself a PE child. Only the built-in SCM has a System host.
    check(len(system) == int(builtin) and len(children) == 1 + len(group) and children <= set(keys) and
          sum(k == 'csr' for k, _ in keys) == 2 and
          len({pid for _, pid in keys}) == len(keys),
          f'service_pid={service_pid} workers={group} hosts={keys}')
    if builtin:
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
    # Server shutdown includes idle grace, a 2s service deadline and two
    # 500ms host deadlines. Require two consecutive empty samples after it.
    for step in range(41):
        time.sleep(max(0, start + step / 10 - time.monotonic()))
        current = counts()
        if step >= 2 and previous == current == (0, 0):
            return f'procs:start=0 procs:end=0 listeners=0 settled={step*100}ms'
        previous = current
    raise RuntimeError(f'procs:start=0 procs:end={current[0]} listeners={current[1]} settle timeout')


def launch(role='1', sock=a, stderr=None, *, url=None, executable=binary, gate=False):
    env = dict(os.environ, NTEMU_SERVER=sock, NTEMU_INSTANCE=str(instance))
    if builtin:
        env['NTEMU_NATIVE_SCM'] = '0'
    else:
        env.pop('NTEMU_NATIVE_SCM', None)
    if gate:
        env['LD_PRELOAD'] = support + '/gate.so'
        env['NTEMU_LIFECYCLE_GATE'] = tmp + '/armed'
    if url:
        args = [r'C:\autoproxy.exe', url]
    else:
        if not builtin and role == '1':
            role = 'N'  # native client stub carries the fixed SCM endpoint
        args = [r'C:\scm_lifecycle.exe', '-' + role] if role else [r'C:\epm_resolve.exe']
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
    # pcbBytesNeeded is defined for the short buffer, not a successful call.
    match = re.search(r'scm=ok service=ok .*short=err:122 needed=36 full=ok needed=(?:\d+|unchanged) '
                      r'type=(?:16|32) state=4 service_pid=([1-9]\d*)', output)
    check(match, output or 'empty observation')
    check('epm:ncalrpc:[NTSVCS]' in output.split(), output)
    return match[1], workers(output)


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


def startup():
    # The server execs /proc/self/exe for every host. Deny exec on just its
    # disposable copy, never on the client binary or anything in the root.
    shutil.copy(binary, private)
    anchor = launch('P', executable=str(private))
    until(lambda: 'holding peer' in anchor[1].read_text(), 'private server')
    server = one('server')
    # Login need not contact EPM. Demand it explicitly before taking the
    # host snapshot, then release NTSVCS for the failed-exec probe.
    check(finish(launch(None, stderr=subprocess.DEVNULL)) == 'ncalrpc:[NTSVCS] scm ok', 'EPM setup failed')
    group = workers(finish(launch('Q')), dns=True)
    running = hosts()
    scm, = [key for key in running if key[0] == 'System']
    retired = {scm, *group.values()}
    check(len(retired) == 5 and retired <= set(running), f'workers={group} hosts={running}')
    kill(scm)
    until(lambda: retired.isdisjoint(hosts()), 'SCM generation shutdown')
    before = hosts()
    # Both the login client (Session 0) and the application (Session 1) use CSR.
    check(sorted(k for k, _ in before if k != 'PE') == ['csr', 'csr'], f'unexpected anchor hosts: {before}')
    private.chmod(0o600)
    try:
        error = finish(launch('C'))
        after = hosts()
        check(after == before, f'host set changed after failed exec: {before} -> {after}')
    finally:
        private.chmod(0o700)
    new = observe()
    check(server == one('server'), 'server restarted')
    finish(anchor)
    return f'host exec denied; {error}; recovered service_pid={new}'


def stalled():
    anchor = launch('P', gate=True)
    until(lambda: 'holding peer' in anchor[1].read_text(), 'initial logon')
    # The resolver probe also demands Dnscache. Start that dependency first
    # so its independent SCM call cannot be gated on its own service.
    check(finish(launch(None, stderr=subprocess.DEVNULL)) == 'ncalrpc:[NTSVCS] scm ok', 'EPM setup failed')
    before = set(hosts())
    Path(tmp, 'armed').touch()
    first = launch('S')
    def stopped():
        return [pid for key, pid in hosts().items() if key[0] == 'PE' and key not in before and
                '\nState:\tT' in Path(f'/proc/{pid}/status').read_text()]
    until(stopped, 'PE service gate')
    pid, = stopped()
    try:
        second = launch('S')
        probe = launch(None, stderr=subprocess.DEVNULL)
        probe[0].wait(timeout=4)
        check(finish(probe) == 'ncalrpc:[NTSVCS] scm ok', 'independent SCM request failed')
        check(all(p.poll() is None for p, _ in (first, second)), 'premature activation reply')
    finally:
        os.kill(pid, signal.SIGCONT)
    finish(anchor)
    outputs = [finish(job) for job in (first, second)]
    pids = [re.search(r'service_pid=([1-9]\d*)', output)[1] for output in outputs]
    check(pids[0] == pids[1], outputs)
    return f'SCM responsive during cold start; shared service_pid={pids[0]}'


def runtime():
    first, epm_before = observation()
    before = hosts()
    scm = demanded(before, first, epm_before)
    job = holding()
    server = one('server')
    kill(scm)
    output = finish(job)
    new, epm = observation()
    after = hosts()
    replacement = demanded(after, new, epm)
    local = ('PE', first)
    old = re.search(r'old=err:([1-9]\d*).*service_pid=([1-9]\d*)', output)
    retired = {local, *epm_before.values()}
    check(old and old[2] == first != new and replacement != scm and
          retired.isdisjoint(after) and server == one('server'), f'{output}; hosts={before}->{after}')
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
    system, = [key for key in initial if key[0] == 'System']

    def snapshot(crashed=False):
        output = finish(launch('Q'))
        match = re.fullmatch(r'query pid=(\d+) scm=ok .*', output)
        check(match, output)
        guests.add(match[1])
        group = workers(output, crashed=crashed, dns=True)
        live = hosts()
        check(demanded(live, first, group) == system and live[system] == initial[system],
              f'SCM changed: {initial}->{live}')
        return group, live

    def resolve():
        pidfile = Path(tmp) / 'resolver.pid'
        with pidfile.open('wb') as err:
            job = launch(None, stderr=err)
        output = finish(job)
        check(output == 'ncalrpc:[NTSVCS] scm ok', output)
        data = pidfile.read_bytes()
        check(len(data) == 4, f'resolver stderr={data!r}')
        guests.add(str(int.from_bytes(data, 'little')))
        return snapshot()

    group, before = resolve()
    old = group.pop('rpcss')
    old_launcher = group.pop('dcom')
    held = holding()
    kill(old)
    output = finish(held)
    guests.add(re.search(r' pid=(\d+)', output)[1])
    check(' old=ok ' in output and f'service_pid={first}' in output.split() and
          f'retry_pid={first}' in output.split(), output)
    check(scm_query() == first and hosts().get(system) == initial[system], f'SCM changed: {hosts()}')
    survivors, stopped = snapshot(crashed=True)
    check(survivors == group and {old, old_launcher}.isdisjoint(stopped), f'workers={before}->{stopped}')
    restarted, after = resolve()
    new = restarted.pop('rpcss')
    new_launcher = restarted.pop('dcom')
    check(restarted == group and old not in after and
          all(before[key] == stopped[key] == after[key] for key in (*group.values(), ('PE', first))),
          f'workers={before}->{stopped}->{after}')
    pids = {system[1], first, old[1], new[1], old_launcher[1], new_launcher[1], *(pid for _, pid in group.values())}
    check(len(pids) == 8 and pids.isdisjoint(guests), f'hosts={initial} EPM={old}->{new} guests={guests}')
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
            check(rc == 0 and output == 'DIRECT\nDIRECT', f'exit={rc} {output}')
            first, binding = observation()
            before = hosts()
            system = demanded(set(before), first, binding)
            local = ('PE', first)
            network = binding['rpcss']
            survivors = (system, *binding.values())
            held = holding()
            kill(local)
            result = finish(held)
            check(' old=ok ' in result and f'service_pid={first}' in result.split() and
                  ' retry_state=1 retry_pid=0 retry_exit=1067 ' in result, result)
            after = hosts()
            check(all(after.get(key) == before[key] for key in survivors) and
                  local not in after, f'hosts={before}->{after}')
            new, binding = observation()
            restarted = hosts()
            check(demanded(restarted, new, binding) == system and new != first and
                  all(restarted.get(key) == before[key] for key in survivors),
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
# Exec denial, the activation gate and generation/dependency recovery target
# the built-in SCM's demand-start policy, not Windows service recovery.
faults = (startup, stalled, runtime, split, wsplit)
for case in (concurrent, trigger, idle, death, peer, *faults, settle):
    builtin = case in faults
    name = 'no-leftovers' if case == settle else case.__name__
    if builtin:
        name = 'builtin-' + name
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
