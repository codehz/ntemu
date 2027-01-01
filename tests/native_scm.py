"""Exercise the Windows SCM, including abrupt owner loss, on a private server."""
import os
from pathlib import Path
import re
import select
import signal
import subprocess
import tempfile
import time

from paths import NTEMU, fixture


def until(probe, timeout=6):
    deadline = time.monotonic() + timeout
    while not (result := probe()):
        if time.monotonic() >= deadline:
            raise AssertionError(f'timeout waiting for {probe}')
        time.sleep(.05)
    return result


with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    sock, log = root / 'server.sock', root / 'server.log'
    env = dict(os.environ, NTEMU_INSTANCE=str(root / 'instance'),
               NTEMU_SERVER=str(sock), NTEMU_LOG='3')
    with log.open('wb') as output:
        server = subprocess.Popen([NTEMU, '--server', sock], env=env, stderr=output)
    anchor = None
    fds = []

    def sc(action, name):
        result = subprocess.run([NTEMU, '--log', '0', r'C:\Windows\System32\sc.exe', action, name],
                                env=env, stdout=subprocess.PIPE, timeout=8)
        assert result.returncode == 0, (action, name, result.returncode, result.stdout)
        return result.stdout

    def status(name, state=4):
        def query():
            output = sc('queryex', name)
            if not re.search(rb'STATE\s*:\s*%d\b' % state, output):
                return None
            pid = int(re.search(rb'PID\s*:\s*(\d+)', output)[1])
            assert (pid > 0) == (state == 4), output
            return state, pid
        return until(query)[1]

    def child(nt_pid):
        # Only this server's direct PE children. Pin before inspecting the
        # command line, so a reused Linux PID can never receive the signal.
        proc = Path('/proc') / str(server.pid)
        for pid in (proc / 'task' / str(server.pid) / 'children').read_text().split():
            try:
                fd = os.pidfd_open(int(pid))
                fds.append(fd)
                cmd = (Path('/proc') / pid / 'cmdline').read_bytes().split(b'\0')
                if cmd[1:3] == [b'--child', str(nt_pid).encode()]:
                    return fd
            except ProcessLookupError:
                continue
            except FileNotFoundError:
                continue
        raise AssertionError(f'no live PE child for NT PID {nt_pid}')

    def exited(fd):
        assert select.select([fd], [], [], 5)[0], 'orphaned service process'

    try:
        until(sock.is_socket, 15)
        # Reconnect after SCM accepted shutdown, before the broker exits.
        # The next desktop needs a fresh login registered with the new LSM.
        old_lsm = status('LSM')
        until(lambda: b'[host] SCM shutdown pid=' in log.read_bytes())
        anchor = subprocess.Popen([NTEMU, '--log', '0', fixture('sleep')], env=env)
        rpc = status('RpcSs')
        # Dnscache's service ACL denies STOP, so NSI must remain available.
        # Exercise a stoppable LocalService worker without changing the ACL.
        nsi = status('nsi')
        dns = status('Dnscache')
        first = status('Dhcp')
        worker = child(first)
        sc('stop', 'Dhcp')
        assert status('Dhcp', 1) == 0
        exited(worker)
        sc('start', 'Dhcp')
        second = status('Dhcp')
        assert status('RpcEptMapper') == rpc
        scm = int(re.findall(rb'kind=services\.exe generation=\d+ pid=(\d+)', log.read_bytes())[-1])
        manager = child(scm)
        launcher = status('DcomLaunch')
        lsm = status('LSM')
        assert lsm != old_lsm and server.poll() is None
        assert launcher != rpc
        assert status('SystemEventsBroker') == launcher
        assert status('nsi') == nsi and status('Dnscache') == dns
        assert first != second and status('RpcSs') == rpc and status('RpcEptMapper') == rpc
        font = status('FontCache')
        # DWrite still renders locally if the server accepts a connection
        # but cannot duplicate the cache section into the requesting process.
        draw = subprocess.run([NTEMU, '--log', '3', fixture('dwrite')], env=env,
                              capture_output=True, check=True, timeout=12)
        calls = re.findall(rb'NtAlpcSendWaitReceivePort\([^\n]+ from dwrite\.dll[^\n]*\n'
                           rb'(?:\[alpc\][^\n]*\n)*    -> ([0-9a-f]+)', draw.stderr, re.I)
        assert calls and all(s == b'00000000' for s in calls), calls
        assert re.search(rb'NtMapViewOfSection(?:Ex)?\(4[0-9a-f]{7},[^\n]*\n(?:\[[^\n]*\n)*?    -> 00000000',
                         draw.stderr, re.I), 'no mapped remote cache section'
        assert rb'\BaseNamedObjects\FontCachePort owner=' + str(font).encode() + b' ' in log.read_bytes()
        assert rb'listener=\RPC CONTROL\LSMAPI owner=' + str(lsm).encode() + b' ' in log.read_bytes()
        # Both TriggerInfo entries must activate KeyIso via EPM. The guest
        # checks that an unlisted third interface cannot start the service.
        subprocess.run([NTEMU, '--log', '0', fixture('schannel')], env=env, check=True, timeout=15)
        trace = log.read_bytes()
        for pid, account in ((launcher, 18), (lsm, 18), (rpc, 20), (nsi, 19), (dns, 20), (font, 19), (first, 19), (second, 19)):
            assert b'[scm] service pid=%d account=%d ' % (pid, account) in trace
        workers = [child(pid) for pid in (launcher, lsm, rpc, nsi, dns, font, second)]
        assert anchor.poll() is None
        assert not select.select([manager], [], [], 0)[0], 'SCM exited before forced shutdown'
        signal.pidfd_send_signal(manager, signal.SIGKILL)
        for fd in workers:
            exited(fd)
        assert server.poll() is None and anchor.poll() is None
        print(f'SCM={scm} DcomLaunch={launcher} RpcSs/RpcEptMapper={rpc} NSI={nsi} DNS={dns} Dhcp={first}->{second} reaped')
    finally:
        for fd in fds:
            os.close(fd)
        if anchor is not None:
            anchor.terminate()
            anchor.wait(timeout=5)
        try:
            server.wait(timeout=8)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait()
            raise
