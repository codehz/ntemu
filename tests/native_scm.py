"""Exercise the Windows SCM, including abrupt owner loss, on a private runtime."""
from contextlib import ExitStack
import os
from pathlib import Path
import re
import select
import signal
import subprocess
import tempfile
import time

from paths import NTEMU, fixture
from runtime import ps, runtime


def until(probe, timeout=6):
    deadline = time.monotonic() + timeout
    while not (result := probe()):
        if time.monotonic() >= deadline:
            raise AssertionError(f'timeout waiting for {probe}')
        time.sleep(.05)
    return result


with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    instance = root / 'instance'
    env = dict(os.environ, NTEMU_LOG='3')
    command = [NTEMU, 'exec', '--instance', instance]
    anchor = None
    fds = []

    def sc(action, name, *args):
        result = subprocess.run([*command, '--log', '0', r'C:\Windows\System32\sc.exe', action, name, *args],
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
        # Pin and revalidate both the instance mapping and direct parentage
        # before a reused Linux PID could receive a signal.
        row = ps(instance)[nt_pid]
        pid = row[1]
        fd = os.pidfd_open(pid)
        fds.append(fd)
        assert ps(instance).get(nt_pid) == row, (nt_pid, row)
        direct = Path(f'/proc/{server.pid}/task/{server.pid}/children').read_text().split()
        assert str(pid) in direct, (nt_pid, pid, direct)
        return fd

    def exited(fd):
        assert select.select([fd], [], [], 5)[0], 'orphaned service process'

    boots = ExitStack()
    try:
        # Reconnect after explicit shutdown. NT PIDs can repeat across boots;
        # the old login's LSM host must be gone before the next desktop starts.
        with runtime(instance, env=env) as server:
            old_lsm = child(status('LSM'))
            status('ProfSvc')
            server.terminate()
            server.wait(timeout=15)
            trace = os.pread(server.log.fileno(), server.log.tell(), 0)
            unload = trace.index(b'[logon] profile unloaded')
            assert unload < trace.index(b'[host] SCM shutdown pid=')
        exited(old_lsm)
        with runtime(instance, env=env):
            status('ProfSvc')
            status('Themes')
            subprocess.run([*command, '--log', '0', fixture('user_theme'), '--registered'],
                           env=env, check=True, timeout=10)
            subprocess.run([*command, '--log', '0', fixture('user_theme')], env=env, check=True, timeout=10)
            assert not any(image.lower().endswith('themehost.exe') for _, _, image in ps(instance).values())
            sc('config', 'Themes', 'start=', 'disabled')
        # Keep the full image: system services may have active dependents.
        # This boot deliberately loses the SCM and ProfSvc. Userenv cannot
        # release its reference; Runtime must report the failed logoff.
        server = boots.enter_context(runtime(instance, env=env, expected_exit=1))
        boots.callback(server.terminate)
        anchor = subprocess.Popen([*command, '--log', '0', fixture('sleep')], env=env)
        rpc = status('RpcSs')
        nsi = status('nsi')
        dns = status('Dnscache')
        # Exercise STOP without altering any system service or its dependencies.
        name = 'NtemuRestart'
        client = [*command, '--log', '0', fixture('scm_restart')]
        subprocess.run(client, env=env, check=True, timeout=10)
        first = status(name)
        worker = child(first)
        # The control handler signals the worker. The status returned by
        # ControlService can predate the worker's SetServiceStatus call.
        sc('stop', name)
        status(name, 1)
        exited(worker)
        # Two clients race to restart the same worker. Both wait for RUNNING.
        with ExitStack() as clients:
            peers = [clients.enter_context(subprocess.Popen([*client, 'R'], env=env, stdout=subprocess.PIPE))
                     for _ in range(2)]
            results = [peer.communicate(timeout=10)[0].strip() for peer in peers]
            codes = [peer.returncode for peer in peers]
            assert codes == [0, 0], (codes, results)
            assert sorted(results) == [b'running', b'started'], results
        second = status(name)
        assert status('RpcEptMapper') == rpc
        scm, = (pid for pid, (_, _, image) in ps(instance).items()
                if image.lower().split('\\')[-1] == 'services.exe')
        manager = child(scm)
        launcher = status('DcomLaunch')
        lsm = status('LSM')
        assert server.poll() is None
        assert launcher != rpc
        assert status('SystemEventsBroker') == launcher
        assert status('nsi') == nsi and status('Dnscache') == dns
        assert first != second and status('RpcSs') == rpc and status('RpcEptMapper') == rpc
        # Start the service after a classic login: no UXInit subscriber has
        # registered the console, so the first request must reach the service.
        status('Themes', 1)
        sc('config', 'Themes', 'start=', 'auto')
        sc('start', 'Themes')
        themes = status('Themes')
        theme_trace = root / 'theme.log'
        subprocess.run([*command, '--log', '3', '--trace', theme_trace, fixture('user_theme'), '--service'],
                       env=env, check=True, timeout=10)
        assert re.search(rb'NtAlpcSendWaitReceivePort\([^\n]+ from uxtheme\.dll[^\n]*\n'
                         rb'(?:\[alpc\][^\n]*\n)*    -> 00000000', theme_trace.read_bytes(), re.I)
        font = status('FontCache')
        # DWrite still renders locally if the server accepts a connection
        # but cannot duplicate the cache section into the requesting process.
        draw = root / 'draw.log'
        subprocess.run([*command, '--log', '3', '--trace', draw, fixture('dwrite')], env=env,
                       check=True, timeout=12)
        diagnostics = draw.read_bytes()
        calls = re.findall(rb'NtAlpcSendWaitReceivePort\([^\n]+ from dwrite\.dll[^\n]*\n'
                           rb'(?:\[alpc\][^\n]*\n)*    -> ([0-9a-f]+)', diagnostics, re.I)
        assert calls and all(s == b'00000000' for s in calls), calls
        assert re.search(rb'NtMapViewOfSection(?:Ex)?\(4[0-9a-f]{7},[^\n]*\n(?:\[[^\n]*\n)*?    -> 00000000',
                         diagnostics, re.I), 'no mapped remote cache section'
        # Both TriggerInfo entries must activate KeyIso via EPM. The guest
        # checks that an unlisted third interface cannot start the service.
        subprocess.run([*command, '--log', '0', fixture('schannel')], env=env, check=True, timeout=15)
        trace = os.pread(server.log.fileno(), server.log.tell(), 0)
        assert rb'\BaseNamedObjects\FontCachePort owner=' + str(font).encode() + b' ' in trace
        assert rb'listener=\THEMEAPIPORT owner=' + str(themes).encode() + b' ' in trace
        assert rb'listener=\RPC CONTROL\LSMAPI owner=' + str(lsm).encode() + b' ' in trace
        for pid, account in ((launcher, 18), (lsm, 18), (rpc, 20), (nsi, 19), (dns, 20), (font, 19), (first, 19), (second, 19)):
            assert b'[scm] service pid=%d account=%d ' % (pid, account) in trace
        workers = [child(pid) for pid in (launcher, lsm, rpc, nsi, dns, font, second)]
        assert anchor.poll() is None
        assert not select.select([manager], [], [], 0)[0], 'SCM exited before forced shutdown'
        signal.pidfd_send_signal(manager, signal.SIGKILL)
        for fd in workers:
            exited(fd)
        assert server.poll() is None and anchor.poll() is None
        server.terminate()
        assert server.wait(timeout=15) == 1
        assert b'Runtime logoff failed:' in os.pread(server.log.fileno(), server.log.tell(), 0)
        print(f'SCM={scm} DcomLaunch={launcher} RpcSs/RpcEptMapper={rpc} NSI={nsi} DNS={dns} {name}={first}->{second} reaped')
    finally:
        for fd in fds:
            os.close(fd)
        try:
            boots.close()
        finally:
            if anchor is not None:
                anchor.wait(timeout=5)
