"""Check native WMI repository and live provider queries across a cold restart."""
import os
from pathlib import Path
import re
import subprocess

from paths import NTEMU, fixture
from runtime import ps, runtime

instance = Path(os.environ['NTEMU_INSTANCE'])


def client(*args):
    result = subprocess.run([NTEMU, 'exec', '--instance', instance, '--log', '0', *args],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=15)
    assert not result.returncode, (args, result.returncode, result.stdout[-1024:])
    return result.stdout


def processes():
    output = client(fixture('wmi')).decode('utf-8').splitlines()
    assert output[0] == 'wmi repository ok', output
    current, label = output[1].split('\t')
    assert label == 'client', output
    child, label = output[2].split('\t')
    assert label == 'created' and output[3].endswith('\towner'), output
    assert output[-1] == '73\tterminated', output
    rows = {}
    for line in output[4:-1]:
        pid, parent, session, image = line.split('\t', 3)
        assert int(pid) not in rows, line
        rows[int(pid)] = int(parent), int(session), image.lower()
    assert rows[int(current)][1:] == (1, 'wmi.exe'), rows
    assert rows[int(child)][1:] == (1, 'wmi.exe'), rows
    return int(current), int(child), rows


def services(winmgmt):
    output = client(fixture('wmi'), '--services').decode('utf-8').splitlines()
    rows = {}
    for line in output[:-3]:
        name, pid, started, state = line.split('\t')
        key = name.casefold()
        assert key not in rows, line
        rows[key] = int(pid), int(started), state
    assert rows['winmgmt'] == (winmgmt, 1, 'Running'), rows
    assert rows['ntemurestart'] == (0, 0, 'Stopped'), rows
    pid, label = output[-3].split('\t')
    assert int(pid) and label == 'started', output[-3:]
    assert output[-2:] == [f'NtemuRestart\t{pid}\t1\tRunning', 'NtemuRestart\t0\t0\tStopped'], output[-3:]
    assert int(pid) not in ps(instance), pid
    print(f'Win32_Service: {len(rows)} services; NtemuRestart stopped -> running ({pid}) -> stopped')


for _ in range(2):
    with runtime(instance):
        first, child, rows = processes()
        status = client('sc.exe', 'queryex', 'Winmgmt')
        assert re.search(rb'STATE\s*:\s*4\b', status), status
        pid = int(re.search(rb'PID\s*:\s*(\d+)', status)[1])
        live = ps(instance)
        assert live[pid][2].lower().endswith('svchost.exe'), status
        assert rows[pid] == (live[pid][0], 0, 'svchost.exe'), rows
        providers = [p for p, (_, _, image) in live.items() if image.lower().endswith('\\wmiprvse.exe')]
        assert rows[child][0] in providers and child not in live, (rows, live)
        for provider in providers:
            assert rows[provider] == (live[provider][0], 0, 'wmiprvse.exe'), rows
        services(pid)
        second, other, updated = processes()
        assert second != first and first not in updated and child not in updated, updated
        assert updated[other][0] in providers and other not in ps(instance), updated
        assert updated[pid] == rows[pid], updated
        for provider in providers:
            assert updated[provider] == rows[provider], updated
