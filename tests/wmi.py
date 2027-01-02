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
    rows = {}
    for line in output[2:]:
        pid, parent, session, image = line.split('\t', 3)
        assert int(pid) not in rows, line
        rows[int(pid)] = int(parent), int(session), image.lower()
    assert rows[int(current)][1:] == (1, 'wmi.exe'), rows
    return int(current), rows


for _ in range(2):
    with runtime(instance):
        first, rows = processes()
        status = client('sc.exe', 'queryex', 'Winmgmt')
        assert re.search(rb'STATE\s*:\s*4\b', status), status
        pid = int(re.search(rb'PID\s*:\s*(\d+)', status)[1])
        live = ps(instance)
        assert live[pid][2].lower().endswith('svchost.exe'), status
        assert rows[pid] == (live[pid][0], 0, 'svchost.exe'), rows
        providers = [p for p, (_, _, image) in live.items() if image.lower().endswith('\\wmiprvse.exe')]
        assert providers, live
        for provider in providers:
            assert rows[provider] == (live[provider][0], 0, 'wmiprvse.exe'), rows
        second, updated = processes()
        assert second != first and first not in updated and pid in updated, updated
        assert updated[pid] == rows[pid], updated
        for provider in providers:
            assert updated[provider] == rows[provider], updated
