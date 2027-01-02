"""Check native WMI activation and repository access across a cold restart."""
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


for _ in range(2):
    with runtime(instance):
        output = client(fixture('wmi'))
        assert output.strip() == b'wmi repository ok', output
        status = client('sc.exe', 'queryex', 'Winmgmt')
        assert re.search(rb'STATE\s*:\s*4\b', status), status
        pid = int(re.search(rb'PID\s*:\s*(\d+)', status)[1])
        assert ps(instance)[pid][2].lower().endswith('svchost.exe'), status
