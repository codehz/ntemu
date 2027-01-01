"""Exercise the original Windows Event Log service on a private instance."""
from pathlib import Path
import os
import re
import subprocess
import time

from paths import NTEMU, fixture
from runtime import runtime

instance = Path(os.environ['NTEMU_INSTANCE'])


def client(*args):
    result = subprocess.run([NTEMU, 'exec', '--instance', instance, '--log', '0', *args],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=12)
    assert not result.returncode, (args, result.returncode, result.stdout[-1024:])
    return result.stdout


def ready():
    deadline = time.monotonic() + 10
    while True:
        status = client('sc.exe', 'queryex', 'EventLog')
        if re.search(rb'STATE\s*:\s*4\b', status):
            return
        assert time.monotonic() < deadline, status
        time.sleep(.1)


def events(channel, event_id, *options):
    return client('wevtutil.exe', 'qe', channel, f'/q:*[System[EventID={event_id}]]',
                  '/rd:true', '/c:10', '/f:xml', *options)


def classic():
    data = events('Application', 417)
    assert b'NtemuProbe' in data and b'ntemu-classic-event' in data, data


def modern(marker):
    deadline = time.monotonic() + 5
    while True:
        data = events('Microsoft-Windows-WinHttp/Operational', 1053)
        if marker in data:
            assert b'event_write.exe' in data, data
            return
        assert time.monotonic() < deadline, (marker, data[-1500:])
        time.sleep(.1)


with runtime(instance):
    ready()
    channels = client('wevtutil.exe', 'el').splitlines()
    for name in ('Application', 'System'):
        assert name.encode() in channels, channels[:10]
        config = client('wevtutil.exe', 'gl', name, '/f:xml')
        assert name.encode() + b'.evtx' in config, config
    client(fixture('event_classic'))
    classic()
    subscription = client(fixture('event_subscribe'))
    assert subscription.strip() == b'event subscription ok', subscription
    output = client(fixture('event_write'))
    marker = re.search(rb'marker=(ntemu-eventwrite-test-[a-f0-9-]+\.invalid)', output)[1]
    modern(marker)
    export = r'C:\Temp\application-export.evtx'
    client('wevtutil.exe', 'epl', 'Application', export)

# Cold start: neither process-local buffers nor the original broker survives.
with runtime(instance):
    ready()
    resumed = client('--env', 'EVENTLOG_RESUME=1', fixture('event_subscribe'))
    assert resumed.strip() == b'event bookmark resumed', resumed
    classic()
    modern(marker)
    assert b'ntemu-classic-event' in events(export, 417, '/lf:true')
