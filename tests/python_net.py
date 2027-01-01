"""Check the Windows interpreter, no host Python networking substitutions."""
import os
from pathlib import Path
import subprocess
import socket
import errno
from paths import BUILD, NTEMU

exe = Path(os.environ.get('NTEMU_PYTHON', '.work/python312/python.exe'))
if not exe.is_file():
    raise SystemExit(f'Missing {exe}; extract Windows Python Embeddable or set NTEMU_PYTHON')
script = 'Z:' + str(Path('tests/guest/python_net.py').resolve()).replace('/', '\\')
log = BUILD / 'python-net.log'

# UDP connect selects a local source address without sending a packet.
host = []
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
    try:
        probe.connect(('192.0.2.1', 9))
    except OSError as error:
        if error.errno != errno.ENETUNREACH:
            raise
    else:
        address = probe.getsockname()[0]
        if not address.startswith('127.'):
            host.append(address)

with log.open('wb') as errors:
    try:
        result = subprocess.run([NTEMU, 'run', '--log', os.environ.get('NTEMU_PY_LOG', '0'),
                                 str(exe), '-u', script, *host], stdout=subprocess.PIPE, stderr=errors, timeout=20)
    except subprocess.TimeoutExpired:
        raise SystemExit(f'Python guest timed out; see {log}')
print(result.stdout.decode('ascii', errors='replace'), end='')
expected = [b'PASS Windows Python', b'PASS socket', b'PASS selectors', b'PASS asyncio.ProactorEventLoop']
if host:
    expected.insert(1, b'PASS non-loopback TCP/UDP')
else:
    print('SKIP non-loopback TCP/UDP: no non-loopback IPv4 route')
if result.returncode or result.stdout.splitlines() != expected:
    raise SystemExit(f'Windows Python failed (exit {result.returncode}); see {log}')
