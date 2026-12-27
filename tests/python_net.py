"""Check the Windows interpreter, no host Python networking substitutions."""
import os
from pathlib import Path
import subprocess

exe = Path(os.environ.get('NTEMU_PYTHON', '.work/python312/python.exe'))
if not exe.is_file():
    raise SystemExit(f'Missing {exe}; extract Windows Python Embeddable or set NTEMU_PYTHON')
script = 'Z:' + str(Path('tests/guest/python_net.py').resolve()).replace('/', '\\')
log = Path('build/python-net.log')
with log.open('wb') as errors:
    try:
        result = subprocess.run(['./build/ntemu', '--log', os.environ.get('NTEMU_PY_LOG', '0'),
                                 str(exe), '-u', script], stdout=subprocess.PIPE, stderr=errors, timeout=20)
    except subprocess.TimeoutExpired:
        raise SystemExit(f'Python guest timed out; see {log}')
print(result.stdout.decode('ascii', errors='replace'), end='')
expected = [b'PASS Windows Python', b'PASS socket', b'PASS selectors', b'PASS asyncio.ProactorEventLoop']
if result.returncode or result.stdout.splitlines() != expected:
    raise SystemExit(f'Windows Python failed (exit {result.returncode}); see {log}')
