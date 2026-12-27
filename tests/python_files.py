"""Run file sharing and SQLite checks under Windows Python."""
import os
from pathlib import Path
import subprocess
import tempfile

exe = Path(os.environ.get('NTEMU_PYTHON', '.work/python312/python.exe'))
if not exe.is_file():
    raise SystemExit(f'Missing {exe}; extract Windows Python Embeddable or set NTEMU_PYTHON')


def guest(path):
    return 'Z:' + str(Path(path).resolve()).replace('/', '\\')


log = Path('build/python-files.log')
with tempfile.TemporaryDirectory(dir='build') as folder, log.open('wb') as errors:
    try:
        result = subprocess.run(['./build/ntemu', '--log', os.environ.get('NTEMU_PY_LOG', '0'),
                                 str(exe), '-u', guest('tests/guest/python_files.py'), guest(folder)],
                                stdout=subprocess.PIPE, stderr=errors, timeout=25)
    except subprocess.TimeoutExpired:
        raise SystemExit(f'Python guest timed out; see {log}')
print(result.stdout.decode('ascii', errors='replace'), end='')
if result.returncode or result.stdout.splitlines() != [b'PASS locks', b'PASS sharing', b'PASS sqlite3']:
    raise SystemExit(f'Windows Python failed (exit {result.returncode}); see {log}')
