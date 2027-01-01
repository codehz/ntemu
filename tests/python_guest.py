import os
from pathlib import Path
import subprocess
from paths import BUILD, NTEMU


def guest_path(path):
    return 'Z:' + str(Path(path).resolve()).replace('/', '\\')


def check_guest(name, checks, *args):
    exe = Path(os.environ.get('NTEMU_PYTHON', '.work/python312/python.exe'))
    if not exe.is_file():
        raise SystemExit(f'Missing {exe}; extract Windows Python Embeddable or set NTEMU_PYTHON')
    script = guest_path(f'tests/guest/python_{name}.py')
    log = BUILD / f'python-{name}.log'
    with log.open('wb') as errors:
        try:
            result = subprocess.run([NTEMU, 'run', '--log', os.environ.get('NTEMU_PY_LOG', '0'),
                                     str(exe), '-u', script, *args], stdout=subprocess.PIPE, stderr=errors, timeout=30)
        except subprocess.TimeoutExpired:
            raise SystemExit(f'Python guest timed out; see {log}')
    print(result.stdout.decode('ascii', errors='replace'), end='')
    if result.returncode or result.stdout.splitlines() != [f'PASS {item}'.encode() for item in checks]:
        raise SystemExit(f'Windows Python failed (exit {result.returncode}); see {log}')
