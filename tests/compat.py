"""Check real Windows commands without depending on localized messages."""
import os
from pathlib import Path
import subprocess
import sys


root = Path(os.environ.get('NTEMU_ROOT', 'rootfs'))
system = root / 'Windows' / 'System32'
cmd = r'C:\Windows\System32\cmd.exe'

# label, command, expected exit, required output line, optional executable
cases = [
    ('directory', r'dir /b C:\Windows', 0, b'System32', None),
    ('environment', 'set NTEMU_CHILD=bar&& cmd /c set NTEMU_CHILD', 0, b'NTEMU_CHILD=bar', None),
    ('cwd', r'cd C:\Windows & cd', 0, br'C:\Windows', None),
    ('child-exit', 'cmd /c exit /b 7', 7, None, None),
    ('pipe', 'echo abc | findstr b', 0, b'abc', 'findstr.exe'),
    ('path', 'where cmd.exe', 0, cmd.encode(), 'where.exe'),
    ('sort', 'echo abc | sort', 0, b'abc', 'sort.exe'),
]


def main():
    installed = {p.name.lower() for p in system.iterdir() if p.is_file()}
    if 'cmd.exe' not in installed:
        sys.exit(f'Missing required {system / "cmd.exe"}')
    failed = False
    for name, command, code, line, optional in cases:
        if optional and optional not in installed:
            print(f'SKIP {name}: missing {optional}')
            continue
        try:
            result = subprocess.run(['timeout', '-k', '2', '20', './build/ntemu', '--log', '0',
                                     cmd, '/d', '/c', command], stdin=subprocess.DEVNULL,
                                    capture_output=True, timeout=25)
        except subprocess.TimeoutExpired:
            print(f'TIMEOUT {name}: {command}')
            failed = True
            continue
        rc = result.returncode
        if rc in (124, 137):
            status = 'TIMEOUT'
        elif rc < 0:
            status = 'CRASH'
        elif rc != code:
            status = f'FAIL expected exit {code}'
        elif line and not any(s.strip().lower() == line.lower() for s in result.stdout.splitlines()):
            status = f'FAIL missing {line!r}'
        else:
            print(f'PASS {name}')
            continue
        failed = True
        print(f'{status} {name}: {command} (exit {rc})\n'
              f'  stdout={result.stdout[:512]!r} stderr={result.stderr[:512]!r}')
    return int(failed)


if __name__ == '__main__':
    sys.exit(main())
