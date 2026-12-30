"""Check real Windows commands without depending on localized messages."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from paths import NTEMU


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
    ('sort', '(echo zulu&echo alpha&echo bravo) | sort', 0, b'alpha\nbravo\nzulu', 'sort.exe'),
]


def main():
    with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
        script = Path(tmp) / 'nested.cmd'
        script.write_bytes(b'@echo off\r\n'
                           b'call :outer\r\n'
                           b'exit /b %errorlevel%\r\n'
                           b':outer\r\n'
                           b'call :inner > "%~dp0result.txt"\r\n'
                           b'exit /b %errorlevel%\r\n'
                           b':inner\r\n'
                           b'echo nested-ok\r\n'
                           b'exit /b 7\r\n')
        return run_cases(script)


def run_cases(script):
    installed = {p.name.lower() for p in system.iterdir() if p.is_file()}
    if 'cmd.exe' not in installed:
        sys.exit(f'Missing required {system / "cmd.exe"}')
    failed = False
    batch = ('batch', 'Z:' + str(script).replace('/', '\\'), 7, None, None)
    for name, command, code, line, optional in [*cases, batch]:
        if optional and optional not in installed:
            print(f'SKIP {name}: missing {optional}')
            continue
        try:
            result = subprocess.run(['timeout', '-k', '2', '20', NTEMU, '--log', '0',
                                     cmd, '/d', '/c', command], stdin=subprocess.DEVNULL,
                                    capture_output=True, timeout=25)
        except subprocess.TimeoutExpired:
            print(f'TIMEOUT {name}: {command}')
            failed = True
            continue
        if name == 'batch':
            output = script.with_name('result.txt')
            redirected = output.read_bytes() if output.is_file() else None
        rc = result.returncode
        if rc in (124, 137):
            status = 'TIMEOUT'
        elif rc < 0:
            status = 'CRASH'
        elif rc != code:
            status = f'FAIL expected exit {code}'
        elif name == 'batch' and (result.stdout or result.stderr or redirected != b'nested-ok\r\n'):
            status = f'FAIL expected silent batch with redirected output, got {redirected!r}'
        elif name == 'sort' and [s.rstrip(b' ') for s in result.stdout.splitlines()] != line.splitlines():
            status = 'FAIL incorrect sort order'
        elif line and name != 'sort' and not any(s.strip().lower() == line.lower() for s in result.stdout.splitlines()):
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
