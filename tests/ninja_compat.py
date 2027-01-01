"""Exercise Windows Ninja with a two-branch build and a failing child."""
import os
from pathlib import Path
import subprocess
import tempfile
from paths import NTEMU

ninja = Path(os.environ.get('NTEMU_NINJA', '.work/ninja/ninja.exe'))
if not ninja.is_file():
    raise SystemExit(f'Missing {ninja}; set NTEMU_NINJA to Windows x64 ninja.exe')


def build(root, target, code=0):
    directory = 'Z:' + str(root.resolve()).replace('/', '\\')
    result = subprocess.run([NTEMU, 'run', '--log', '0', str(ninja), '-C', directory,
                             '-j2', '-v', target], capture_output=True, timeout=20)
    if result.returncode != code:
        raise SystemExit(f'Ninja exit {result.returncode}: {result.stdout!r} {result.stderr!r}')
    return result.stdout


with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    (root / 'build.ninja').write_text('''rule copy
  command = cmd /d /c type $in > $out
rule fail
  command = cmd /d /c exit /b 7
build a.out: copy a.in
build b.out: copy b.in
build merged: copy a.out b.out
build bad: fail
''')
    (root / 'a.in').write_bytes(b'first\r\n')
    (root / 'b.in').write_bytes(b'second\r\n')
    build(root, 'merged')
    if (root / 'merged').read_bytes() != b'first\r\nsecond\r\n':
        raise SystemExit('Incorrect merged output')
    if b'no work to do' not in build(root, 'merged'):
        raise SystemExit('Unexpected rebuild without changes')
    (root / 'a.in').write_bytes(b'changed\r\n')
    output = build(root, 'merged')
    if b'type b.in' in output or (root / 'merged').read_bytes() != b'changed\r\nsecond\r\n':
        raise SystemExit(f'Incorrect incremental rebuild: {output!r}')
    build(root, 'bad', 7)
    print('PASS Ninja -j2, no-op, incremental rebuild and exit code')
