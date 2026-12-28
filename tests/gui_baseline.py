"""Collect headless GUI startup evidence. A syscall attempt is not a UI milestone."""
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile


ROOT = Path(os.environ.get('NTEMU_ROOT', 'rootfs')).resolve()
OUT = Path('build/gui-baseline')
SYSTEM = ROOT / 'Windows/System32'
APPS = {
    'classes': Path('build/gui_classes.exe'),
    'winver': SYSTEM / 'winver.exe',
    'notepad': SYSTEM / 'notepad.exe',
    'charmap': SYSTEM / 'charmap.exe',
    'regedit': ROOT / 'Windows/regedit.exe',
    'cmake-gui': Path('.work/cmake-3.31.8-windows-x86_64/bin/cmake-gui.exe'),
}
CALL = re.compile(r'\[sys\] (Nt\w+)(\(| .*?is not implemented)')
EXIT = re.compile(r'\[process\] exit status (0x[0-9a-fA-F]+)')


def collect(name, image, socket):
    log = OUT / f'{name}.log'
    stdout = OUT / f'{name}.out'
    if not image.is_file():
        return {'result': 'missing', 'image': str(image)}
    try:
        guest = 'C:\\' + str(image.relative_to(ROOT)).replace('/', '\\')
    except ValueError:
        guest = str(image)
    env = dict(os.environ, NTEMU_SERVER=socket, NTEMU_DISPLAY='headless')
    with log.open('wb') as trace, stdout.open('wb') as output:
        try:
            proc = subprocess.run(['build/ntemu', '--root', str(ROOT), '--log', '2', guest],
                                  env=env, stdout=output, stderr=trace, timeout=3)
            result = f'exit {proc.returncode}'
        except subprocess.TimeoutExpired:
            result = 'timeout'
    missing = []
    calls = {}
    status = last = None
    with log.open(errors='replace') as trace:
        for line in trace:
            if match := EXIT.search(line):
                status = match[1]
            if not (match := CALL.search(line)):
                continue
            call, kind = match.groups()
            if kind != '(' and call not in missing:
                missing.append(call)
            if call.startswith(('NtUser', 'NtGdi')):
                last = call
                calls[call] = calls.get(call, 0) + 1
    return {'result': result, 'image': guest, 'status': status, 'last_gui': last,
            'gui_trace_counts': calls, 'unimplemented': missing}


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    rows = {}
    with tempfile.TemporaryDirectory(prefix='ntemu-gui-') as tmp:
        for name, image in APPS.items():
            row = rows[name] = collect(name, image, f'{tmp}/{name}.sock')
            print(f"{name:12} {row['result']:12} status={row.get('status') or '-'} "
                  f"last_gui={row.get('last_gui') or '-'}")
            if name == 'classes' and row['result'] != 'missing':
                print((OUT / 'classes.out').read_text(errors='replace'), end='')
    (OUT / 'summary.json').write_text(json.dumps(rows, indent=2) + '\n')
    if rows['classes']['result'] != 'exit 0' or 'gui_classes done' not in (OUT / 'classes.out').read_text():
        raise SystemExit('class probe did not complete; see build/gui-baseline/classes.log')
    if any(rows[name]['result'] == 'missing' for name in ('winver', 'notepad', 'charmap', 'regedit')):
        raise SystemExit('missing desktop images; extract the --gui profile first')


if __name__ == '__main__':
    main()
