"""Collect GUI startup evidence. A syscall attempt is not a UI milestone."""
import argparse
import socket
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from paths import BUILD, NTEMU, fixture
from runtime import runtime


ROOT = Path(os.environ.get('NTEMU_ROOT', 'rootfs')).resolve()
OUT = BUILD / 'gui-baseline'
SYSTEM = ROOT / 'Windows/System32'
APPS = {
    'classes': BUILD / 'gui_classes.exe',
    'winver': SYSTEM / 'winver.exe',
    'notepad': SYSTEM / 'notepad.exe',
    'charmap': SYSTEM / 'charmap.exe',
    'regedit': ROOT / 'Windows/regedit.exe',
    'cmake-gui': Path('.work/cmake-3.31.8-windows-x86_64/bin/cmake-gui.exe'),
}
CALL = re.compile(r'\[sys\] (Nt\w+)(\(| .*?is not implemented)')
EXIT = re.compile(r'\[process\] exit status (0x[0-9a-fA-F]+)')


def collect(name, image, instance, display):
    log = OUT / f'{name}.log'
    stdout = OUT / f'{name}.out'
    if not image.is_file():
        return {'result': 'missing', 'image': str(image)}
    try:
        guest = 'C:\\' + str(image.relative_to(ROOT)).replace('/', '\\')
    except ValueError:
        guest = str(image)
    env = dict(os.environ, NTEMU_DISPLAY=display)
    args = [NTEMU, 'exec', '--instance', instance, '--log', '2', '--trace', log, guest]
    if name == 'display-control':
        args.append('--interactive')
    evidence = {'connected': False, 'windows': [], 'presented': []}
    with stdout.open('wb') as output, socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as events:
        if display == 'x11':
            env['NTEMU_X11_OBSERVER'] = instance + '.maps'
            events.bind(env['NTEMU_X11_OBSERVER'])
            events.setblocking(False)
        with runtime(instance, root=ROOT, env=env):
            try:
                proc = subprocess.run(args, stdout=output, timeout=3)
                result = f'exit {proc.returncode}'
            except subprocess.TimeoutExpired:
                result = 'timeout'
        if display == 'x11':
            while True:
                try:
                    kind, *fields = events.recv(128).split()
                    pid, xid, x, y, width, height = map(int, fields)
                except BlockingIOError:
                    break
                evidence['connected'] = True
                if kind == b'present':
                    if xid not in evidence['presented']:
                        evidence['presented'].append(xid)
                elif kind == b'map':
                    evidence['windows'].append(dict(pid=pid, xid=xid, x=x, y=y, width=width, height=height))
    missing = []
    calls = {}
    status = last = None
    creation = []
    with log.open(errors='replace') as trace:
        for line in trace:
            if line.startswith('[window] ') and len(creation) < 128:
                creation.append(line[9:].strip())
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
    row = {'result': result, 'image': guest, 'status': status, 'last_gui': last,
           'gui_trace_counts': calls, 'unimplemented': missing, 'window_creation': creation}
    # Qt can paint its own glyphs into a DIB, without calling ExtTextOut.
    # Keep attempted stages separate from missing calls and presentation.
    row['font_trace'] = {key: value for key, value in calls.items()
                         if re.search(r'Font|Glyph|TextExtent|CharWidth|CharABC|ExtTextOut', key)}
    if name == 'classes':
        row['completed'] = result == 'exit 0' and 'gui_classes done' in stdout.read_text()
    if display == 'x11':
        row['x11'] = evidence
        # Count the complete trace before bounding the retained artifacts.
        row['truncated'] = []
        for path in (log, stdout):
            if path.stat().st_size > 4 * 1024 * 1024:
                os.truncate(path, 4 * 1024 * 1024)
                row['truncated'].append(path.name)
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--display', choices=('headless', 'x11'), default='headless',
                        help='x11 records native MapNotify events for each isolated display host')
    parser.add_argument('--control', action='store_true', help='include the seamless display probe for three seconds')
    args = parser.parse_args()
    if args.control:
        if args.display != 'x11':
            parser.error('--control requires --display x11')
        APPS['display-control'] = Path(fixture('user_seamless'))
    OUT.mkdir(parents=True, exist_ok=True)
    rows = {}
    with tempfile.TemporaryDirectory(prefix='ntemu-gui-') as tmp:
        for name, image in APPS.items():
            row = rows[name] = collect(name, image, f'{tmp}/{name}', args.display)
            row['display'] = args.display
            extra = ''
            if name == 'cmake-gui' and 'font_trace' in row:
                fonts = row['font_trace']
                extra = f" font_calls={sum(fonts.values())} missing_fonts={','.join(k for k in fonts if k in row['unimplemented']) or '-'}"
            if 'x11' in row:
                evidence = row['x11']
                extra += f" x11_connected={evidence['connected']} mapped={len(evidence['windows'])}"
                extra += f" presented={len(evidence['presented'])}"
            print(f"{name:12} {row['result']:12} status={row.get('status') or '-'} "
                  f"last_gui={row.get('last_gui') or '-'}{extra}")
            if name == 'classes' and row['result'] != 'missing':
                print((OUT / 'classes.out').read_text(errors='replace'), end='')
    (OUT / 'summary.json').write_text(json.dumps(rows, indent=2) + '\n')
    if args.control and not rows['display-control'].get('x11', {}).get('windows'):
        raise SystemExit(f"no MapNotify for seamless control; check DISPLAY and {fixture('user_seamless')}")
    if not rows['classes'].get('completed'):
        raise SystemExit(f'class probe did not complete; see {OUT}/classes.log')
    if any(rows[name]['result'] == 'missing' for name in ('winver', 'notepad', 'charmap', 'regedit')):
        raise SystemExit('missing desktop images; run scripts/extract_rootfs.py to update the rootfs')


if __name__ == '__main__':
    main()
