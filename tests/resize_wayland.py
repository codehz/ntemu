"""Exercise native Wayland resize with a suspended guest. Run from repo root."""
import argparse
from contextlib import contextmanager, ExitStack
import json
import mmap
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess as sp
import tempfile
import time


ROOT = Path(os.environ.get('NTEMU_ROOT', 'rootfs')).resolve()
APPS = {
    'user_seamless': ['build/tests/user_seamless.exe', '--interactive'],
    'notepad': [ROOT / 'Windows/System32/notepad.exe'],
    'regedit': [ROOT / 'Windows/regedit.exe'],
}


@contextmanager
def screenshot(path):
    # One connection per shot. Bind screencopy v1 (one mandatory shm offer,
    # no dmabuf negotiation). The private compositor has exactly one output.
    with socket.socket(socket.AF_UNIX) as sock, sock.makefile('rb') as stream, \
            tempfile.TemporaryFile() as backing:
        sock.settimeout(3)
        sock.connect(str(path))

        def send(obj, op, *words, fd=None):
            data = struct.pack(f'={len(words)+2}I', obj, ((8 + 4*len(words)) << 16) | op, *words)
            rights = [] if fd is None else [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack('i', fd))]
            if sock.sendmsg([data], rights) != len(data):
                raise RuntimeError('short Wayland write')

        def event(target):
            while True:
                obj, header = struct.unpack('II', stream.read(8))
                op = header & 65535
                body = stream.read((header >> 16) - 8)
                if obj == 1 and op == 0:
                    raise RuntimeError(f'Wayland error: {body!r}')
                if obj == target:
                    return op, body
                if obj == 3 and target == 2:
                    raise RuntimeError('missing screencopy, shm or output global')

        send(1, 1, 2)  # get_registry
        send(1, 0, 3)  # sync
        wanted = {b'wl_output': 4, b'wl_shm': 5, b'zwlr_screencopy_manager_v1': 6}
        bindings = {}
        while wanted:
            op, body = event(2)
            if op == 0:
                name = body[8:].split(b'\0', 1)[0]
                if name in wanted:
                    # Reuse global's padded name and interface, replacing version.
                    args = struct.unpack(f'{len(body)//4}I', body)
                    bindings[wanted.pop(name)] = args[:-1]
        for obj in sorted(bindings):
            send(2, 0, *bindings[obj], 1, obj)
        send(6, 0, 7, 0, 4)  # capture_output, no cursor
        flags = 0
        while True:
            op, body = event(7)
            if op == 0:  # buffer
                fmt, width, height, stride = struct.unpack('4I', body)
                if fmt not in (0, 1, 0x34324241, 0x34324258):
                    raise RuntimeError(f'unsupported shm format {fmt:#x}')
                size = stride * height
                backing.truncate(size)
                send(5, 0, 8, size, fd=backing.fileno())
                send(8, 0, 9, 0, width, height, stride, fmt)
                send(7, 0, 9)  # copy
            elif op == 1:
                flags, = struct.unpack('I', body)
            elif op == 2:  # ready
                break
            elif op == 3:
                raise RuntimeError('screencopy failed')
        with mmap.mmap(backing.fileno(), size, access=mmap.ACCESS_READ) as data:
            def pixel(x, y):
                row = height - 1 - y if flags & 1 else y
                offset = row * stride + x * 4
                rgb = data[offset:offset+3]
                return rgb[::-1] if fmt in (0, 1) else rgb
            yield width, height, pixel


def inspect_frame(path, scale, probe, settled, basic):
    with screenshot(path) as (width, height, pixel):
        # No compositor decorations, wallpaper or other visible windows. Find
        # both edges independently of IPC geometry, avoiding rounded corners.
        bg = pixel(0, 0)
        def span(length, sample):
            lo = next((i for i in range(length) if sample(i) != bg), length)
            hi = next((i+1 for i in reversed(range(length)) if sample(i) != bg), 0)
            return lo, hi - lo

        x, w = span(width, lambda i: pixel(i, height//2))
        y, h = span(height, lambda i: pixel(x+w//2, i))
        if w <= 0 or h <= 0:
            return (0, 0), 'no visible window'
        if basic and (pixel(x, y) != bg or pixel(x+w-1, y) != bg):
            return (w, h), 'opaque Basic caption corner'
        samples = [pixel(x+w*i//40, y+h*j//30) for j in range(8, 26) for i in range(3, 38)]
        if not probe:
            # Both stock programs have large white document/tree panes.
            white = sum(min(p) >= 250 for p in samples)
            return (w, h), '' if white > len(samples)//2 else f'white samples={white}'

        # RGB equivalents of the frame and both halves of the child COLORREFs.
        colors = [bytes.fromhex(c) for c in ('1c2740', '305074', '35d7ad')]
        counts = [samples.count(c) for c in colors]
        if min(counts) < 10 or sum(counts) < len(samples)*.85:
            return (w, h), f'frame/tile samples={counts}/{len(samples)}'
        if settled:
            # A stretched preview is not a repaint: the child stays 240x120.
            row = [pixel(x+i, y+round(150*scale)) for i in range(w)]
            halves = [row.count(c) for c in colors[1:]]
            if any(abs(n-120*scale) > 2 for n in halves):
                return (w, h), f'child half widths={halves}'
        return (w, h), ''


def until(check, label):
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        result = check()
        if result:
            return result
        time.sleep(.025)
    raise RuntimeError('timeout: ' + label())


@contextmanager
def process(args, env):
    p = sp.Popen(args, env=env)
    try:
        yield p
    finally:
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=3)
            except sp.TimeoutExpired:
                p.kill()
                p.wait()


def run(tmp, app, scale, basic):
    env = dict(os.environ, XDG_RUNTIME_DIR=str(tmp), WLR_BACKENDS='headless',
               WLR_RENDERER='pixman', WLR_HEADLESS_OUTPUTS='1', NTEMU_DISPLAY='wayland',
               NTEMU_SERVER=str(tmp / 'nt.sock'), NTEMU_COLOR_MODE='light')
    if basic:
        env['NTEMU_THEME'] = '1'
    else:
        env.pop('NTEMU_THEME', None)
    for key in ('DISPLAY', 'WAYLAND_DISPLAY', 'WAYLAND_SOCKET', 'SWAYSOCK', 'I3SOCK'):
        env.pop(key, None)
    config = tmp / 'config'
    config.write_text(f'''xwayland disable
swaybg_command -
output HEADLESS-1 mode {round(1120*scale)}x{round(760*scale)} scale {scale}
default_floating_border none
for_window [app_id="^org.ntemu."] floating enable, border none
for_window [title="^ntemu - palette$"] move scratchpad
exec echo "$WAYLAND_DISPLAY $SWAYSOCK" > "$XDG_RUNTIME_DIR/ready"
''')
    probe = app == 'user_seamless'
    with ExitStack() as stack:
        def start(*args):
            return stack.enter_context(process(args, env))

        start('sway', '-c', config)
        ready = tmp / 'ready'
        env['WAYLAND_DISPLAY'], env['SWAYSOCK'] = until(
            lambda: ready.exists() and ready.read_text().split(), lambda: 'Sway startup')
        path = tmp / env['WAYLAND_DISPLAY']
        start('build/ntemu', '--server', env['NTEMU_SERVER'], ROOT)
        until(lambda: Path(env['NTEMU_SERVER']).is_socket(), lambda: 'server startup')
        guest = start('build/ntemu', '--log', '0', *APPS[app])

        def ipc(*args):
            return json.loads(sp.check_output(['swaymsg', '-r', *args], env=env, timeout=3))

        def windows(node):
            if (node.get('app_id') or '').startswith('org.ntemu.') and node.get('visible'):
                if not probe or 'press a key' in (node.get('name') or ''):
                    yield node
            for child in node['nodes'] + node['floating_nodes']:
                yield from windows(child)

        win = until(lambda: next(windows(ipc('-t', 'get_tree')), None), lambda: app + ' window')
        target = f"[con_id={win['id']}]"
        ipc(target + ' focus, move position center')

        def resize(w, h):
            ipc(f'{target} resize set width {w} px height {h} px, move position center')

        def verify(stage, w, h, settled=False):
            expected = (round(w*scale), round(h*scale))
            last = None
            def check():
                nonlocal last
                if guest.poll() is not None:
                    raise RuntimeError(f'{app} exited: {guest.returncode}')
                size, error = last = inspect_frame(path, scale, probe, settled, basic)
                if stage != 'initial' and error and not error.startswith('child half'):
                    raise AssertionError(f'{stage} {size}: {error}')
                return size == expected and not error
            until(check, lambda: f'{app} {stage}: expected {expected}, saw {last}')
            print(app, scale*96, 'dpi', stage, expected, flush=True)

        if not probe:
            resize(480, 320)
        verify('initial', 480, 320, True)
        guest.send_signal(signal.SIGSTOP)
        try:
            until(lambda: os.waitid(os.P_PID, guest.pid, os.WSTOPPED | os.WNOHANG),
                  lambda: 'guest SIGSTOP')
            resize(800, 540)
            verify('grow stopped', 800, 540)
            resize(600, 400)
            verify('reverse stopped', 600, 400)
        finally:
            guest.send_signal(signal.SIGCONT)
        verify('resumed', 600, 400, True)
        time.sleep(.25)
        verify('settled', 600, 400, True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--app', choices=APPS, action='append')
    parser.add_argument('--basic', action='store_true')
    parser.add_argument('--scale', type=float, choices=(1, 1.5, 2, 3), action='append')
    args = parser.parse_args()
    for app in args.app or ['user_seamless']:
        for scale in args.scale or [1, 1.5, 2, 3]:
            with tempfile.TemporaryDirectory(prefix='ntemu-resize-') as folder:
                run(Path(folder), app, scale, args.basic)
