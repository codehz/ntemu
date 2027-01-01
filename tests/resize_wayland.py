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
from wayland_dpi import virtual_pointer
from paths import NTEMU, fixture
from runtime import runtime


ROOT = Path(os.environ.get('NTEMU_ROOT', 'rootfs')).resolve()
APPS = {
    'user_seamless': [fixture('user_seamless'), '--interactive'],
    'user_dpi_pmv2': [fixture('user_dpi_pmv2'), '192', '--odd'],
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


def inspect_frame(path, scale, probe, settled, mode):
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
        if mode and (pixel(x, y) != bg or pixel(x+w-1, y) != bg):
            return (w, h), 'opaque caption corner'
        if mode == 'composited':
            bottom = y+h-1
            if pixel(x, bottom) != bg or pixel(x+w-1, bottom) != bg:
                return (w, h), 'opaque bottom corner'
            # Screencopy sees the visible stroke, not transparent resize bands.
            fill = pixel(x+w//4, y+round(4*scale))
            edges = (pixel(x, y+h//2), pixel(x+w-1, y+h//2), pixel(x+w//2, bottom))
            if fill == bg or any(p in (bg, fill) for p in edges):
                return (w, h), f'missing frame stroke/fill: {edges}, {fill}'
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
            pad = round(16*scale)  # exclude frame and scrollbar colors
            row = [pixel(x+i, y+round(150*scale)) for i in range(pad, w-pad)]
            # Pixman interpolates at both boundaries of an upscaled 96 DPI
            # buffer. Count the nearest source color, including mixed texels.
            def nearest(p):
                return min(colors, key=lambda c: sum((a-b)**2 for a, b in zip(p, c)))
            row = [p if p in colors else nearest(p) for p in row]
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


def verify_odd_pixels(path, ipc, rect):
    # At 2x the 287x191 guest must occupy 288x192 physical pixels without
    # filtering either stripe. The last column and row follow a partial paint.
    x, y = rect['x'], rect['y']
    red, green, blue = (bytes.fromhex(c) for c in ('ff0000', '00ff00', '0000ff'))

    def check(right):
        with screenshot(path) as (_, _, pixel):
            def at(i, j):
                return pixel(2*x+i, 2*y+j)
            if at(286, 190) != right:
                return False
            assert [at(i, 100) for i in (285, 286, 287)] == [right, right, green]
            assert [at(200, j) for j in (189, 190, 191)] == [right, right, green]
            assert at(287, 191) == green
            assert [at(i, 100) for i in (71, 72, 73)] == [red, green, red]
            assert [at(200, j) for j in (95, 96, 97)] == [right, green, right]
            return True

    until(lambda: check(blue), lambda: 'odd initial frame')
    pointer, _ = virtual_pointer(path)
    with pointer:
        ipc(f'seat seat0 cursor set {x+100} {y+50}')
        until(lambda: check(red), lambda: 'odd partial repaint')
    print('user_dpi_pmv2 192 dpi odd stripes and hover ok')


@contextmanager
def suspended(instance, image):
    # The CLI waits on the control socket; only the runtime's PE host paints.
    def host():
        table = sp.check_output([NTEMU, 'ps', '--instance', instance], text=True, timeout=3)
        pid, = (int(row[2]) for row in (line.split('\t', 3) for line in table.splitlines()[1:])
                if row[3].replace('\\', '/').split('/')[-1].lower() == Path(image).name.lower())
        return pid

    pid = host()
    fd = os.pidfd_open(pid)
    try:
        if host() != pid:
            raise RuntimeError(f'{image} host changed before suspension')
        signal.pidfd_send_signal(fd, signal.SIGSTOP)
        try:
            tasks = Path(f'/proc/{pid}/task')
            until(lambda: all((t / 'stat').read_text().rsplit(')', 1)[1].split()[0] == 'T'
                              for t in tasks.iterdir()), lambda: 'guest SIGSTOP')
            yield
        finally:
            signal.pidfd_send_signal(fd, signal.SIGCONT)
    finally:
        os.close(fd)


def run(tmp, app, scale, mode):
    instance = tmp / 'instance'
    env = dict(os.environ, XDG_RUNTIME_DIR=str(tmp), WLR_BACKENDS='headless',
               WLR_RENDERER='pixman', WLR_HEADLESS_OUTPUTS='1', NTEMU_DISPLAY='wayland',
               NTEMU_COLOR_MODE='light')
    env.pop('NTEMU_FRAME', None)
    if mode == 'composited':
        env['NTEMU_FRAME'] = mode
    if mode:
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
        stack.enter_context(runtime(instance, root=ROOT, env=env))
        guest = start(NTEMU, 'exec', '--instance', instance, '--log', '0', *APPS[app])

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
        if app == 'user_dpi_pmv2':
            rect = next(windows(ipc('-t', 'get_tree')))['rect']
            return verify_odd_pixels(path, ipc, rect)

        def resize(w, h):
            ipc(f'{target} resize set width {w} px height {h} px, move position center')

        def verify(stage, w, h, settled=False):
            expected = (round(w*scale), round(h*scale))
            last = None
            def check():
                nonlocal last
                if guest.poll() is not None:
                    raise RuntimeError(f'{app} exited: {guest.returncode}')
                size, error = last = inspect_frame(path, scale, probe, settled, mode)
                if stage != 'initial' and error and not error.startswith('child half'):
                    raise AssertionError(f'{stage} {size}: {error}')
                # Sway rounds xdg window geometry in logical units before
                # placing the buffer, whose invisible margins are physical.
                tolerance = round(scale) if mode == 'composited' else 0
                return all(abs(a-b) <= tolerance for a, b in zip(size, expected)) and not error
            until(check, lambda: f'{app} {stage}: expected {expected}, saw {last}')
            print(app, scale*96, 'dpi', stage, expected, flush=True)

        # Request the visible size explicitly: the probe creates a 480x320
        # outer window, which includes invisible sizing bands.
        if not probe or mode == 'composited':
            resize(480, 320)
        verify('initial', 480, 320, True)
        with suspended(instance, APPS[app][0]):
            resize(800, 540)
            verify('grow stopped', 800, 540)
            resize(600, 400)
            verify('reverse stopped', 600, 400)
        verify('resumed', 600, 400, True)
        time.sleep(.25)
        verify('settled', 600, 400, True)
        if probe and mode == 'composited':
            rect = next(windows(ipc('-t', 'get_tree')))['rect']
            a, b = rect['x']+72, rect['y']+150
            pointer, click = virtual_pointer(path)
            with pointer:
                def toggle(x, y, color):
                    ipc(f'seat seat0 cursor set {x} {y}')
                    click()
                    def clicked():
                        with screenshot(path) as (_, _, pixel):
                            return pixel(round(a*scale), round(b*scale)) == bytes.fromhex(color)
                    until(clicked, lambda: f'click at {x},{y} after resize')
                toggle(a, b, 'ffcc66')
                # The bottom-left client pixel is cut away by the outline,
                # but remains part of the original rectangular client.
                toggle(rect['x']+1, rect['y']+rect['height']-2, '305074')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--app', choices=APPS, action='append')
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--basic', dest='mode', action='store_const', const='basic')
    modes.add_argument('--composited', dest='mode', action='store_const', const='composited')
    parser.add_argument('--scale', type=float, choices=(1, 1.5, 2, 3), action='append')
    args = parser.parse_args()
    for app in args.app or ['user_seamless']:
        for scale in ([2] if app == 'user_dpi_pmv2' else args.scale or [1, 1.5, 2, 3]):
            with tempfile.TemporaryDirectory(prefix='ntemu-resize-') as folder:
                run(Path(folder), app, scale, args.mode)
