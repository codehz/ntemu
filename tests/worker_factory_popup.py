#!/usr/bin/env python3
"""Private Notepad Views benchmark. Requires Xvfb, xcompmgr, xdotool, python-xlib, Pillow.

python3 tests/worker_factory_popup.py --restarts 3 --repeats 10 --smoke
Times include XTEST dispatch through first observation, not physical scanout.
"""
import argparse
from contextlib import ExitStack, contextmanager
import math
import os
from pathlib import Path
import select
import signal
import statistics
import subprocess as sp
import sys
import tempfile
from time import monotonic, sleep

from Xlib import X, display, error
from Xlib.ext import xtest
from PIL import Image, ImageChops

from paths import BUILD, NTEMU

SYSROOT = Path(__file__).resolve().parents[1]


def until(check, label, timeout=6, interval=.01):
    end = monotonic() + timeout
    while monotonic() < end:
        result = check()
        if result:
            return result
        if interval:
            sleep(interval)
    raise TimeoutError(label)


@contextmanager
def process(env, *args, pass_fds=()):
    child = sp.Popen(args, env=env, start_new_session=True, pass_fds=pass_fds,
                     stdin=sp.DEVNULL, stdout=sp.DEVNULL)
    try:
        yield child
    finally:
        for sig in (signal.SIGTERM, signal.SIGKILL):
            try:
                os.killpg(child.pid, sig)
            except ProcessLookupError:
                break
            try:
                child.wait(timeout=1)
                break
            except sp.TimeoutExpired:
                continue
        child.wait(timeout=1)


class Display:
    def __init__(self, connection, env):
        self.conn = connection
        self.root = connection.screen().root
        self.env = env
        self.title = self.atom(b'_NET_WM_NAME')
        self.compositor = self.atom(b'_NET_WM_CM_S0')

    def atom(self, name):
        return self.conn.intern_atom(name.decode())

    def tool(self, *args):
        sp.run(['xdotool', *map(str, args)], env=self.env, check=True, timeout=4)

    def windows(self):
        for w in reversed(self.root.query_tree().children):
            try:
                g = w.get_geometry()
                if w.get_attributes().map_state == X.IsViewable:
                    yield w, g
            except (error.BadWindow, error.BadDrawable):
                continue  # transient windows can vanish between requests

    def named(self, text):
        for w, _ in self.windows():
            try:
                prop = w.get_full_property(self.title, X.AnyPropertyType)
            except error.BadWindow:
                continue
            if prop and text.encode() in prop.value:
                return w.id

    def popup(self):
        for w, g in self.windows():
            if (abs(g.x - 1024) <= 24 and abs(g.y - 116) <= 20 and
                    abs(g.width - 256) <= 24 and abs(g.height - 415) <= 32):
                return w, g

    def image(self, x, y, width, height):
        reply = self.root.get_image(x, y, width, height, X.ZPixmap, 0xffffffff)
        return Image.frombytes('RGB', (width, height), reply.data, 'raw', 'BGRX')

    def click(self, x, y):
        xtest.fake_input(self.conn, X.MotionNotify, x=x, y=y)
        pos = self.root.query_pointer()
        if (pos.root_x, pos.root_y) != (x, y):
            raise RuntimeError(f'pointer clamped at {pos.root_x},{pos.root_y}')
        start = monotonic()
        for event in (4, 5):  # ButtonPress, ButtonRelease
            xtest.fake_input(self.conn, event, 1)
        self.conn.flush()
        return start

    def show(self, args):
        if self.popup():
            raise RuntimeError('stale popup before click')
        # Inside the label column, away from toolbar hover and popup edges.
        def strip():
            return self.image(1096, 140, 136, 96).convert('L')

        before = strip()
        start = self.click(*args.button)
        print(f'click_us={int(start * 1e6)}', flush=True)
        win, geometry = until(self.popup, 'Views map', interval=.001)
        mapped = monotonic()

        def painted():
            current = strip()
            delta = ImageChops.difference(before, current)
            # Require fresh dark text on a light field, not a blank first frame.
            return (sum(current.histogram()[200:]) > 3000 and
                    sum(ImageChops.subtract(before, current).histogram()[80:]) > 60 and
                    sum(delta.histogram()[32:]) > 120)

        until(painted, 'visible popup labels', interval=.001)
        visible = monotonic()
        if args.capture:
            self.image(0, 0, 1280, 1024).save(BUILD / 'worker-popup.png')
        if not any(w == win for w, _ in self.windows()):
            raise RuntimeError('popup disappeared before paint')
        return geometry, before, (1000 * (mapped - start), 1000 * (visible - start))

    def dismiss(self, before):
        until(lambda: not self.popup(), 'Views unmap')
        until(lambda: self.image(1096, 140, 136, 96).convert('L').tobytes() == before.tobytes(),
              'restored dialog pixels')
        # Start a new click, not a double click on the same toolbar button.
        sleep(.52)

    def smoke(self, args, folder, dialog):
        colors = [(241, 17, 123), (13, 209, 97)]
        folder.mkdir()
        for n, color in enumerate(colors):
            Image.new('RGB', (240, 160), color).save(folder / f'sample{n}.bmp')
        old = self.image(310, 70, 540, 46)
        self.tool('key', 'alt+n', 'ctrl+a')
        self.tool('type', '--delay', 12, r'C:\Users\Administrator\Documents\pictures\*.bmp')
        self.tool('key', 'Return')
        until(lambda: ImageChops.difference(old, self.image(310, 70, 540, 46)).getbbox(),
              'directory combo change')
        sleep(.4)
        if self.named(dialog) is None:
            raise RuntimeError('navigation closed dialog')
        g, _, _ = self.show(args)
        self.click(g.x + 100, g.y + args.thumbnail_y)
        until(lambda: not self.popup(), 'thumbnail menu selection')

        def decoded():
            pixels = self.image(220, 150, 950, 480).tobytes()
            return all(pixels.count(bytes(c)) > 1500 for c in colors)

        until(decoded, 'both bitmap previews', timeout=8, interval=.1)
        if args.capture:
            self.image(0, 0, 1280, 1024).save(BUILD / 'worker-previews.png')
        print(dialog, 'directory and thumbnails OK', flush=True)


def session(args, dialog, shortcut, restart, samples):
    with tempfile.TemporaryDirectory(prefix='wf-', dir='/tmp') as tmp, ExitStack() as stack:
        instance = Path(tmp) / 'instance'
        env = dict(os.environ, NTEMU_INSTANCE=str(instance), NTEMU_DISPLAY='x11',
                   NTEMU_X11_DPI='192', NTEMU_THEME='1', NTEMU_FRAME='composited',
                   NTEMU_COLOR_MODE='light')
        for key in ('NTEMU_X11_OBSERVER', 'WAYLAND_DISPLAY', 'DISPLAY'):
            env.pop(key, None)
        read_fd, write_fd = os.pipe()
        with os.fdopen(read_fd, 'rb') as pipe, os.fdopen(write_fd, 'wb'):
            stack.enter_context(process(env, 'Xvfb', '-displayfd', str(write_fd), '-screen',
                                        '0', '1280x1024x24', '-dpi', '192', '-nolisten', 'tcp',
                                        '-noreset', pass_fds=(write_fd,)))
            if not select.select([pipe], [], [], 5)[0]:
                raise TimeoutError('Xvfb startup')
            env['DISPLAY'] = ':' + str(int(os.read(read_fd, 32)))
        conn = display.Display(env['DISPLAY'])
        stack.callback(conn.close)
        d = Display(conn, env)
        stack.enter_context(process(env, 'xcompmgr', '-n'))
        until(lambda: conn.get_selection_owner(d.compositor), 'compositor')
        root = Path(env.get('NTEMU_ROOT') or SYSROOT / 'rootfs').resolve()
        stack.enter_context(process(env, NTEMU + '-runtime', '--instance', instance, '--root', root))
        until((instance / 'control.sock').is_socket, 'runtime startup', timeout=30)
        # Measure the classic toolbar, not the DirectUI picker. Omit the
        # modern prerequisite only in this disposable instance.
        system = instance / 'rootfs/Windows/System32'
        for dll in system.iterdir():
            if dll.name.lower() == 'shellstyle.dll':
                dll.unlink()
                break
        stack.enter_context(process(env, NTEMU, 'exec', '--instance', instance, '--log', '0', r'C:\Windows\System32\notepad.exe'))
        try:
            main = until(lambda: d.named('记事本'), 'Notepad', timeout=30)
            d.tool('windowfocus', main)
            sleep(.5)
            d.tool('key', shortcut)
            win = until(lambda: d.named(dialog), dialog, timeout=15)
            d.tool('windowmove', win, 0, 0, 'windowfocus', win)
            until(lambda: any(w.id == win and g.x == g.y == 0 for w, g in d.windows()), 'origin')
            sleep(.7)
            for i in range(args.repeats):
                g, baseline, times = d.show(args)
                d.tool('key', 'Escape')
                d.dismiss(baseline)
                phase = 'warm' if i else 'cold'
                samples[phase].append(times)
                print(f'{dialog} session={restart} click={i+1} {phase} '
                      f'{g.width}x{g.height}+{g.x}+{g.y} map={times[0]:.3f}ms '
                      f'visible={times[1]:.3f}ms', flush=True)
            if args.smoke and restart == 1:
                d.smoke(args, instance / 'rootfs/Users/Administrator/Documents/pictures', dialog)
            d.tool('key', 'Escape')
            until(lambda: not d.named(dialog), 'dialog close')
            d.tool('key', 'alt+F4')
        except Exception:
            path = BUILD / f'wf-{dialog}-{restart}-{os.getpid()}.png'
            d.image(0, 0, 1280, 1024).save(path)
            print('failure screenshot:', path, file=sys.stderr)
            raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--capture', action='store_true', help='save evidence in the build directory')
    parser.add_argument('--repeats', type=int, default=30, help='clicks per session including cold')
    parser.add_argument('--restarts', type=int, default=1, help='fresh sessions per dialog')
    # Classic 192-DPI picker: the small View strip retains its native size.
    parser.add_argument('--button', type=int, nargs=2, default=(1106, 89))
    parser.add_argument('--smoke', action='store_true')
    parser.add_argument('--thumbnail-y', type=int, default=28, help='row center relative to popup')
    args = parser.parse_args()
    if min(args.repeats, args.restarts) < 1:
        parser.error('counts must be positive')
    for dialog, shortcut in [('另存为', 'ctrl+s'), ('打开', 'ctrl+o')]:
        samples = {'cold': [], 'warm': []}
        for restart in range(1, args.restarts + 1):
            session(args, dialog, shortcut, restart, samples)
        samples['all'] = samples['cold'] + samples['warm']
        for phase, rows in samples.items():
            for metric, values in zip(('map', 'visible'), zip(*rows)):
                p95 = sorted(values)[math.ceil(.95 * len(values)) - 1]
                print(f'{dialog} {phase} {metric} n={len(rows)} ms '
                      f'median={statistics.median(values):.3f} p95={p95:.3f} max={max(values):.3f}')
                if metric == 'visible' and p95 >= 250:
                    raise RuntimeError(f'{dialog} {phase} p95 exceeded 250 ms')


if __name__ == '__main__':
    main()
