"""xvfb-run -a -s '-screen 0 3200x2200x24' python3 tests/resize_x11.py"""
import argparse
from contextlib import ExitStack
import ctypes as c
import os
import select
import socket
import subprocess as sp
import tempfile
import time
from paths import NTEMU, fixture
from resize_wayland import suspended
from runtime import disable_themes, runtime


class Message(c.Structure):
    _fields_ = [('type', c.c_int), ('serial', c.c_ulong), ('send_event', c.c_int),
                ('display', c.c_void_p), ('window', c.c_ulong), ('message_type', c.c_ulong),
                ('format', c.c_int), ('data', c.c_long * 5), ('pad', c.c_long * 24)]


x = c.CDLL('libX11.so.6')
x.XOpenDisplay.restype = x.XGetImage.restype = c.c_void_p
x.XGetPixel.restype = c.c_ulong
d = c.c_void_p(x.XOpenDisplay(None))
if not d:
    raise RuntimeError('run under Xvfb')


def wait(check, label):
    deadline = time.monotonic() + 3
    while not check():
        if time.monotonic() > deadline:
            raise RuntimeError(label)
        time.sleep(.01)


def sync_request(win):
    def atom(name):
        return x.XInternAtom(d, name, 0)

    value = c.POINTER(c.c_ulong)()
    count, rest, kind, fmt = c.c_ulong(), c.c_ulong(), c.c_ulong(), c.c_int()
    x.XGetWindowProperty(d, win, atom(b'_NET_WM_SYNC_REQUEST_COUNTER'), 0, 1, 0, 6,
                         c.byref(kind), c.byref(fmt), c.byref(count), c.byref(rest), c.byref(value))
    if not count.value:
        return None  # optional xcb-sync build / X server without SYNC
    counter = value[0]
    x.XFree(value)
    ext = c.CDLL('libXext.so.6')
    major, minor = c.c_int(), c.c_int()
    assert ext.XSyncInitialize(d, c.byref(major), c.byref(minor))
    event = Message(type=33, display=d, window=win, message_type=atom(b'WM_PROTOCOLS'), format=32)
    event.data[:] = (atom(b'_NET_WM_SYNC_REQUEST'), 0, 42, 1, 0)
    x.XSendEvent(d, win, 0, 0, c.byref(event))

    def acknowledged():
        value = (c.c_uint * 2)()
        assert ext.XSyncQueryCounter(d, counter, c.byref(value))
        return tuple(value) == (1, 42)
    return acknowledged


def sample(win, w, h, scale, composited):
    image = c.c_void_p(x.XGetImage(d, win, 0, 0, w, h, -1, 2))
    if not image:
        raise RuntimeError('XGetImage')
    try:
        def pixel(a, b):
            return x.XGetPixel(image, a, b) & 0xffffff
        content = (pixel(scale(56), scale(130)), pixel(scale(230), scale(130)),
                   pixel(w - scale(18), h - scale(18)))
        if composited:
            # Scale the 96-DPI sizing band before subtracting the device stroke.
            thickness = scale(1)
            margin = scale(8) - thickness
            def alpha(a, b):
                return x.XGetPixel(image, a, b) >> 24
            left, right, bottom = margin, w-1-margin, h-1-margin
            clear = [(a, b) for a in (left, right) for b in (0, bottom)]
            for i in range(margin):
                clear.extend(((i, h//2), (w-1-i, h//2), (w//2, h-1-i)))
            stroke = [(a, b) for i in range(thickness) for a, b in
                      ((left+i, h//2), (right-i, h//2), (w//2, bottom-i), (w//2, i))]
            fill = pixel(w//4, scale(4))
            return content + (all(alpha(*p) == 0 for p in clear),
                              all(x.XGetPixel(image, *p) == 0x662f2f2f for p in stroke),
                              bool(fill and alpha(w//4, scale(4)) == 255),
                              alpha(w//2, h//2) == 255)
        # Sample the inner bevel on each side in guest pixels. Top/left
        # are highlights, bottom/right are shadows, not one flat color.
        inset = scale(1)
        return content + (pixel(w // 2, inset), pixel(w // 2, h - 1 - inset),
                          pixel(inset, h // 2), pixel(w - 1 - inset, h // 2),
                          x.XGetPixel(image, 0, 0) >> 24, x.XGetPixel(image, w-1, 0) >> 24,
                          x.XGetPixel(image, w//2, h//2) >> 24,
                          x.XGetPixel(image, 0, h-1) >> 24, x.XGetPixel(image, w-1, h-1) >> 24)
    finally:
        x.XDestroyImage(image)


def corners_hit(win, w, h):
    # Transparency is visual only: all resize corners still own mouse input.
    root = x.XDefaultRootWindow(d)
    def hit(px, py):
        a, b, child = c.c_int(), c.c_int(), c.c_ulong()
        assert x.XTranslateCoordinates(d, win, root, px, py, c.byref(a), c.byref(b), c.byref(child))
        return child.value == win
    return all(hit(a, b) for a in (0, w-1) for b in (0, h-1))


def run(dpi, tmp, mode):
    composited = mode == 'composited'
    def capture(w, h):
        return sample(win, w, h, scale, composited)

    def scale(n):
        return (n * dpi + 48) // 96
    instance = tmp + '/instance'
    env = dict(os.environ, NTEMU_DISPLAY='x11', NTEMU_X11_DPI=str(dpi),
               NTEMU_X11_OBSERVER=tmp+'/obs', NTEMU_COLOR_MODE='light')
    env.pop('NTEMU_FRAME', None)
    if mode in ('composited', 'fallback'):
        env['NTEMU_FRAME'] = 'composited'
    if not mode:
        disable_themes(instance)
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as events, ExitStack() as stack:
        events.bind(env['NTEMU_X11_OBSERVER'])
        events.settimeout(4)
        stack.enter_context(runtime(instance, env=env))
        args = [NTEMU, 'exec', '--instance', instance, '--log', '0', fixture('user_seamless'), '--resize-probe']
        if composited:
            args.append('--composited')
        guest = sp.Popen(args, env=env, stdin=sp.PIPE, stdout=sp.PIPE)
        try:
            windows = {}
            while len(windows) < 2:
                kind, pid, xid, left, top, width, height = events.recv(256).split()
                if kind == b'map':
                    windows[int(width)] = int(xid)
            win = windows[scale(480)]
            x.XRaiseWindow(d, win)
            initial = (scale(480), scale(320))
            def ready():
                pixels = capture(*initial)
                top, bottom, left, right = pixels[3:7]
                if composited:
                    if not all(pixels[3:]):
                        return False
                elif mode:
                    if not all(pixels[3:7]) or pixels[7:] != (0, 0, 255, 255, 255):
                        return False
                elif not (top == left and bottom == right and top > bottom > 0):
                    return False
                return pixels[:3] == (0x305074, 0x35d7ad, 0x1c2740) and corners_hit(win, *initial)
            wait(ready, 'initial frame')
            # After a host-only move the new caption overlaps the old client.
            # Right-click must agree with the guest's themed WM_NCHITTEST.
            if mode and dpi in (96, 192):
                for top in (180, 80):
                    sp.run(['xdotool', 'windowmove', str(win), str(scale(80)), str(scale(top)),
                            'mousemove', '--window', str(win), str(scale(140)), str(scale(18)),
                            'click', '3'], check=True)
                    assert select.select([guest.stdout], [], [], 2)[0], 'missing caption menu'
                    assert guest.stdout.readline() == b'caption menu\n'
            if composited and dpi == 96:
                w, h = initial
                for hit, (a, b) in enumerate([(1, h//2), (w-2, h//2), (w//2, 1), (1, 1),
                                              (w-2, 1), (w//2, h-2), (1, h-2), (w-2, h-2)], 10):
                    sp.run(['xdotool', 'mousemove', '--window', str(win), str(a), str(b),
                            'click', '1'], check=True)
                    assert select.select([guest.stdout], [], [], 2)[0], f'missing hit {hit}'
                    assert guest.stdout.readline() == f'hit {hit}\n'.encode()
            reference = capture(*initial)
            with suspended(instance, fixture('user_seamless')):
                ack = sync_request(win)
                # No guest can cover exposed pixels. Shrink, reverse, and grow
                # from different corners; previews may not compound their crops.
                for a, b, w, h in [(80,80,700,480), (160,130,400,270), (16,16,632,410),
                                   (16,96,640,330), (90,96,566,330), (90,96,680,460)]:
                    w, h = scale(w), scale(h)
                    x.XMoveResizeWindow(d, win, scale(a), scale(b), w, h)
                    x.XSync(d, 0)
                    wait(lambda: capture(w, h) == reference and corners_hit(win, w, h), f'preview {w}x{h}')
                    if ack:
                        wait(ack, 'WM sync counter')
                        ack = None
            assert select.select([guest.stdout], [], [], 4)[0] and guest.stdout.readline() == b'painting\n'
            # Hold the incomplete tile across several Present cycles.
            time.sleep(.08)
            assert capture(w, h) == reference, 'nested DC leaked before EndPaint'
            guest.stdin.write(b'\n')
            guest.stdin.flush()
            # Trigger an actual paint with a different background. Seeing it
            # at the new bottom edge distinguishes final content from preview.
            sp.run(['xdotool', 'key', '--window', str(win), 'a'], check=True)
            # The child redraw follows the background change. Don't take the
            # intervening solid-color frame as our restore reference.
            wait(lambda: capture(w, h)[:3] == (0x305074, 0x35d7ad, 0x713d54), 'final frame')
            assert corners_hit(win, w, h)
            if composited:
                assert all(capture(w, h)[3:]), 'final composited frame'
            elif mode:
                assert capture(w, h)[7:] == (0, 0, 255, 255, 255)
            # A WM may change just the state, without a ConfigureNotify.
            # Inspect actual presented edges, including composited alpha.
            restored = capture(w, h)
            state = x.XInternAtom(d, b'_NET_WM_STATE', 0)
            atoms = (c.c_ulong * 2)(x.XInternAtom(d, b'_NET_WM_STATE_MAXIMIZED_VERT', 0),
                                    x.XInternAtom(d, b'_NET_WM_STATE_MAXIMIZED_HORZ', 0))
            x.XChangeProperty(d, win, state, 4, 32, 0, atoms, 2)  # XA_ATOM

            def maximized():
                image = c.c_void_p(x.XGetImage(d, win, 0, 0, w, h, -1, 2))
                try:
                    return all(x.XGetPixel(image, a, b) == 0xff713d54
                               for a in (0, w-1) for b in (scale(24), h//2, h-1))
                finally:
                    x.XDestroyImage(image)

            wait(maximized, 'maximized client edges')
            x.XDeleteProperty(d, win, state)
            wait(lambda: capture(w, h) == restored, 'restored frame')
            print('X11', dpi, 'preview and final frame ok')
        finally:
            if guest.poll() is None:
                guest.kill()
            guest.wait()


parser = argparse.ArgumentParser(description=__doc__)
modes = parser.add_mutually_exclusive_group()
modes.add_argument('--basic', dest='mode', action='store_const', const='basic')
modes.add_argument('--composited', dest='mode', action='store_const', const='composited',
                   help='requires a running X compositor')
modes.add_argument('--fallback', dest='mode', action='store_const', const='fallback',
                   help='request composited without an X compositor and expect Basic')
args = parser.parse_args()
for dpi in (96, 144, 192, 288):
    with tempfile.TemporaryDirectory() as folder:
        run(dpi, folder, args.mode)
x.XCloseDisplay(d)
