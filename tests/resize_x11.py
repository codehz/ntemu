"""xvfb-run -a -s '-screen 0 3200x2200x24' python3 tests/resize_x11.py"""
import argparse
import ctypes as c
import os
import select
import signal
import socket
import subprocess as sp
import tempfile
import time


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


def sample(win, w, h, scale):
    image = c.c_void_p(x.XGetImage(d, win, 0, 0, w, h, -1, 2))
    if not image:
        raise RuntimeError('XGetImage')
    try:
        def pixel(a, b):
            return x.XGetPixel(image, a, b) & 0xffffff
        # Sample the inner bevel on each side in guest pixels. Top/left
        # are highlights, bottom/right are shadows, not one flat color.
        inset = scale(1)
        return (pixel(scale(56), scale(130)), pixel(scale(230), scale(130)),
                pixel(w - scale(18), h - scale(18)), pixel(w // 2, inset),
                pixel(w // 2, h - 1 - inset), pixel(inset, h // 2), pixel(w - 1 - inset, h // 2),
                x.XGetPixel(image, 0, 0) >> 24, x.XGetPixel(image, w-1, 0) >> 24,
                x.XGetPixel(image, w//2, h//2) >> 24)
    finally:
        x.XDestroyImage(image)


def corners_hit(win, w):
    # Transparency is visual only: both resize corners still own mouse input.
    root = x.XDefaultRootWindow(d)
    def hit(px, py):
        a, b, child = c.c_int(), c.c_int(), c.c_ulong()
        assert x.XTranslateCoordinates(d, win, root, px, py, c.byref(a), c.byref(b), c.byref(child))
        return child.value == win
    return hit(0, 0) and hit(w-1, 0)


def run(dpi, tmp, basic):
    def scale(n):
        return (n * dpi + 48) // 96
    env = dict(os.environ, NTEMU_DISPLAY='x11', NTEMU_X11_DPI=str(dpi), NTEMU_SERVER=tmp+'/s',
               NTEMU_X11_OBSERVER=tmp+'/obs', NTEMU_COLOR_MODE='light')
    if basic:
        env['NTEMU_THEME'] = '1'
    else:
        env.pop('NTEMU_THEME', None)
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as events:
        events.bind(env['NTEMU_X11_OBSERVER'])
        events.settimeout(4)
        guest = sp.Popen(['build/ntemu', '--log', '0', 'build/tests/user_seamless.exe', '--resize-probe'],
                         env=env, stdin=sp.PIPE, stdout=sp.PIPE)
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
                pixels = sample(win, *initial, scale)
                top, bottom, left, right = pixels[3:7]
                if basic:
                    if not all(pixels[3:7]) or pixels[7:] != (0, 0, 255):
                        return False
                elif not (top == left and bottom == right and top > bottom > 0):
                    return False
                return pixels[:3] == (0x305074, 0x35d7ad, 0x1c2740) and corners_hit(win, initial[0])
            wait(ready, 'initial frame')
            reference = sample(win, *initial, scale)
            guest.send_signal(signal.SIGSTOP)
            os.waitpid(guest.pid, os.WUNTRACED)
            ack = sync_request(win)
            # No guest can cover exposed pixels. Shrink, reverse, and grow
            # from different corners; previews may not compound their crops.
            for a, b, w, h in [(80,80,700,480), (160,130,400,270), (16,16,632,410),
                               (16,96,640,330), (90,96,566,330), (90,96,680,460)]:
                w, h = scale(w), scale(h)
                x.XMoveResizeWindow(d, win, scale(a), scale(b), w, h)
                x.XSync(d, 0)
                wait(lambda: sample(win, w, h, scale) == reference and corners_hit(win, w), f'preview {w}x{h}')
                if ack:
                    wait(ack, 'WM sync counter')
                    ack = None
            guest.send_signal(signal.SIGCONT)
            assert select.select([guest.stdout], [], [], 4)[0] and guest.stdout.readline() == b'painting\n'
            # Hold the incomplete tile across several Present cycles.
            time.sleep(.08)
            assert sample(win, w, h, scale) == reference, 'nested DC leaked before EndPaint'
            guest.stdin.write(b'\n')
            guest.stdin.flush()
            # Trigger an actual paint with a different background. Seeing it
            # at the new bottom edge distinguishes final content from preview.
            sp.run(['xdotool', 'key', '--window', str(win), 'a'], check=True)
            wait(lambda: sample(win, w, h, scale)[2] == 0x713d54, 'final frame')
            assert corners_hit(win, w)
            if basic:
                assert sample(win, w, h, scale)[7:] == (0, 0, 255)
            print('X11', dpi, 'preview and final frame ok')
        finally:
            if guest.poll() is None:
                guest.kill()
            guest.wait()


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--basic', action='store_true')
args = parser.parse_args()
for dpi in (96, 144, 192, 288):
    with tempfile.TemporaryDirectory() as folder:
        run(dpi, folder, args.basic)
x.XCloseDisplay(d)
