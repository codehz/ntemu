"""xvfb-run -a -s '-screen 0 1920x1200x24' python3 tests/menu_x11.py"""
from contextlib import ExitStack
import os
import select
import socket
import subprocess as sp
import tempfile
from paths import NTEMU, fixture
from runtime import runtime


def run(dpi, tmp):
    instance = tmp + '/instance'
    env = dict(os.environ, NTEMU_DISPLAY='x11', NTEMU_X11_DPI=str(dpi), NTEMU_X11_OBSERVER=tmp + '/observer')
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as events, ExitStack() as stack:
        events.bind(env['NTEMU_X11_OBSERVER'])
        events.settimeout(4)

        def mapped():
            while True:
                kind, _, xid, _, _, width, _ = events.recv(256).split()
                if kind == b'map':
                    return xid.decode(), int(width)

        stack.enter_context(runtime(instance, env=env))
        guest = sp.Popen([NTEMU, 'exec', '--instance', instance, '--log', '0', fixture('user_menu'),
                          '--interactive'], env=env, stdout=sp.PIPE, bufsize=0)
        try:
            win, width = mapped()
            # Some Xvfb seats clamp pointer motion to the first 1280 pixels.
            sp.run(['xdotool', 'windowmove', '--sync', win, '40', '40'], check=True, timeout=3)

            def pointer(x, y, *actions):
                sp.run(['xdotool', 'mousemove', '--window', win, str(x * width // 520),
                        str(y * width // 520), *actions], check=True, timeout=3)

            def expect(line):
                assert select.select([guest.stdout], [], [], 4)[0], line
                actual = guest.stdout.readline()
                assert actual == line, (actual, line)

            # Hold the button: the child must see the press before release.
            pointer(25, 40, 'click', '1')
            assert mapped()[0] != win
            pointer(350, 200, 'mousedown', '1')
            expect(b'child down\n')
            sp.run(['xdotool', 'mouseup', '1'], check=True)
            expect(b'child up\n')

            # Context popup: send both transitions without a delay.
            pointer(80, 145, 'click', '3')
            assert mapped()[0] != win
            pointer(350, 200, 'mousedown', '1', 'mouseup', '1')
            expect(b'child down\n')
            expect(b'child up\n')

            # Release away from the close button cancels even a fast press.
            pointer(500, 20, 'mousedown', '1')
            pointer(220, 90, 'mouseup', '1')
            pointer(100, 20, 'click', '3')
            assert mapped()[0] != win
            pointer(220, 90, 'click', '1')

            pointer(25, 40, 'click', '1')
            assert mapped()[0] != win
            pointer(500, 20, 'click', '1')
            expect(b'user_menu ok\n')
            assert guest.wait(timeout=4) == 0
            print('X11', dpi, 'menu outside press, release and close ok')
        finally:
            if guest.poll() is None:
                guest.kill()
            guest.wait()


for dpi in (96, 192):
    with tempfile.TemporaryDirectory() as folder:
        run(dpi, folder)
