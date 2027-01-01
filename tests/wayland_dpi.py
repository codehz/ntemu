"""Move real guest windows across isolated headless Sway outputs."""
import json
import os
from pathlib import Path
import subprocess as sp
import tempfile
import time
from paths import NTEMU, fixture


def until(check, label):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        result = check()
        if result:
            return result
        time.sleep(.025)
    raise RuntimeError('timeout: ' + label)


def stop(p):
    if p.poll() is None:
        p.terminate()
        p.wait(timeout=3)


def virtual_pointer(path):
    # A headless seat starts with zero capabilities. Keep a virtual pointer
    # bound so Sway's IPC cursor commands reach the guest via wl_pointer.
    import socket
    import struct
    sock = socket.socket(socket.AF_UNIX)
    sock.connect(str(path))

    def send(obj, opcode, args):
        sock.sendall(struct.pack('II', obj, ((8 + len(args)) << 16) | opcode) + args)

    send(1, 1, struct.pack('I', 2))  # wl_display.get_registry
    send(1, 0, struct.pack('I', 3))  # wl_display.sync
    sock.settimeout(3)
    with sock.makefile('rb') as stream:
        while True:
            obj, opcode, size = struct.unpack('IHH', stream.read(8))
            args = stream.read(size - 8)
            if obj == 3:
                raise RuntimeError('Sway lacks virtual pointer support')
            if obj == 2 and opcode == 0 and args[8:].split(b'\0')[0] == b'zwlr_virtual_pointer_manager_v1':
                send(2, 0, args[:-4] + struct.pack('II', 1, 4))
                send(4, 0, struct.pack('II', 0, 5))
                def click():
                    for state in (1, 0):
                        stamp = int(time.monotonic() * 1000) & 0xffffffff
                        send(5, 2, struct.pack('III', stamp, 0x110, state))
                        send(5, 4, b'')  # frame
                return sock, click


def run(tmp):
    instance = tmp / 'instance'
    env = dict(os.environ, XDG_RUNTIME_DIR=str(tmp), WLR_BACKENDS='headless',
               WLR_RENDERER='pixman', WLR_HEADLESS_OUTPUTS='2', NTEMU_DISPLAY='wayland',
               NTEMU_INSTANCE=str(instance))
    for key in ('DISPLAY', 'WAYLAND_DISPLAY', 'WAYLAND_SOCKET', 'SWAYSOCK', 'I3SOCK'):
        env.pop(key, None)
    config = tmp / 'config'
    config.write_text('''xwayland disable
swaybg_command -
output HEADLESS-1 mode 1280x720 pos 0 0 scale 1
output HEADLESS-2 mode 1920x1080 pos 1280 0 scale 2
default_floating_border none
for_window [app_id="^org.ntemu."] floating enable, border none
workspace 1 output HEADLESS-1
workspace 1
exec echo "$WAYLAND_DISPLAY $SWAYSOCK" > "$XDG_RUNTIME_DIR/ready"
''')
    sway = sp.Popen(['sway', '-c', config], env=env)
    try:
        ready = tmp / 'ready'
        env['WAYLAND_DISPLAY'], env['SWAYSOCK'] = until(
            lambda: ready.exists() and ready.read_text().split(), 'sway startup')
        pointer, click = virtual_pointer(tmp / env['WAYLAND_DISPLAY'])

        def ipc(command):
            args = ['-t', 'get_tree'] if command == 'tree' else [command]
            return json.loads(sp.check_output(['swaymsg', '-r', *args], env=env, timeout=3))

        def windows(node):
            if node.get('app_id', '') and node['app_id'].startswith('org.ntemu.'):
                yield node
            for child in node['nodes'] + node['floating_nodes']:
                yield from windows(child)

        def surface(output):
            for node in ipc('tree')['nodes']:
                if node['name'] == output:
                    for win in windows(node):
                        r = win['rect']
                        if (r['width'], r['height']) == (288, 192):
                            return r

        trace = tmp / 'wayland.log'
        with trace.open('w') as log:
            server = sp.Popen([NTEMU, '--server', instance, str(Path(os.getenv('NTEMU_ROOT') or 'rootfs').resolve())],
                              env=dict(env, WAYLAND_DEBUG='client'), stderr=log)
        try:
            until((instance / 'server.sock').is_socket, 'server startup')
            for name in ('user_dpi', 'user_dpi_pmv2'):
                ipc('focus output HEADLESS-1')
                ipc('output HEADLESS-2 scale 2')
                out = tmp / name
                with out.open('w') as f:
                    guest = sp.Popen([NTEMU, '--log', '0', fixture(name), '96',
                                      '--interactive'], env=env, stdout=f)
                try:
                    until(lambda: 'DPI ready' in out.read_text(), 'guest startup')
                    until(lambda: surface('HEADLESS-1'), 'initial surface')
                    for n, (cmd, dpi) in enumerate((('move container to output HEADLESS-2', 192),
                                                     ('output HEADLESS-2 scale 1.5', 144),
                                                     ('move container to output HEADLESS-1', 96))):
                        start = trace.stat().st_size
                        ipc(cmd)
                        if name == 'user_dpi_pmv2':
                            until(lambda: f'DPI {dpi}\n' in out.read_text(), f'PMv2 {dpi}')
                            size = f', {3*dpi}, {2*dpi}, {12*dpi}, '
                            until(lambda: any('create_buffer(' in line and size in line
                                              for line in trace.read_text()[start:].splitlines()), 'shm ' + size)
                        r = until(lambda: surface('HEADLESS-1' if dpi == 96 else 'HEADLESS-2'), 'logical size')
                        ipc('[app_id="^org.ntemu."] focus')
                        ipc(f"seat seat0 cursor set {r['x']+20} {r['y']+20}")
                        mark = trace.stat().st_size
                        ipc(f"seat seat0 cursor set {r['x']+96} {r['y']+48}")
                        until(lambda: any('wl_pointer#' in line and '96.0' in line and '48.0' in line
                                          for line in trace.read_text()[mark:].splitlines()), 'pointer enter')
                        click()
                        until(lambda: out.read_text().count('DPI hit') == n + 1, 'pointer mapping')
                        print(name, dpi, 'ok')
                    ipc('kill')
                    assert guest.wait(timeout=4) == 0 and name + ' ok' in out.read_text()
                except Exception:
                    print(out.read_text(), trace.read_text()[-2500:])
                    raise
                finally:
                    stop(guest)
        finally:
            stop(server)
            pointer.close()
    finally:
        stop(sway)


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(prefix='ntemu-sway-') as folder:
        run(Path(folder))
