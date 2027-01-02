import errno
import os
from pathlib import Path
import re
import select
import signal
import subprocess
import sys
import termios
import time


class Screen:
    """Only ASCII cells and cursor operations used by this non-wrapping probe."""

    def __init__(self, master):
        self.master = master
        self.rows = []
        self.x = self.y = 0
        self.visible = True
        self.pending = b''
        self.resize(84, 24)

    def resize(self, width, height):
        termios.tcsetwinsize(self.master, (height, width))
        self.width = width
        self.rows = [row.ljust(width) for row in self.rows] + [' ' * width] * (height - len(self.rows))

    def feed(self, chunk, send):
        # Keep incomplete CSI and OSC (title) sequences across PTY reads.
        data = self.pending + chunk
        i = 0
        while i < len(data):
            c = data[i]
            if c == 27:
                match = re.match(rb'\x1b(?:\] .*? (?:\x07|\x1b\\)|\[ ([0-?]*) [ -/]* ([@-~])|[^\[\]])',
                                 data[i:], re.X | re.S)
                if not match:
                    break
                if match[1] is not None:
                    self.csi(match[1], match[2], send)
                i += match.end()
                continue
            if c == 13:
                self.x = 0
            elif c == 10:
                self.y = min(self.y + 1, len(self.rows) - 1)
            elif c == 8:
                self.x = max(0, self.x - 1)
            elif 32 <= c < 127:
                row = self.rows[self.y]
                self.rows[self.y] = row[:self.x] + chr(c) + row[self.x + 1:]
                self.x = min(self.x + 1, self.width - 1)
            i += 1
        self.pending = data[i:]

    def csi(self, args, op, send):
        if args == b'?25' and op in (b'h', b'l'):
            self.visible = op == b'h'
        elif args == b'6' and op == b'n':
            send(f'\x1b[{self.y + 1};{self.x + 1}R'.encode())
        elif op in b'HfABCDGXKJ' and re.fullmatch(rb'[0-9;]*', args):
            params = [int(p or 0) for p in args.split(b';')] + [0]
            n = params[0] or 1
            if op in b'Hf':
                self.y, self.x = n - 1, (params[1] or 1) - 1
            elif op == b'G':
                self.x = n - 1
            elif op in b'AB':
                self.y += n if op == b'B' else -n
            elif op in b'CD':
                self.x += n if op == b'C' else -n
            elif op == b'X':
                row = self.rows[self.y]
                end = min(self.width, self.x + n)
                self.rows[self.y] = row[:self.x].ljust(end) + row[end:]
            elif op == b'K' or (op == b'J' and params[0] <= 2):
                start, end = (self.x if not params[0] else 0), (self.x + 1 if params[0] == 1 else self.width)
                row = self.rows[self.y]
                self.rows[self.y] = row[:start].ljust(end) + row[end:]
                if op == b'J':
                    for y in range(len(self.rows)):
                        if (y < self.y and params[0] != 0) or (y > self.y and params[0] != 1):
                            self.rows[y] = ' ' * self.width
            self.x = max(0, min(self.x, self.width - 1))
            self.y = max(0, min(self.y, len(self.rows) - 1))


def exercise(proc, master, screen):
    stderr = proc.stderr.fileno()
    streams = [master, stderr]
    data = {master: bytearray(), stderr: bytearray()}
    deadline = time.monotonic() + 20

    def send(keys):
        if os.write(master, keys) != len(keys):
            raise RuntimeError('short PTY write')

    def wait(fd, description, ready_state):
        while not ready_state():
            remaining = deadline - time.monotonic()
            ready = select.select(streams, [], [], remaining)[0] if remaining > 0 and fd in streams else []
            if not ready:
                rows = {y: row.rstrip() for y, row in enumerate(screen.rows) if row.strip()}
                raise RuntimeError(f'expected {description}, cursor=({screen.x},{screen.y}), '
                                   f'visible={screen.visible}, rows={rows!r}, PTY={data[master][-512:]!r}, '
                                   f'stderr={data[stderr][-512:]!r}')
            for source in ready:
                try:
                    chunk = os.read(source, 4096)
                except OSError as exc:
                    if source != master or exc.errno != errno.EIO:
                        raise
                    chunk = b''  # Linux PTY slave closed.
                if not chunk:
                    streams.remove(source)
                    continue
                data[source].extend(chunk)
                if source == master:
                    del data[master][:-512]
                    screen.feed(chunk, send)

    def marker(token):
        wait(stderr, token, lambda: token in data[stderr])
        del data[stderr][:data[stderr].index(token) + len(token)]

    def expect(rows, cursor):
        wait(master, f'{rows!r} and visible cursor at {cursor}',
             lambda: screen.visible and (screen.x, screen.y) == cursor and
             all(screen.rows[y].rstrip() == text for y, text in rows.items()))

    marker(b'tty:resize\n')
    expect({1: '  VIEW', 3: '    TTY'}, (7, 3))
    screen.resize(100, 30)
    # start_new_session leaves the test PTY without a foreground group.
    proc.send_signal(signal.SIGWINCH)
    marker(b'tty:idle\n')
    expect({26: ' ' * 90 + 'NEW'}, (93, 26))
    send(b'\x03')
    marker(b'tty:line\n')
    send(b'z')
    expect({6: '  z'}, (3, 6))  # Cancel only after the editor consumed the prefix.
    send(b'\x03')
    marker(b'tty:clean\n')
    send(b'ox')
    expect({8: '  ox'}, (4, 8))
    send(b'\x7fk\x1b[D')  # Backspace, replace, move left; guest checks the committed line.
    expect({8: '  ok'}, (3, 8))
    send(b'\r')
    marker(b'tty:raw\n')
    send(b'\x03')
    marker(b'tty:done\n')
    if proc.wait(timeout=3):
        raise RuntimeError(f'exit {proc.returncode}')


def run_clients(command, fixture, gui):
    result = subprocess.run([*command, '--env', 'CONSOLE_VIEWPORT=1', fixture],
                            stdin=subprocess.DEVNULL, capture_output=True,
                            start_new_session=True, timeout=15)
    if result.returncode or b'viewport:done\n' not in result.stderr:
        raise RuntimeError(f'viewport: exit {result.returncode}, stdout={result.stdout!r}, '
                           f'stderr={result.stderr!r}')

    master, slave = os.openpty()
    try:
        try:
            screen = Screen(master)
            result = subprocess.run([*command, gui], stdin=slave, stdout=slave,
                                    start_new_session=True, timeout=10)
            if result.returncode:
                raise RuntimeError(f'GUI console policy: exit {result.returncode}')
            proc = subprocess.Popen([*command, fixture], stdin=slave, stdout=slave,
                                    stderr=subprocess.PIPE, start_new_session=True)
        finally:
            os.close(slave)
        try:
            exercise(proc, master, screen)
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.stderr.close()
            proc.wait(timeout=3)
    finally:
        os.close(master)


def main(ntemu, runtime, fixture, gui):
    instance = Path(os.environ['NTEMU_INSTANCE'])
    root = Path(os.environ.get('NTEMU_ROOT') or 'rootfs').resolve()
    server = subprocess.Popen([runtime, '--instance', instance, '--root', root],
                              stdin=subprocess.DEVNULL, start_new_session=True)
    try:
        deadline = time.monotonic() + 90
        while not (instance / 'control.sock').is_socket():
            if server.poll() is not None:
                raise RuntimeError(f'Runtime exited during boot: {server.returncode}')
            if time.monotonic() >= deadline:
                raise TimeoutError('Runtime did not become ready')
            time.sleep(.05)
        run_clients([ntemu, 'exec', '--instance', instance, '--log', '0'], fixture, gui)
        # The runtime stays alive, but each console host must exit when its
        # last client disconnects, without a second close or runtime shutdown.
        deadline = time.monotonic() + 5
        while True:
            listing = subprocess.check_output([ntemu, 'ps', '--instance', instance], timeout=5)
            if b'conhost.exe' not in listing.lower():
                break
            if time.monotonic() >= deadline:
                raise RuntimeError(f'console host survived final disconnect: {listing!r}')
            time.sleep(.05)
        result = subprocess.run([ntemu, 'shutdown', '--instance', instance], timeout=10)
        if result.returncode:
            raise RuntimeError(f'shutdown: exit {result.returncode}')
        if server.wait(timeout=30):
            raise RuntimeError(f'Runtime exit {server.returncode}')
    finally:
        if server.poll() is None:
            server.terminate()
            try:
                server.wait(timeout=10)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()
    print('PASS console_tty')


if __name__ == '__main__':
    try:
        main(*sys.argv[1:])
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
        sys.exit(f'FAIL console_tty: {exc}')
