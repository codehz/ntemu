import errno
import os
from pathlib import Path
import select
import subprocess
import sys
import time


def exercise(proc, master):
    stderr = proc.stderr.fileno()
    streams = [master, stderr]
    data = {master: bytearray(), stderr: bytearray()}
    deadline = time.monotonic() + 20
    query = b'\x1b[6n'
    echo = b'z'

    def send(keys):
        if os.write(master, keys) != len(keys):
            raise RuntimeError('short PTY write')

    def expect(fd, token):
        while token not in data[fd]:
            remaining = deadline - time.monotonic()
            ready = select.select(streams, [], [], remaining)[0] if remaining > 0 and fd in streams else []
            if not ready:
                raise RuntimeError(f'expected {token!r}, PTY={data[master][-512:]!r}, '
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
                    while query in data[master]:
                        pos = data[master].index(query)
                        del data[master][pos:pos + len(query)]
                        send(b'\x1b[1;1R')
        del data[fd][:data[fd].index(token) + len(token)]

    expect(master, b'\x1b[1;1HVIEW\x1b[K')  # Both adjacent buffer cells are off screen.
    expect(master, b'\x1b[?25l')  # Panning left the cursor outside the viewport.
    expect(master, b'\x1b[2;2H\x1b[?25h')
    expect(stderr, b'tty:idle\n')
    send(b'\x03')
    expect(stderr, b'tty:line\n')
    data[master][:] = data[master].replace(echo, b'')
    send(echo)
    expect(master, echo)  # The line editor has consumed a nonempty prefix.
    send(b'\x03')
    expect(stderr, b'tty:clean\n')
    send(b'ok\r')
    expect(stderr, b'tty:raw\n')
    send(b'\x03')
    expect(stderr, b'tty:done\n')
    if proc.wait(timeout=3):
        raise RuntimeError(f'exit {proc.returncode}')


def run_clients(command, fixture, gui):
    master, slave = os.openpty()
    try:
        try:
            result = subprocess.run([*command, gui], stdin=slave, stdout=slave,
                                    start_new_session=True, timeout=10)
            if result.returncode:
                raise RuntimeError(f'GUI console policy: exit {result.returncode}')
            proc = subprocess.Popen([*command, fixture], stdin=slave, stdout=slave,
                                    stderr=subprocess.PIPE, start_new_session=True)
        finally:
            os.close(slave)
        try:
            exercise(proc, master)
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
