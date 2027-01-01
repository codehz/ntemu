"""Check PuTTY configuration, terminal display and keyboard input over Raw TCP."""
import argparse
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
from paths import BUILD, NTEMU


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('putty', type=Path, help='Windows putty.exe')
    args = parser.parse_args()
    work = Path(tempfile.mkdtemp(dir=BUILD, prefix='putty-')).resolve()
    env = dict(os.environ, NTEMU_DISPLAY='x11', NTEMU_INSTANCE=str(work / 'instance'))
    with socket.create_server(('127.0.0.1', 0)) as server:
        port = server.getsockname()[1]
        print(f'Select Raw, host 127.0.0.1, port {port}, Open. '
              'Type the displayed digits and press Enter.', flush=True)
        guest = subprocess.Popen([NTEMU, 'run', '--log', os.environ.get('NTEMU_LOG', '0'),
                                  args.putty.resolve()], env=env)
        try:
            server.settimeout(1)
            while guest.poll() is None:
                try:
                    peer, _ = server.accept()
                    break
                except TimeoutError:
                    continue
            else:
                raise SystemExit('PuTTY exited without connecting')
            with peer:
                peer.settimeout(90)
                digits = str(1000 + secrets.randbelow(9000)).encode()
                peer.sendall(b'Enter ' + digits + b': ')
                with peer.makefile('rb') as stream:
                    reply = stream.read(len(digits) + 1)
                if reply not in (digits + b'\r', digits + b'\n'):
                    raise SystemExit(f'Unexpected terminal input: {reply!r}')
                peer.sendall(b'\r\nAccepted\r\n')
            print('Close PuTTY if still open.', flush=True)
            if guest.wait():
                raise SystemExit(f'PuTTY exited with {guest.returncode}')
        finally:
            if guest.poll() is None:
                guest.terminate()
                guest.wait()
    print('PuTTY ok')


if __name__ == '__main__':
    main()
