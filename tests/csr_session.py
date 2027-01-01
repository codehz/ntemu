"""Check CSR SharedSection identity across live clients and independent servers."""
from contextlib import ExitStack, contextmanager
import os
from pathlib import Path
import select
import signal
import socket as unix
import struct
import subprocess
import sys
import tempfile
import time
from paths import NTEMU, fixture

ntemu, guest_exe = sys.argv[1:] or (NTEMU, fixture('csr'))

def backing(proc):
    # Split VMAs can still refer to a single memfd. Compare device and inode,
    # not the common memfd name or the guest virtual address.
    identities = set()
    with open(f"/proc/{proc.pid}/maps", "rb") as maps:
        for line in maps:
            fields = line.split()
            if fields[5:6] == [b"/memfd:csr-shared"]:
                if b'w' in fields[1]:
                    raise RuntimeError(f"guest {proc.pid}: writable CSR mapping")
                identities.add((fields[3], int(fields[4])))
    if len(identities) != 1 or not next(iter(identities))[1]:
        raise RuntimeError(f"guest {proc.pid}: expected one CSR backing, got {identities}")
    return identities.pop()


def crash_csr(instance, desktop_pid):
    # Restrict fault injection to children of this scenario's private server.
    with unix.socket(unix.AF_UNIX, unix.SOCK_SEQPACKET) as sock:
        sock.connect(str(instance / 'server.sock'))
        pid, _, _ = struct.unpack('3i', sock.getsockopt(unix.SOL_SOCKET, unix.SO_PEERCRED, 12))
    children = Path(f'/proc/{pid}/task/{pid}/children').read_text().split()
    hosts = [int(child) for child in children if
             Path(f'/proc/{child}/cmdline').read_bytes().split(b'\0')[1:4] ==
             [b'--system-process', b'csr', str(desktop_pid).encode()]]
    if len(hosts) != 1:
        raise RuntimeError(f'expected one desktop CSR host for NT PID {desktop_pid}, got {hosts}')
    fd = os.pidfd_open(hosts[0])
    try:
        signal.pidfd_send_signal(fd, signal.SIGKILL)
        if not select.select([fd], [], [], 5)[0]:
            raise RuntimeError('CSR did not exit')
    finally:
        os.close(fd)


@contextmanager
def guest(instance, restart=False):
    with subprocess.Popen(
        [ntemu, "--log", "0", guest_exe, "hold"],
        env=dict(os.environ, NTEMU_INSTANCE=str(instance)),
        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
    ) as proc:
        try:
            deadline = time.monotonic() + 20
            marker = b"csr ready\n"
            received = b""
            while len(received) < len(marker):
                remaining = max(0, deadline - time.monotonic())
                if not select.select([proc.stdout], [], [], remaining)[0]:
                    raise RuntimeError(f"guest {proc.pid}: readiness timeout after {received!r}")
                chunk = os.read(proc.stdout.fileno(), len(marker) - len(received))
                received += chunk
                if not chunk or not marker.startswith(received):
                    raise RuntimeError(f"guest {proc.pid}: expected {marker!r}, got {received!r}")
            if not select.select([proc.stdout], [], [], max(0, deadline - time.monotonic()))[0]:
                raise RuntimeError('missing desktop CSR PID')
            desktop_pid, = struct.unpack('<I', proc.stdout.read(4))
            yield proc
            if restart:
                crash_csr(instance, desktop_pid)
            proc.stdin.write(b'r' if restart else b'x')
            proc.stdin.flush()
            if proc.wait(timeout=20):
                raise RuntimeError(f"guest {proc.pid}: exit {proc.returncode}")
        finally:
            if proc.poll() is None:
                proc.kill()


def shutdown(*instances):
    deadline = time.monotonic() + 10
    while any((instance / 'server.sock').exists() for instance in instances):
        if time.monotonic() >= deadline:
            raise RuntimeError('CSR instance servers did not shut down')
        time.sleep(.05)


with tempfile.TemporaryDirectory() as tmp, ExitStack() as peers:
    primary, independent = Path(tmp) / 'primary', Path(tmp) / 'independent'
    peers.callback(shutdown, primary, independent)
    # Keep the second client alive past the first client's exit.
    with guest(primary) as first:
        original = backing(first)
        alias = Path(tmp) / 'alias'
        alias.symlink_to(Path(os.getenv('NTEMU_ROOT', 'rootfs')).resolve())
        other_root = Path(tmp) / 'other'
        other_root.mkdir()
        for root, want in ((alias, 0), (other_root, 70)):
            result = subprocess.run([ntemu, '--log', '0', '--root', str(root), guest_exe],
                                    env=dict(os.environ, NTEMU_INSTANCE=str(primary)),
                                    capture_output=True, timeout=15)
            if result.returncode != want or (want and b'NTEMU_ROOT does not match' not in result.stderr):
                raise RuntimeError(f'root binding: {root}: {result}')
        # Canonical aliases must attach to the same live instance.
        same = Path(tmp) / 'same'
        same.symlink_to(primary)
        second = peers.enter_context(guest(same))
        if backing(second) != original:
            raise RuntimeError("same-server clients mapped different CSR backings")
    with guest(primary) as third, guest(independent) as other:
        if backing(second) != original or backing(third) != original:
            raise RuntimeError("CSR backing changed after the first client exited")
        if backing(other) == original:
            raise RuntimeError("independent servers shared a CSR backing")
    with guest(primary, restart=True) as survivor:
        assert backing(survivor) == original
    with guest(primary) as replacement:
        if backing(replacement) != original:
            raise RuntimeError('host restart replaced the Session backing')
print("PASS CSR session backing identity and isolation")
