"""Check CSR SharedSection identity across live clients and independent runtimes."""
from contextlib import ExitStack, contextmanager
import os
from pathlib import Path
import select
import signal
import struct
import subprocess
import sys
import tempfile
import time

from paths import NTEMU, fixture
from runtime import ps, runtime

ntemu, guest_exe = sys.argv[1:] or (NTEMU, fixture('csr'))


def processes(instance):
    for pid, (_, host, image) in ps(instance, ntemu).items():
        yield pid, host, os.fsencode(image).replace(b'\\', b'/').split(b'/')[-1].lower()


def backing(host):
    # Split VMAs can still refer to a single memfd. Compare device and inode,
    # not the common memfd name or the guest virtual address.
    identities = set()
    with open(f'/proc/{host}/maps', 'rb') as maps:
        for line in maps:
            fields = line.split()
            if fields[5:6] == [b'/memfd:csr-shared']:
                if b'w' in fields[1]:
                    raise RuntimeError(f'guest {host}: writable CSR mapping')
                identities.add((fields[3], int(fields[4])))
    if len(identities) != 1 or not next(iter(identities))[1]:
        raise RuntimeError(f'guest {host}: expected one CSR backing, got {identities}')
    return identities.pop()


def crash_csr(instance, owner, desktop_pid):
    # Match the connection's NT PID, never the services session's CSR.
    host, = [host for pid, host, image in processes(instance)
             if pid == desktop_pid and image == b'csrss.exe']
    fd = os.pidfd_open(host)
    try:
        children = Path(f'/proc/{owner.pid}/task/{owner.pid}/children').read_text().split()
        if str(host) not in children:
            raise RuntimeError(f'CSR {host} not owned by runtime {owner.pid}')
        signal.pidfd_send_signal(fd, signal.SIGKILL)
        if not select.select([fd], [], [], 5)[0]:
            raise RuntimeError('CSR did not exit')
    finally:
        os.close(fd)


@contextmanager
def guest(instance, restart_owner=None):
    # The CLI isn't the host. Only one new held fixture joins at a time.
    existing = {host for _, host, _ in processes(instance)}
    with subprocess.Popen(
        [ntemu, 'exec', '--instance', instance, '--log', '0', guest_exe, 'hold'],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
    ) as proc:
        try:
            deadline = time.monotonic() + 20
            marker = b'csr ready\n'
            received = b''
            while len(received) < len(marker) + 4:
                remaining = max(0, deadline - time.monotonic())
                if not select.select([proc.stdout], [], [], remaining)[0]:
                    raise RuntimeError(f'guest {proc.pid}: readiness timeout after {received!r}')
                chunk = os.read(proc.stdout.fileno(), len(marker) + 4 - len(received))
                received += chunk
                if not chunk or not marker.startswith(received[:len(marker)]):
                    raise RuntimeError(f'guest {proc.pid}: expected {marker!r}, got {received!r}')
            desktop_pid, = struct.unpack('<I', received[len(marker):])
            host, = [host for _, host, image in processes(instance)
                     if host not in existing and image == os.fsencode(Path(guest_exe).name).lower()]
            yield host
            if restart_owner is not None:
                crash_csr(instance, restart_owner, desktop_pid)
            proc.stdin.write(b'r' if restart_owner is not None else b'x')
            proc.stdin.flush()
            if proc.wait(timeout=20):
                raise RuntimeError(f'guest {host}: exit {proc.returncode}')
        finally:
            if proc.poll() is None:
                proc.kill()


with tempfile.TemporaryDirectory() as tmp, ExitStack() as peers:
    primary, independent = Path(tmp) / 'primary', Path(tmp) / 'independent'
    alias = Path(tmp) / 'alias'
    alias.symlink_to(Path(os.getenv('NTEMU_ROOT') or 'rootfs').resolve())
    owner = peers.enter_context(runtime(primary, ntemu=ntemu))
    # Keep the second client alive past the first client's exit.
    with guest(primary) as first:
        original = backing(first)
        other_root = Path(tmp) / 'other'
        other_root.mkdir()
        attempt = subprocess.run([Path(ntemu).with_name('ntemu-runtime'), '--instance', primary,
                                  '--root', other_root], capture_output=True, timeout=15)
        if attempt.returncode != 70 or b'NTEMU_ROOT does not match' not in attempt.stderr:
            raise RuntimeError(f'root binding: {attempt}')
        # Canonical aliases must attach to the same live instance.
        same = Path(tmp) / 'same'
        same.symlink_to(primary)
        second = peers.enter_context(guest(same))
        if backing(second) != original:
            raise RuntimeError('same-runtime clients mapped different CSR backings')
    with runtime(independent, ntemu=ntemu), guest(primary) as third, guest(independent) as other:
        if backing(second) != original or backing(third) != original:
            raise RuntimeError('CSR backing changed after the first client exited')
        if backing(other) == original:
            raise RuntimeError('independent runtimes shared a CSR backing')
    with guest(primary, restart_owner=owner) as survivor:
        assert backing(survivor) == original
    with guest(primary) as replacement:
        if backing(replacement) != original:
            raise RuntimeError('host restart replaced the Session backing')
    peers.close()
    # Root selection belongs to boot, not exec. Reopen through an alias.
    subprocess.run([ntemu, 'run', '--instance', primary, '--root', alias, '--log', '0', guest_exe],
                   check=True, timeout=45)
print('PASS CSR session backing identity and isolation')
