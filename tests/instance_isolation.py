"""Exercise instance snapshots with real Windows file operations and child processes."""
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time

from paths import NTEMU


def z(path):
    return 'Z:' + str(path).replace('/', '\\')


with tempfile.TemporaryDirectory(prefix='ntemu-storage-', dir='/tmp') as tmp:
    work = Path(tmp)
    source = Path(os.getenv('NTEMU_ROOT') or 'rootfs').resolve()
    template = work / 'template'
    # Keep original image components available for the login boot. Ordinary
    # file symlinks must become independent files in each instance.
    system = template / 'Windows/System32'
    shutil.copytree(source / 'Windows/System32', system, copy_function=os.symlink)
    seed = template / 'seed.txt'
    seed.write_bytes(b'original\r\n')
    os.link(seed, template / 'second.txt')
    # A self-relative SD granting generic read to World. Keep this separate
    # from seed.txt, which the mutation checks below deliberately rewrite.
    protected = template / 'read-only.txt'
    protected.write_bytes(b'protected')
    sd = bytes.fromhex('01000480' + '00000000' * 3 + '14000000' +
                       '02001c0001000000 0000140000000080 010100000000000100000000')
    os.setxattr(protected, 'user.ntemu.security', sd)
    (template / 'registry.db').write_bytes(b'legacy')
    alias = work / 'alias'
    alias.symlink_to(template)
    env = dict(os.environ, NTEMU_ROOT=str(template), XDG_STATE_HOME=str(work / 'state'), XDG_RUNTIME_DIR=tmp)
    for key in ('NTEMU_SERVER', 'NTEMU_INSTANCE', 'NTEMU_SERVER_STATS', 'SSL_CERT_FILE'):
        env.pop(key, None)

    def state():
        return {p: p.lstat().st_ctime_ns for p in [template, *template.rglob('*')]}

    def cmd(command, *options, root=template, want=0, **settings):
        result = subprocess.run([NTEMU, '--root', root, '--log', '0', *options,
                                 'cmd.exe', '/d', '/c', command], env=env | settings,
                                capture_output=True, timeout=15)
        if result.returncode != want:
            raise RuntimeError(result)
        return result.stdout.strip()

    # No instance path length limit from sockaddr_un.sun_path.
    a, b = work / 'a', work / ('b' * 110)
    a.mkdir()  # Existing empty directories are valid first-use destinations.
    broken = template / 'unsupported'
    broken.symlink_to(system, target_is_directory=True)
    cmd('echo rejected', '--instance', a, want=70)
    assert not list(a.iterdir()) and not list(work.glob('.ntemu-init-*'))
    broken.unlink()
    before = state()
    cmd('echo changed>C:\\seed.txt', '--instance', a, NTEMU_INSTANCE=str(b))
    assert not b.exists()
    instance_alias = work / 'a-link'
    instance_alias.symlink_to(a)
    endpoint = a / 'server.sock'
    legacy = work / 'other.sock'
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as pin:
        pin.connect(str(endpoint))
        inode = endpoint.stat().st_ino
        cmd('cmd /c echo child>C:\\created.txt', root=alias, NTEMU_INSTANCE=str(instance_alias),
            NTEMU_SERVER=str(legacy), XDG_RUNTIME_DIR=str(work / 'other-runtime'))
        assert endpoint.stat().st_ino == inode and not legacy.exists()
        # A different LSASS trust profile must not create a second server.
        bundle = work / 'empty.pem'
        bundle.touch()
        cmd('echo rejected', '--instance', a, SSL_CERT_FILE=str(bundle), want=70)
        # Even removing the pathname cannot release the live server's lock.
        displaced = endpoint.rename(work / 'displaced.sock')
        try:
            subprocess.run([NTEMU, '--server', instance_alias], env=env, check=True, timeout=3)
            assert not endpoint.exists()
        finally:
            displaced.rename(endpoint)
    cmd('ren C:\\second.txt renamed.txt', '--instance', a)
    cmd('del C:\\renamed.txt', '--instance', a)
    private = a / 'rootfs'
    assert (private / 'seed.txt').read_bytes().strip() == b'changed'
    assert (private / 'created.txt').read_bytes().strip() == b'child'
    assert not (private / 'second.txt').exists() and not (private / 'renamed.txt').exists()
    assert not (private / 'registry.db').exists() and not (private / '.ntemu').exists()
    assert not (private / 'seed.txt').samefile(seed)
    assert os.getxattr(private / protected.name, 'user.ntemu.security') == sd
    assert cmd(r'type C:\read-only.txt', '--instance', a) == b'protected'
    cmd(r'echo changed>C:\read-only.txt & exit /b 0', '--instance', a)
    assert (private / protected.name).read_bytes() == b'protected'
    assert cmd(r'type C:\seed.txt', '--instance', b) == b'original'
    assert not (b / 'rootfs/created.txt').exists()
    assert (b / 'rootfs/second.txt').read_bytes() == seed.read_bytes()
    assert not (a / 'registry/registry.log').samefile(b / 'registry/registry.log')

    # Host interop remains available, except for the installation and private state.
    for path in (seed, alias / 'new.txt', a / 'installation', b / 'rootfs/seed.txt'):
        cmd(f'echo forbidden>{z(path)} & exit /b 0', '--instance', a)
    cmd(f'echo allowed>{z(work / "host.txt")}', '--instance', a)
    assert (work / 'host.txt').read_bytes().strip() == b'allowed'
    assert (a / 'installation').read_text() == str(template)
    assert (b / 'rootfs/seed.txt').read_bytes() == seed.read_bytes()
    cmd('echo default>C:\\seed.txt')
    assert cmd(r'type C:\seed.txt', root=alias, NTEMU_SERVER=str(legacy)) == b'default'
    assert not legacy.exists() and not Path(str(legacy) + '.instance').exists()
    cmd('echo rejected', '--instance', alias / 'bad', want=70)
    cmd('echo rejected', '--instance', a, root=b / 'rootfs', want=70)
    assert state() == before and seed.read_bytes() == b'original\r\n'

    deadline = time.monotonic() + 10
    while endpoint.exists() or (b / 'server.sock').exists() or list(work.glob('state/ntemu/instances/*/server.sock')):
        if time.monotonic() >= deadline:
            raise RuntimeError('instances did not shut down')
        time.sleep(.05)
    # Simulate a stale socket left by an unclean exit.
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as stale:
        stale.bind(str(endpoint))
    assert cmd(r'type C:\seed.txt', '--instance', a) == b'changed'
    assert state() == before
    print('PASS independent C: snapshots, template protection and cold restart')
