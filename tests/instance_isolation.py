"""Exercise instance snapshots with real Windows file operations and child processes."""
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile

from paths import NTEMU
from runtime import runtime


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

    def cmd(command, instance=None, *, live=False, root=template, want=0, **settings):
        args = [NTEMU, 'exec'] if live else [NTEMU, 'run', '--root', root]
        if instance is not None:
            args.extend(['--instance', instance])
        result = subprocess.run([*args, '--log', '0', 'cmd.exe', '/d', '/c', command],
                                env=env | settings, capture_output=True, timeout=45)
        if result.returncode != want:
            raise RuntimeError(result)
        return result.stdout.strip()

    # No instance path length limit from sockaddr_un.sun_path.
    a, b = work / 'a', work / ('b' * 110)
    a.mkdir()  # Existing empty directories are valid first-use destinations.
    broken = template / 'unsupported'
    broken.symlink_to(system, target_is_directory=True)
    cmd('echo rejected', a, want=70)
    assert not list(a.iterdir()) and not list(work.glob('.ntemu-init-*'))
    broken.unlink()
    before = state()
    cmd('echo changed>C:\\seed.txt', a, NTEMU_INSTANCE=str(b))
    assert not b.exists()
    instance_alias = work / 'a-link'
    instance_alias.symlink_to(a)
    endpoint = a / 'kernel.sock'
    control = a / 'control.sock'
    legacy = work / 'other.sock'
    with runtime(a, root=alias, env=env):
        inode = endpoint.stat().st_ino
        cmd('cmd /c echo child>C:\\created.txt', instance_alias, live=True,
            NTEMU_SERVER=str(legacy), XDG_RUNTIME_DIR=str(work / 'other-runtime'))
        assert endpoint.stat().st_ino == inode and not legacy.exists()
        # Exclusive run must not attach to the live owner's trust profile.
        bundle = work / 'empty.pem'
        bundle.touch()
        cmd('echo rejected', a, SSL_CERT_FILE=str(bundle), want=70)
        # Even removing both pathnames cannot release the live owner's lock.
        displaced = endpoint.rename(work / 'displaced.sock')
        displaced_control = control.rename(work / 'displaced-control.sock')
        try:
            attempt = subprocess.run([Path(NTEMU).with_name('ntemu-runtime'), '--instance', instance_alias,
                                      '--root', alias], env=env, capture_output=True, timeout=10)
            assert attempt.returncode == 1 and b'cannot acquire instance' in attempt.stderr, attempt
            assert not endpoint.exists() and not control.exists()
        finally:
            displaced.rename(endpoint)
            displaced_control.rename(control)
        cmd('ren C:\\second.txt renamed.txt', a, live=True)
        cmd('del C:\\renamed.txt', a, live=True)
        private = a / 'rootfs'
        assert (private / 'seed.txt').read_bytes().strip() == b'changed'
        assert (private / 'created.txt').read_bytes().strip() == b'child'
        assert not (private / 'second.txt').exists() and not (private / 'renamed.txt').exists()
        assert not (private / 'registry.db').exists() and not (private / '.ntemu').exists()
        assert not (private / 'seed.txt').samefile(seed)
        assert os.getxattr(private / protected.name, 'user.ntemu.security') == sd
        assert cmd(r'type C:\read-only.txt', a, live=True) == b'protected'
        cmd(r'echo changed>C:\read-only.txt & exit /b 0', a, live=True)
        assert (private / protected.name).read_bytes() == b'protected'
        with runtime(b, env=env):
            assert cmd(r'type C:\seed.txt', b, live=True) == b'original'
            assert not (b / 'rootfs/created.txt').exists()
            assert (b / 'rootfs/second.txt').read_bytes() == seed.read_bytes()
            assert not (a / 'registry/registry.log').samefile(b / 'registry/registry.log')

            # Explicit Z: paths see the host files, not a remapped C: snapshot.
            assert cmd(f'type {z(seed)}', a, live=True) == b'original'
            assert cmd(f'type {z(private / "seed.txt")}', a, live=True) == b'changed'
            assert cmd(f'type {z(a / "installation")}', a, live=True) == str(template).encode()
            cmd(f'echo shared>{z(b / "rootfs/seed.txt")}', a, live=True)
            assert cmd(r'type C:\seed.txt', b, live=True) == b'shared'
            assert cmd(r'type C:\seed.txt', a, live=True) == b'changed'
            cmd(f'echo allowed>{z(work / "host.txt")}', a, live=True)
            assert (work / 'host.txt').read_bytes().strip() == b'allowed'
    cmd('echo default>C:\\seed.txt')
    assert cmd(r'type C:\seed.txt', root=alias, NTEMU_SERVER=str(legacy)) == b'default'
    assert not legacy.exists() and not Path(str(legacy) + '.instance').exists()
    cmd('echo rejected', alias / 'bad', want=70)
    cmd('echo rejected', a, root=b / 'rootfs', want=70)
    assert state() == before and seed.read_bytes() == b'original\r\n'

    # Simulate stale sockets left by an unclean exit.
    for path in (endpoint, control):
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as stale:
            stale.bind(str(path))
    assert cmd(r'type C:\seed.txt', a) == b'changed'
    assert not endpoint.exists() and not control.exists()
    assert state() == before

    # Only an explicit host write changes the template, even through an alias.
    cmd(f'echo updated>{z(alias / "new.txt")}', a)
    assert (template / 'new.txt').read_bytes().strip() == b'updated'
    assert not (private / 'new.txt').exists()
    print('PASS independent C: snapshots, direct Z: access and cold restart')
