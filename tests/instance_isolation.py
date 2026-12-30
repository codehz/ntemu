"""Exercise instance snapshots with real Windows file operations and child processes."""
import os
from pathlib import Path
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
    # Ordinary file symlinks in a minimal installation must become independent files.
    system = template / 'Windows/System32'
    (system / 'config').mkdir(parents=True)
    for path in (source / 'Windows/System32').iterdir():
        if path.suffix.lower() == '.nls' or path.name.lower() in {
            'ntdll.dll', 'kernel32.dll', 'kernelbase.dll', 'apisetschema.dll', 'kernel.appcore.dll',
            'ucrtbase.dll', 'msvcrt.dll', 'cmd.exe', 'cmdext.dll', 'advapi32.dll', 'sechost.dll',
            'rpcrt4.dll', 'bcrypt.dll', 'bcryptprimitives.dll', 'cryptbase.dll', 'user32.dll',
            'win32u.dll', 'gdi32.dll', 'gdi32full.dll', 'msvcp_win.dll', 'imm32.dll', 'shlwapi.dll',
        }:
            (system / path.name).symlink_to(path)
    (system / 'config/SYSTEM').symlink_to(source / 'Windows/System32/config/SYSTEM')
    seed = template / 'seed.txt'
    seed.write_bytes(b'original\r\n')
    os.link(seed, template / 'second.txt')
    (template / 'registry.db').write_bytes(b'legacy')
    alias = work / 'alias'
    alias.symlink_to(template)
    env = dict(os.environ, NTEMU_ROOT=str(template), XDG_STATE_HOME=str(work / 'state'), XDG_RUNTIME_DIR=tmp)
    for key in ('NTEMU_SERVER', 'NTEMU_INSTANCE', 'NTEMU_SERVER_STATS'):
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

    a, b = work / 'a', work / 'b'
    a.mkdir()  # Existing empty directories are valid first-use destinations.
    broken = template / 'unsupported'
    broken.symlink_to(system, target_is_directory=True)
    cmd('echo rejected', '--instance', a, want=70)
    assert not list(a.iterdir()) and not list(work.glob('.ntemu-init-*'))
    broken.unlink()
    before = state()
    cmd('echo changed>C:\\seed.txt', '--instance', a, NTEMU_INSTANCE=str(b))
    assert not b.exists()
    cmd('cmd /c echo child>C:\\created.txt', root=alias, NTEMU_INSTANCE=str(a))
    cmd('ren C:\\second.txt renamed.txt', '--instance', a)
    cmd('del C:\\renamed.txt', '--instance', a)
    private = a / 'rootfs'
    assert (private / 'seed.txt').read_bytes().strip() == b'changed'
    assert (private / 'created.txt').read_bytes().strip() == b'child'
    assert not (private / 'second.txt').exists() and not (private / 'renamed.txt').exists()
    assert not (private / 'registry.db').exists() and not (private / '.ntemu').exists()
    assert not (private / 'seed.txt').samefile(seed)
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
    assert cmd(r'type C:\seed.txt', root=alias) == b'default'
    cmd('echo rejected', '--instance', alias / 'bad', want=70)
    cmd('echo rejected', '--instance', a, NTEMU_SERVER=str(template / 'bad.sock'), want=70)
    cmd('echo rejected', '--instance', a, root=b / 'rootfs', want=70)
    assert state() == before and seed.read_bytes() == b'original\r\n'

    deadline = time.monotonic() + 10
    while list(work.glob('ntemu-*/session-*.sock')):
        if time.monotonic() >= deadline:
            raise RuntimeError('instances did not shut down')
        time.sleep(.05)
    assert cmd(r'type C:\seed.txt', '--instance', a) == b'changed'
    assert state() == before
    print('PASS independent C: snapshots, template protection and cold restart')
