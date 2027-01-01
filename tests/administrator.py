"""New instances log on without a setup command. Existing instances never reset accounts."""
import os
from pathlib import Path
import subprocess
import tempfile
import time

from paths import NTEMU, fixture

with tempfile.TemporaryDirectory() as work:
    root = Path(work)
    first, second = root / 'first', root / 'second'
    env = dict(os.environ, NTEMU_INSTANCE=str(first), XDG_STATE_HOME=str(root / 'state'))

    def shutdown(*instances):
        # Session 0 workers may still be opening files after the last client exits.
        deadline = time.monotonic() + 10
        while any((instance / 'server.sock').exists() for instance in instances):
            if time.monotonic() >= deadline:
                raise RuntimeError('Administrator test servers did not shut down')
            time.sleep(.05)

    def query(instance=None, *, child=False, reject=False, default=False):
        settings = env.copy()
        if default:
            del settings['NTEMU_INSTANCE']
        args = [NTEMU, '--log', '0']
        if instance:
            args.extend(['--instance', instance])
        exe = fixture('administrator')
        if child:
            args.extend(['cmd.exe', '/d', '/c', 'Z:' + str(Path(exe).resolve()).replace('/', '\\')])
        else:
            args.append(exe)
        result = subprocess.run(args, env=settings, stdout=subprocess.PIPE, timeout=25)
        if reject:
            assert result.returncode == 70 and not result.stdout, result.returncode
        else:
            assert result.returncode == 0 and result.stdout.strip() == b'enabled', result.stdout

    query(default=True)
    default, = (root / 'state/ntemu/instances').iterdir()
    shutdown(default)
    query()
    shutdown(first)
    second.mkdir()
    query(second)
    query(first)
    query(first, child=True)
    for instance in (first, second):
        assert (instance / 'login.key').stat().st_mode & 0o777 == 0o600
        assert (instance / 'rootfs/Users/Administrator/Documents').is_dir()
        assert not (instance / 'login.pending').exists()

    # Even a warm server must not let a launcher use invalid account metadata.
    sid = first / 'account.sid'
    socket = first / 'server.sock'
    identity = socket.stat().st_ino
    sid.rename(first / 'saved.sid')
    sid.write_bytes(bytes(28))
    query(first, reject=True)
    assert socket.stat().st_ino == identity
    (first / 'saved.sid').replace(sid)

    # Each attempt uses a fresh server. Never repair missing login material,
    # silently fall back to a different desktop or modify another instance.
    shutdown(first, second)
    key = second / 'login.key'
    key.write_bytes(os.urandom(32))
    for _ in range(2):
        query(second, reject=True)
        shutdown(second)
    key.unlink()
    query(second, reject=True)
    shutdown(second)
    assert not key.exists()
    (second / 'account.sid').unlink()
    query(second, reject=True)
    shutdown(second)
    assert not key.exists() and not (second / 'account.sid').exists()
    query(first)
    shutdown(first)
    assert not key.exists() and not (second / 'account.sid').exists()
