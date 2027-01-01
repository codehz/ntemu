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
    env = dict(os.environ, NTEMU_INSTANCE=str(first), XDG_STATE_HOME=str(root / 'state'), XDG_RUNTIME_DIR=work)
    env.pop('NTEMU_SERVER', None)

    def query(instance=None, sock=None, *, child=False, reject=False, default=False):
        settings = env.copy()
        if default:
            del settings['NTEMU_INSTANCE']
        if sock:
            settings['NTEMU_SERVER'] = str(root / sock)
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
    query()
    query(first, 'cold.sock')
    query(first, 'child.sock', child=True)
    second.mkdir()
    query(second, 'second.sock')
    for instance in (first, second):
        assert (instance / 'login.key').stat().st_mode & 0o777 == 0o600
        assert (instance / 'rootfs/Users/Administrator/Documents').is_dir()
        assert not (instance / 'login.pending').exists()

    # Even a warm server must not let a launcher use invalid account metadata.
    sid = first / 'account.sid'
    sid.rename(first / 'saved.sid')
    sid.write_bytes(bytes(28))
    query(first, 'cold.sock', reject=True)
    (first / 'saved.sid').replace(sid)

    # Each attempt uses a fresh server. Never repair missing login material,
    # silently fall back to a different desktop or modify another instance.
    key = second / 'login.key'
    key.write_bytes(os.urandom(32))
    query(second, 'mismatch.sock', reject=True)
    query(second, 'retry.sock', reject=True)
    key.unlink()
    query(second, 'missing.sock', reject=True)
    assert not key.exists()
    (second / 'account.sid').unlink()
    query(second, 'legacy.sock', reject=True)
    assert not key.exists() and not (second / 'account.sid').exists()
    query(first, 'isolated.sock')

    # Session 0 workers can still be opening instance files after the last
    # desktop client exits. Keep both roots intact through server shutdown.
    deadline = time.monotonic() + 10
    while list(root.glob('*.sock')) or list(root.glob('ntemu-*/session-*.sock')):
        if time.monotonic() >= deadline:
            raise RuntimeError('Administrator test servers did not shut down')
        time.sleep(.05)
    assert not key.exists() and not (second / 'account.sid').exists()
