"""New instances log on without setup. Existing instances never reset accounts."""
import os
from pathlib import Path
import subprocess
import tempfile

from paths import NTEMU, fixture
from runtime import runtime

with tempfile.TemporaryDirectory() as work:
    root = Path(work)
    first, second = root / 'first', root / 'second'
    env = dict(os.environ, NTEMU_INSTANCE=str(first), XDG_STATE_HOME=str(root / 'state'))

    def query(instance=None, *, child=False, reject=False, default=False, live=False):
        settings = env.copy()
        if default:
            del settings['NTEMU_INSTANCE']
        args = [NTEMU, 'exec' if live else 'run', '--log', '0']
        if instance:
            args.extend(['--instance', instance])
        exe = fixture('administrator')
        if child:
            args.extend(['cmd.exe', '/d', '/c', 'Z:' + str(Path(exe).resolve()).replace('/', '\\')])
        else:
            args.append(exe)
        result = subprocess.run(args, env=settings, stdout=subprocess.PIPE, timeout=45)
        if reject:
            assert result.returncode == 70 and not result.stdout, result
        else:
            assert result.returncode == 0 and result.stdout.strip() == b'enabled', result

    query(default=True)
    default, = (root / 'state/ntemu/instances').iterdir()
    assert (default / 'login.key').is_file() and not first.exists()
    query()
    second.mkdir()
    query(second)
    with runtime(first, env=env):
        query(first, live=True)
        query(first, child=True, live=True)
        for instance in (first, second):
            assert (instance / 'login.key').stat().st_mode & 0o777 == 0o600
            profile = instance / 'rootfs/Users/Administrator'
            assert (profile / 'Documents').is_dir()
            hive = profile / 'NTUSER.DAT'
            assert hive.is_file() and not hive.samefile(instance / 'rootfs/Users/Default/NTUSER.DAT')
            assert (profile / 'AppData/Local/Microsoft/Windows/UsrClass.dat').is_file()
            assert not (profile.parent / 'Administrator.WORKGROUP').exists()
            assert not (instance / 'login.pending').exists()

        # A competing boot must still validate account metadata. Exec uses
        # the account already authenticated by the running instance.
        sid = first / 'account.sid'
        socket = first / 'control.sock'
        identity = socket.stat().st_ino
        saved = sid.rename(first / 'saved.sid')
        sid.write_bytes(bytes(28))
        attempt = subprocess.run([Path(NTEMU).with_name('ntemu-runtime'), '--instance', first],
                                 env=env, capture_output=True, timeout=10)
        assert attempt.returncode == 70 and b'invalid Administrator account SID' in attempt.stderr, attempt
        assert socket.stat().st_ino == identity
        saved.replace(sid)
        query(first, live=True)

    # Reject the malformed SID even without an existing owner's lock.
    saved = sid.rename(first / 'saved.sid')
    sid.write_bytes(bytes(28))
    query(first, reject=True)
    saved.replace(sid)

    # Each run owns a fresh boot. Never repair missing login material,
    # silently fall back to a different desktop or modify another instance.
    key = second / 'login.key'
    invalid = os.urandom(32)
    key.write_bytes(invalid)
    for _ in range(2):
        query(second, reject=True)
        assert key.read_bytes() == invalid
    key.unlink()
    query(second, reject=True)
    assert not key.exists()
    (second / 'account.sid').unlink()
    query(second, reject=True)
    assert not key.exists() and not (second / 'account.sid').exists()
    query(first)
    assert not key.exists() and not (second / 'account.sid').exists()

    # Without ProfSvc the next boot must fail before publishing a desktop,
    # even though a previously created profile and login key are available.
    subprocess.run([NTEMU, 'run', '--instance', default, '--log', '0', 'sc.exe',
                    'config', 'ProfSvc', 'start=', 'disabled'], env=env, check=True, timeout=45)
    query(default, reject=True)
    assert not (default / 'control.sock').exists()
