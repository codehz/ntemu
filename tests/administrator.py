"""An explicit SAM change survives a cold boot and cannot target an existing instance."""
import os
from pathlib import Path
import subprocess
import tempfile

from paths import NTEMU, fixture

with tempfile.TemporaryDirectory() as work:
    root = Path(work)
    plain, selected = root / 'plain', root / 'selected'
    env = dict(os.environ, NTEMU_INSTANCE=str(plain), NTEMU_SERVER=str(root / 'plain.sock'))

    def query(instance, sock, expected):
        result = subprocess.run([NTEMU, '--log', '0', '--instance', instance, fixture('administrator')],
                                env=env | {'NTEMU_SERVER': str(root / sock)}, check=True,
                                stdout=subprocess.PIPE, timeout=20)
        assert result.stdout.strip() == expected, result.stdout

    def create(path, expected):
        result = subprocess.run([NTEMU, '--log', '0', '--init-administrator', path], env=env, timeout=25)
        assert result.returncode == expected, result.returncode

    query(plain, 'plain.sock', b'disabled')
    create(plain, 70)
    create(selected, 0)
    # The initializer and its server have exited. No inherited socket,
    # process-local name, or cached flag can make this check succeed.
    query(selected, 'cold.sock', b'enabled')
    create(selected, 70)
    query(selected, 'second.sock', b'enabled')
    # cmd creates a separate PE child, not another top-level launcher.
    child = subprocess.run([NTEMU, '--log', '0', '--instance', selected, 'cmd.exe', '/d', '/c',
                            'Z:' + str(Path(fixture('administrator')).resolve()).replace('/', '\\')],
                           env=env | {'NTEMU_SERVER': str(root / 'child.sock')},
                           stdout=subprocess.PIPE, check=True, timeout=20)
    assert child.stdout.strip() == b'enabled', child.stdout
    # A different instance secret must fail native authentication. No silent
    # fallback to the synthetic desktop or resetting the SAM on first use.
    key = selected / 'login.key'
    assert key.stat().st_mode & 0o777 == 0o600
    key.write_bytes(os.urandom(32))
    rejected = subprocess.run([NTEMU, '--instance', selected, fixture('administrator')],
                              env=env | {'NTEMU_SERVER': str(root / 'reject.sock')},
                              stdout=subprocess.PIPE, timeout=20)
    assert rejected.returncode == 70 and not rejected.stdout, rejected.returncode
    query(plain, 'plain.sock', b'disabled')
    query(root / 'fresh', 'fresh.sock', b'disabled')
