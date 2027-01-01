"""Activate a private profile through a real systemd listener, not the user manager."""
import os
from pathlib import Path
import subprocess as sp
import tempfile
import time

from paths import BUILD, NTEMU, fixture

with tempfile.TemporaryDirectory(prefix='ntemu-activate-') as tmp:
    env = dict(os.environ, XDG_RUNTIME_DIR=tmp, XDG_CONFIG_HOME=tmp)
    directory = Path(tmp) / 'ntemu'
    (directory / 'profiles').mkdir(parents=True)
    instance = Path(tmp) / 'instance'
    (directory / 'profiles/default.toml').write_text(
        f'[instance]\ndirectory="{instance}"\n[display]\nbackend="headless"\n')
    socket = directory / 'default.sock'
    args = ['systemd-socket-activate', '--seqpacket', '--fdname=control', '-l', socket,
            '-E', 'XDG_CONFIG_HOME', '-E', 'XDG_RUNTIME_DIR', BUILD / 'ntemu-runtime',
            '--profile', 'default', '--root', env.get('NTEMU_ROOT') or 'rootfs']
    with sp.Popen(args, env=env) as runtime:
        try:
            deadline = time.monotonic() + 5
            while not socket.is_socket():
                if runtime.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError('listener failed')
                time.sleep(.01)
            assert sp.run([NTEMU, 'status'], env=env, capture_output=True, timeout=3).returncode == 70
            assert not instance.exists()
            clients = [sp.Popen([NTEMU, 'exec', fixture('hello_exit')], env=env) for _ in range(3)]
            assert [p.wait(timeout=30) for p in clients] == [42] * 3
            sp.run([NTEMU, 'shutdown'], env=env, check=True, timeout=10)
            assert runtime.wait(timeout=10) == 0 and socket.is_socket()
        finally:
            if runtime.poll() is None:
                runtime.terminate()
                runtime.wait(timeout=10)
    print('PASS nonactivating status, concurrent activation, retained listener')
