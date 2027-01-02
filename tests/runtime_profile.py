"""Only the runtime profile, not each exec client, selects shared policy."""
from pathlib import Path
import os
import subprocess as sp
import tempfile

from paths import BUILD, NTEMU

with tempfile.TemporaryDirectory(prefix='ntemu-profile-') as tmp:
    base = Path(tmp)
    profiles = base / 'ntemu/profiles'
    profiles.mkdir(parents=True)
    instance = base / 'windows'
    default = profiles / 'default.toml'
    default.write_text(f'[instance]\ndirectory = "{instance}"\n[display]\nbackend = "headless"\n'
                       '[desktop]\ncolor_mode = "dark"\n[network]\nproxy = "http://127.0.0.1:7134"\n')
    conflict = profiles / 'other.toml'
    conflict.write_text(default.read_text())
    env = dict(os.environ, XDG_RUNTIME_DIR=tmp, XDG_CONFIG_HOME=tmp, NTEMU_COLOR_MODE='light',
               SSL_CERT_FILE=str(base / 'nonexistent'), NTEMU_DISPLAY='wayland')
    runtime = sp.Popen([BUILD / 'ntemu-runtime', '--profile', 'default', '--root', env.get('NTEMU_ROOT') or 'rootfs'],
                       env=env, stderr=sp.PIPE, text=True)
    try:
        for line in runtime.stderr:
            if line.startswith('Runtime ready:'):
                break
        else:
            raise RuntimeError('profile boot failed')
        def reject(command, *args):
            result = sp.run([NTEMU, command, '--profile', 'other', *args], env=env,
                            capture_output=True, timeout=10)
            assert result.returncode == 70 and b'profile mismatch' in result.stderr, result
            assert not result.stdout, result

        program = ('cmd.exe', '/d', '/c', 'set')
        reject('exec', *program)
        for command in ('status', 'ps', 'shutdown'):
            reject(command)
        # Force the activation route to reach the same live runtime under the wrong name.
        conflict.write_text(f'[instance]\ndirectory = "{base / "offline"}"\n')
        (base / 'ntemu/other.sock').symlink_to(instance / 'control.sock')
        reject('exec', *program)

        status = sp.check_output([NTEMU, 'status', '--profile', 'default'], env=env, timeout=10)
        assert f'pid={runtime.pid}'.encode() in status, status
        direct = ('--instance', instance)
        assert sp.check_output([NTEMU, 'status', *direct], env=env, timeout=10) == status
        output = sp.check_output([NTEMU, 'exec', *direct, *program], env=env, timeout=10)
        assert b'NTEMU_COLOR_MODE=dark' in output, output
        for backend, proxy in [('headless', 'http://localhost:9999'), ('x11', 'http://localhost:9090')]:
            output = sp.check_output([NTEMU, 'exec', *program],
                                     env=dict(env, NTEMU_DISPLAY=backend, http_proxy=proxy), timeout=10)
            assert b'NTEMU_COLOR_MODE=dark' in output and b'http_proxy=http://127.0.0.1:7134' in output, output
        sp.run([NTEMU, 'shutdown', '--profile', 'default'], env=env, check=True, timeout=10)
        assert runtime.wait(timeout=5) == 0
    finally:
        if runtime.poll() is None:
            runtime.terminate()
            runtime.wait(timeout=10)
    default.write_text('[instance]\ndirectory="/tmp"\ndirectory="/tmp"\n')
    assert sp.run([NTEMU, 'status'], env=env, capture_output=True).returncode == 70
    default.write_text(f'[instance]\ndirectory="{instance}"\n[desktop]\ntheme="classic"\n')
    rejected = sp.run([NTEMU, 'status'], env=env, capture_output=True)
    assert rejected.returncode == 70 and b'unknown setting' in rejected.stderr, rejected
    print('PASS profile policy independent of caller display, proxy, CA and color mode')
