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
        for backend, proxy in [('headless', 'http://localhost:9999'), ('x11', 'http://localhost:9090')]:
            output = sp.check_output([NTEMU, 'exec', 'cmd.exe', '/d', '/c', 'set'],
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
    print('PASS profile policy independent of caller display, proxy, CA and theme')
