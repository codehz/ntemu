"""A foreground Runtime boots without a guest and owns the instance until stop."""
import os
from pathlib import Path
import signal
import subprocess
import tempfile

from paths import NTEMU

with tempfile.TemporaryDirectory(prefix='ntemu-runtime-') as tmp:
    directory = Path(tmp) / 'instance'
    command = [Path(NTEMU).with_name('ntemu-runtime'), '--instance', directory,
               '--root', os.environ.get('NTEMU_ROOT') or 'rootfs']
    env = dict(os.environ, NTEMU_DISPLAY='headless')
    generations = set()
    for sig in (signal.SIGTERM, signal.SIGINT):
        server = subprocess.Popen(command, env=env, stderr=subprocess.PIPE, text=True)
        try:
            for line in server.stderr:
                if line.startswith('Runtime ready:'):
                    generations.add(line.split('boot=')[1].strip())
                    break
            else:
                raise RuntimeError(f'failed to boot: {server.wait()}')
            assert (directory / 'control.sock').is_socket()
            assert subprocess.run(command, env=env, timeout=5).returncode == 1
            try:
                server.wait(timeout=.5)
                raise AssertionError('idle Runtime exited')
            except subprocess.TimeoutExpired:
                pass
            server.send_signal(sig)
            assert server.wait(timeout=10) == 0
            assert not (directory / 'control.sock').exists()
        finally:
            if server.poll() is None:
                server.kill()
                server.wait()
    assert len(generations) == 2
    print('PASS foreground boot, exclusion, idle survival, cold restart and shutdown')
