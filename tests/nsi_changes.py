"""IP Helper change delivery, with address changes confined to a new network namespace."""
from contextlib import ExitStack
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from dns_client import setup_network
from with_session import private_instance


def run():
    build = Path(os.environ.get('NTEMU_BUILD_DIR', 'build')).resolve()
    with tempfile.TemporaryDirectory() as work, private_instance() as instance:
        setup_network(work)
        env = dict(os.environ, NTEMU_INSTANCE=instance)
        with ExitStack() as stack:
            cmd = [build / 'ntemu', '--log', '0', build / 'tests/adapters.exe', 'W']
            apps = [stack.enter_context(subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True, env=env))
                    for _ in range(2)]
            for expected, action in [('watching', 'add'), ('added', 'del')]:
                for app in apps:
                    line = app.stdout.readline().strip()
                    if line != expected:
                        raise RuntimeError(f'expected {expected}, got {line!r}')
                subprocess.run(['ip', 'address', action, '192.0.2.17/32', 'dev', 'lo'], check=True)
            for app in apps:
                output = app.stdout.read().strip()
                if app.wait() or output != 'adapters ok':
                    raise RuntimeError(f'callback failure: {output!r}')
            print('Both NSI clients received addition and deletion of 192.0.2.17')


if __name__ == '__main__':
    if not all(shutil.which(tool) for tool in ('ip', 'unshare', 'mount')):
        sys.exit(77)
    # Never run ip in the invoking namespace, including on a failed unshare.
    if subprocess.run(['unshare', '-Urnm', 'true']).returncode:
        sys.exit(77)
    script = 'import sys; sys.path.insert(0, sys.argv[1]); from nsi_changes import run; run()'
    sys.exit(subprocess.call(['unshare', '-Urnm', sys.executable, '-c', script, str(Path(__file__).resolve().parent)]))
