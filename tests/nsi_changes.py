"""IP Helper change delivery, with address changes confined to a new network namespace."""
from contextlib import ExitStack
import os
from pathlib import Path
import subprocess
import tempfile
from dns_client import run_private_network, setup_network
from runtime import runtime
from with_session import private_instance


def run():
    build = Path(os.environ.get('NTEMU_BUILD_DIR', 'build')).resolve()
    with tempfile.TemporaryDirectory() as work, private_instance() as instance:
        setup_network(work)
        env = dict(os.environ, NTEMU_INSTANCE=instance)
        with runtime(instance, env=env), ExitStack() as stack:
            cmd = [build / 'ntemu', 'exec', '--instance', instance, '--log', '0', build / 'tests/adapters.exe', 'W']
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
    run_private_network('nsi_changes')
