#!/usr/bin/env python3
"""Run one scenario with a disposable instance."""
from contextlib import contextmanager
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time


@contextmanager
def private_instance():
    with tempfile.TemporaryDirectory(prefix='ntemu-') as tmp:
        instance = Path(tmp) / 'instance'
        try:
            yield str(instance)
        finally:
            # Allow service rundown and final stats writes before removing the tree.
            deadline = time.monotonic() + 10
            while (instance / 'kernel.sock').is_socket():
                if time.monotonic() >= deadline:
                    raise TimeoutError(f'server did not exit: {instance}')
                time.sleep(.025)


if __name__ == '__main__':
    if len(sys.argv) < 2:
        sys.exit('usage: with_session.py COMMAND [ARG...]')
    with private_instance() as instance:
        env = dict(os.environ, NTEMU_INSTANCE=instance)
        status = subprocess.run(sys.argv[1:], env=env).returncode
    sys.exit(status if status >= 0 else 128 - status)
