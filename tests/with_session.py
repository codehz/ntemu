#!/usr/bin/env python3
"""Run one scenario with a disposable instance and private server socket."""
import os
import subprocess
import sys
import tempfile


if __name__ == '__main__':
    if len(sys.argv) < 2:
        sys.exit('usage: with_session.py COMMAND [ARG...]')
    with tempfile.TemporaryDirectory(prefix='ntemu-', dir='/tmp') as tmp:
        env = dict(os.environ, NTEMU_SERVER=tmp + '/server.sock')
        env.pop('NTEMU_INSTANCE', None)
        status = subprocess.run(sys.argv[1:], env=env).returncode
    sys.exit(status if status >= 0 else 128 - status)
