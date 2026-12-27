#!/bin/sh
set -eu
make -s -j4 build/ntemu build/tests/epm_resolve.exe
python3 - <<'PY'
import os, select, subprocess, tempfile
from pathlib import Path

with tempfile.TemporaryDirectory() as tmp:
    sock = tmp + '/server'
    env = dict(os.environ, NTEMU_SERVER=sock)
    result = subprocess.check_output(['./build/ntemu', '--log', '0', 'build/tests/epm_resolve.exe'],
                                     env=env, text=True, timeout=10)
    assert 'scm ok' in result, result
    poll = select.poll()
    tracked = set()
    for path in Path('/proc').glob('[0-9]*/cmdline'):
        try:
            args = path.read_bytes().split(b'\0')
            if args[1:3] == [b'--server', os.fsencode(sock)]:
                tracked.add('server')
            elif args[1:2] == [b'--system-process'] and os.fsencode('NTEMU_SERVER=' + sock) in (
                    path.parent / 'environ').read_bytes().split(b'\0'):
                tracked.add(args[2].decode())
            else:
                continue
            poll.register(os.pidfd_open(int(path.parent.name)), select.POLLIN)
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue
    assert {'System', 'NetworkService', 'server'} <= tracked, tracked
    os.unlink(sock)
    import time
    deadline = time.monotonic() + 3
    left = len(tracked)
    while left:
        events = poll.poll(max(0, int((deadline - time.monotonic()) * 1000)))
        assert events, 'orphaned service or broker'
        for fd, _ in events:
            poll.unregister(fd)
            os.close(fd)
            left -= 1
    print('orphan: server and attached hosts exited after unlink')
PY
