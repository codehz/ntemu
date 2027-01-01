#!/bin/sh
set -eu
b=${NTEMU_BUILD_DIR:-build}
b=$(realpath -m -- "$b") || exit 1
for artifact in "$b/ntemu" "$b/tests/epm_resolve.exe"; do
    [ -f "$artifact" ] || { echo "missing artifact: $artifact" >&2; exit 1; }
done
python3 - "$b/ntemu" "$b/tests/epm_resolve.exe" <<'PY'
import os, select, subprocess, sys, tempfile
from pathlib import Path

with tempfile.TemporaryDirectory() as tmp:
    sock = tmp + '/server'
    env = dict(os.environ, NTEMU_SERVER=sock)
    result = subprocess.check_output([sys.argv[1], '--log', '0', sys.argv[2]],
                                     env=env, text=True, timeout=10)
    assert 'scm ok' in result, result
    poll = select.poll()
    tracked = set()
    pids = set()
    for path in Path('/proc').glob('[0-9]*/cmdline'):
        try:
            args = path.read_bytes().split(b'\0')
            if args[1:3] == [b'--server', os.fsencode(sock)]:
                tracked.add('server')
            elif args[1:2] in ([b'--system-process'], [b'--child']) and os.fsencode('NTEMU_SERVER=' + sock) in (
                    path.parent / 'environ').read_bytes().split(b'\0'):
                tracked.add(args[2].decode() if args[1] == b'--system-process' else 'PE:' + args[2].decode())
            else:
                continue
            poll.register(os.pidfd_open(int(path.parent.name)), select.POLLIN)
            pids.add(path.parent.name)
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue
    assert {'System', 'server'} <= tracked and 'NetworkService' not in tracked, tracked
    assert sum(name.startswith('PE:') for name in tracked) >= 4, tracked
    os.unlink(sock)
    import time
    deadline = time.monotonic() + 3
    left = len(pids)
    while left:
        events = poll.poll(max(0, int((deadline - time.monotonic()) * 1000)))
        assert events, 'orphaned service or broker'
        for fd, _ in events:
            poll.unregister(fd)
            os.close(fd)
            left -= 1
    print('orphan: server and attached hosts exited after unlink')
PY
