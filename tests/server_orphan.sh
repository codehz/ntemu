#!/bin/sh
set -eu
b=${NTEMU_BUILD_DIR:-build}
b=$(realpath -m -- "$b") || exit 1
for artifact in "$b/ntemu" "$b/tests/epm_resolve.exe"; do
    [ -f "$artifact" ] || { echo "missing artifact: $artifact" >&2; exit 1; }
done
python3 "$(dirname "$0")/with_template.py" --file "$b/tests/epm_resolve.exe" -- python3 - "$b/ntemu" "$(dirname "$0")" <<'PY'
import os, select, subprocess, sys, tempfile, time
from pathlib import Path, PureWindowsPath

binary, tests = sys.argv[1:]
sys.path.insert(0, tests)
from runtime import ps, runtime

with tempfile.TemporaryDirectory() as tmp:
    instance = Path(tmp) / 'instance'
    sock = instance / 'control.sock'
    poll = select.poll()
    tracked = {}

    def track(pid, name):
        fd = os.pidfd_open(pid)
        tracked[fd] = (pid, name)
        poll.register(fd, select.POLLIN)

    with runtime(instance, ntemu=binary) as server:
        probe = subprocess.run([binary, 'exec', '--instance', instance, '--log', '0', r'C:\epm_resolve.exe'],
                               text=True, stdout=subprocess.PIPE, timeout=15)
        assert not probe.returncode and 'scm ok' in probe.stdout, (probe.returncode, probe.stdout)

        table = ps(instance, binary)
        scm, = (pid for pid, (_, _, image) in table.items() if PureWindowsPath(image).name.lower() == 'services.exe')
        track(server.pid, 'runtime')
        for pid, (_, host, image) in table.items():
            if not host:
                continue
            try:
                track(host, PureWindowsPath(image).name)
            except ProcessLookupError:
                continue
        names = [name for _, name in tracked.values()]
        assert any(host == table[scm][1] and name.lower() == 'services.exe' for host, name in tracked.values()), names
        assert not {'System', 'NetworkService'}.intersection(names), names
        assert sum(name.lower() == 'svchost.exe' for name in names) >= 4, names
        # Losing the control path is not a shutdown request. The foreground
        # owner must still drain all attached hosts on SIGTERM without it.
        sock.unlink()
        server.terminate()
        deadline = time.monotonic() + 5
        while tracked:
            events = poll.poll(max(0, int((deadline - time.monotonic()) * 1000)))
            assert events, f'orphaned service or broker: {list(tracked.values())}'
            for fd, _ in events:
                poll.unregister(fd)
                os.close(fd)
                del tracked[fd]
        assert not sock.exists(), 'a worker restarted the unlinked server'
        print(f'orphan: runtime, services.exe ({scm}) and attached hosts exited without control socket')
PY
