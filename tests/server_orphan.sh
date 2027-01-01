#!/bin/sh
set -eu
b=${NTEMU_BUILD_DIR:-build}
b=$(realpath -m -- "$b") || exit 1
for artifact in "$b/ntemu" "$b/tests/epm_resolve.exe"; do
    [ -f "$artifact" ] || { echo "missing artifact: $artifact" >&2; exit 1; }
done
python3 - "$b/ntemu" "$b/tests/epm_resolve.exe" <<'PY'
import os, re, select, shutil, subprocess, sys, tempfile, time
from pathlib import Path

with tempfile.TemporaryDirectory() as tmp:
    work = Path(tmp)
    template = work / 'template'
    source = Path(os.getenv('NTEMU_ROOT') or 'rootfs').resolve()
    subprocess.run(['cp', '-a', '--reflink=auto', source, template], check=True)
    shutil.copy(sys.argv[2], template)
    sock, log = work / 'server.sock', work / 'server.log'
    env = dict(os.environ, NTEMU_ROOT=str(template), NTEMU_INSTANCE=str(work / 'instance'),
               NTEMU_SERVER=str(sock), NTEMU_LOG='3')
    env.pop('NTEMU_NATIVE_SCM', None)
    with log.open('wb') as output:
        server = subprocess.Popen([sys.argv[1], '--server', sock], env=env, stderr=output)
    poll = select.poll()
    tracked = {}

    def track(pid, name):
        fd = os.pidfd_open(pid)
        tracked[fd] = (pid, name)
        poll.register(fd, select.POLLIN)

    try:
        deadline = time.monotonic() + 15
        while not sock.is_socket():
            assert server.poll() is None and time.monotonic() < deadline, 'server startup failed'
            time.sleep(.025)
        probe = subprocess.run([sys.argv[1], '--log', '0', r'C:\epm_resolve.exe'],
                               env=env, text=True, stdout=subprocess.PIPE, timeout=15)
        assert not probe.returncode and 'scm ok' in probe.stdout, (probe.returncode, probe.stdout)

        # Match the server's System reservation to a live PE child, not the
        # built-in System host or an unrelated service on another socket.
        match = re.search(rb'kind=System generation=\d+ pid=(\d+)', log.read_bytes())
        assert match, 'no SCM reservation'
        scm = 'PE:' + match[1].decode()
        track(server.pid, 'server')
        children = Path(f'/proc/{server.pid}/task/{server.pid}/children')
        for pid in children.read_text().split():
            try:
                args = (Path('/proc') / pid / 'cmdline').read_bytes().split(b'\0')
                if args[1:2] == [b'--child']:
                    track(int(pid), 'PE:' + args[2].decode())
                elif args[1:2] == [b'--system-process']:
                    track(int(pid), args[2].decode().removeprefix('services:'))
            except (FileNotFoundError, ProcessLookupError):
                continue
        names = {name for _, name in tracked.values()}
        assert scm in names and not {'System', 'NetworkService'} & names, (scm, names)
        assert sum(name.startswith('PE:') and name != scm for name in names) >= 4, names
        sock.unlink()
        deadline = time.monotonic() + 3
        while tracked:
            events = poll.poll(max(0, int((deadline - time.monotonic()) * 1000)))
            assert events, f'orphaned service or broker: {list(tracked.values())}'
            for fd, _ in events:
                poll.unregister(fd)
                os.close(fd)
                del tracked[fd]
        print(f'orphan: server, services.exe ({scm}) and attached hosts exited after unlink')
    finally:
        for fd in tracked:
            os.close(fd)
        if server.poll() is None:
            server.kill()
        server.wait(timeout=5)
PY
