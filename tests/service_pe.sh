#!/bin/sh
set -eu
b=${NTEMU_BUILD_DIR:-build}
b=$(realpath -m -- "$b") || exit 1
if [ "${1:-}" = --mounted ]; then
    shift
else
    fixtures=${2:-$b/tests}
    exec python3 "$(dirname "$0")/with_template.py" --file "$fixtures/service_pe.exe" \
        --file "$fixtures/service_client.exe" -- sh "$0" --mounted "$@"
fi
ntemu=${1:-$b/ntemu}
dir=${2:-$b/tests}
for artifact in "$ntemu" "$dir/service_pe.exe" "$dir/service_client.exe"; do
    [ -f "$artifact" ] || { echo "missing artifact: $artifact" >&2; exit 1; }
done
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM
instance=$work/instance
client='C:\service_client.exe'
run_client() {
    expected=$1
    shift
    rc=0
    timeout -k 2 30 "$ntemu" run --instance "$instance" --log 0 "$client" "$@" >"$work/output" 2>&1 || rc=$?
    failure=$instance/rootfs/service.failure
    if [ "$rc" -ne 0 ] || [ "$(cat "$work/output")" != "$expected" ] || [ -f "$failure" ]; then
        printf 'FAIL service_client %s (exit %s)\n' "${1:-own}" "$rc" >&2
        cat "$work/output" >&2
        if [ -f "$failure" ]; then cat "$failure" >&2; fi
        exit 1
    fi
}
for mode in O S; do
    rm -f "$instance/rootfs/stop.marker"
    if [ "$mode" = O ]; then run_client 'service_pe ok'; else run_client 'service_pe shared ok' S; fi
    [ "$(cat "$instance/rootfs/stop.marker")" = grace ] || { echo 'missing STOP receipt' >&2; exit 1; }
done
run_client 'dependencies ok' D

python3 - "$ntemu" "$client" "$work" "$(dirname "$0")" <<'PY'
import os
import select
from pathlib import Path
import subprocess as sp
import sys
import time

ntemu, client, directory, tests = sys.argv[1:]
sys.path.insert(0, tests)
from runtime import ps, runtime

work = Path(directory)
basic = work / 'instance/rootfs'
children = []

def until(condition, description):
    deadline = time.monotonic() + 10
    while not condition():
        if time.monotonic() >= deadline:
            raise RuntimeError('timeout: ' + description)
        time.sleep(.025)

def start(instance, mode):
    with (work / mode).open('wb') as log:
        proc = sp.Popen([ntemu, 'exec', '--instance', instance, '--log', '0', client, mode],
                        stdout=log, stderr=sp.STDOUT)
    children.append(proc)
    return proc

def ready(proc, count=1):
    path = work / proc.args[-1]
    def reached():
        if proc.poll() is not None:
            raise RuntimeError(f'{path.name} exited early: {path.read_text()}')
        return path.read_bytes().count(b'ready\n') == count
    until(reached, path.name + ' ready')

def finish(proc):
    if proc.wait(timeout=10):
        raise RuntimeError((work / proc.args[-1]).read_text())

def cold(instance, mode, expected):
    result = sp.run([ntemu, 'run', '--instance', instance, '--log', '0', client, mode], timeout=30,
                    stdout=sp.PIPE, stderr=sp.STDOUT, text=True)
    if result.returncode or result.stdout != expected + '\n':
        raise RuntimeError(f'cold {mode}: {result.returncode}: {result.stdout}')
    shutdown(instance / 'rootfs')

def shutdown(root):
    for name in ('control.sock', 'kernel.sock'):
        if (root.parent / name).exists():
            raise RuntimeError(f'leftover socket: {name}')
    failure = root / 'service.failure'
    if failure.exists():
        raise RuntimeError(failure.read_text())

def lifecycle(instance, stuck):
    root = instance / 'rootfs'
    marker = root / 'shutdown.marker'
    launcher = start(instance, 'L')
    ready(launcher)
    if stuck:
        (root / 'stuck').touch()
    observer = start(instance, 'A')
    ready(observer)
    (root / 'observed').touch()
    finish(launcher)
    peer = start(instance, 'B')
    finish(peer)
    service = int((work / 'A').read_text().splitlines()[0])
    if (work / 'B').read_text() != f'{service}\n':
        raise RuntimeError('live clients disagree on service PID')
    if marker.exists() or (root / 'stop.marker').exists():
        raise RuntimeError('service stopped while observer still connected')

    # Track the actual Linux child, not the server-local Windows PID.
    # Match the PID reported by SCM, not the other PE children (LSASS).
    pid = ps(instance, ntemu)[service][1]
    process = Path('/proc') / str(pid)
    (root / 'renamed').touch()
    finish(observer)
    time.sleep(.6)
    if marker.exists() or ps(instance, ntemu)[service][1] != pid:
        raise RuntimeError('service stopped after last client disconnected')
    fd = os.pidfd_open(pid)
    try:
        released = time.monotonic()
        with sp.Popen([ntemu, 'shutdown', '--instance', instance]) as stop:
            try:
                until(marker.exists, 'SHUTDOWN delivery')
                if not select.select([fd], [], [], 10)[0]:
                    raise RuntimeError('service child did not exit')
                elapsed = time.monotonic() - released
                if stop.wait(timeout=15):
                    raise RuntimeError('shutdown failed')
            finally:
                if stop.poll() is None:
                    stop.kill()
    finally:
        os.close(fd)
    until(lambda: not process.exists(), 'service child reaped')
    if stuck and elapsed < 2:
        raise RuntimeError('stuck service exited before forced fallback')
    if marker.read_bytes() != (b'stuck' if stuck else b'grace'):
        raise RuntimeError('wrong SHUTDOWN marker')
    if (root / 'stop.marker').exists():
        raise RuntimeError('STOP sent during shutdown')

try:
    shutdown(basic)
    for instance, stuck in ((work / 'grace', False), (work / 'stuck', True)):
        with runtime(instance, ntemu=ntemu):
            lifecycle(instance, stuck)
        shutdown(instance / 'rootfs')
        # Reopen through fresh boots to verify rename, reset and durable deletion.
        cold(instance, 'C', 'cold ok')
        cold(instance, 'X', 'deleted ok')
except Exception:
    for failure in work.glob('*/rootfs/service.failure'):
        print(failure.read_text(), file=sys.stderr)
    raise
finally:
    for proc in children:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
PY
printf 'OK service_pe\n'
