#!/bin/sh
# Observation only: inherit NTEMU_ROOT and leave guest results uninterpreted.
set -e
ntemu=${1:-./build/ntemu}
base=build/tests/scm_observe
mkdir -p build/tests
clang --target=x86_64-pc-windows-msvc -O1 -fno-builtin -c tests/guest/scm_observe.c -o "$base.obj"
lld-link /nologo /subsystem:console /entry:mainCRTStartup /nodefaultlib \
    /usr/lib/wine/x86_64-windows/libkernel32.a /usr/lib/wine/x86_64-windows/librpcrt4.a \
    "$base.obj" /out:"$base.exe"

account() {
    python3 - "$1" "$ntemu" <<'PY'
import os, sys, time
from pathlib import Path

phase, binary = sys.argv[1:]
root = Path(os.getenv('NTEMU_ROOT') or 'rootfs').resolve()

# Count live same-root processes whose cmdline names this binary (including
# the server's short argv[0] 'ntemu'). Verify exe to exclude shell/helper
# arguments. Sample only before launch or after foreground guests are reaped.
def matches(proc, args):
    return bool(args[0]) and (proc / 'exe').samefile(binary)

for pid in (os.getpid(), os.getppid()):
    proc = Path('/proc') / str(pid)
    if matches(proc, (proc / 'cmdline').read_bytes().split(b'\0')):
        raise SystemExit('baseline helper matched ntemu')

def sample():
    commands = []
    for proc in Path('/proc').glob('[0-9]*'):
        try:
            args = (proc / 'cmdline').read_bytes().rstrip(b'\0').split(b'\0')
            if not matches(proc, args):
                continue
            if args[1:2] == [b'--server']:
                path = args[3]
            elif b'--root' in args:
                path = args[args.index(b'--root') + 1]
            else:
                env = (proc / 'environ').read_bytes().split(b'\0')
                path = next((v[11:] for v in env if v.startswith(b'NTEMU_ROOT=')), b'') or b'rootfs'
            if (proc / 'cwd' / os.fsdecode(path)).resolve() == root:
                commands.append(args)
        except (OSError, IndexError):
            continue  # process exited or inaccessible
    directory = Path(os.getenv('XDG_RUNTIME_DIR') or '/tmp') / f'ntemu-{os.getuid()}'
    sockets = {str(p) for p in directory.glob('session-' + '[0-9a-f]' * 16 + '.sock') if p.is_socket()}
    listeners = {f[7] for row in Path('/proc/net/unix').read_text().splitlines()
                 if len(f := row.split(None, 7)) == 8 and f[3] == '00010000'}
    return (len(commands), len(sockets & listeners)), commands

starting = phase == 'start'
start = time.monotonic()
previous = None
dirty = False
offenders = set()
for step in range(51 if starting else 31):
    time.sleep(max(0, start + step / 10 - time.monotonic()))
    counts, commands = sample()
    if starting and counts != (0, 0):
        dirty = True
        offenders.update(b' '.join(args) for args in commands)
    if step >= 2 and previous == counts == (0, 0):
        break
    previous = counts
else:
    if not starting:
        print(f'procs:end={counts[0]} procs:settled=timeout')
        print(f'server:sockets={counts[1]}')
        offenders.update(b' '.join(args) for args in commands)
    for cmd in sorted(offenders):
        print(os.fsdecode(cmd), file=sys.stderr)
    sys.exit(f'{phase}: idle timeout (processes={counts[0]}, listeners={counts[1]})')

if dirty:
    for cmd in sorted(offenders):
        print(os.fsdecode(cmd), file=sys.stderr)
    sys.exit('start: tree was busy before sampling; leftovers drained, rerun baseline')
if starting:
    print('procs:start=0')
else:
    elapsed = round(1000 * (time.monotonic() - start))
    print(f'procs:end={counts[0]}\nprocs:settled={elapsed}')
    print(f'server:sockets={counts[1]}')
PY
}

account start

unset NTEMU_SCM_ROLE
rc=0
out=$("$ntemu" --log 0 "$base.exe") || rc=$?
if [ -z "$out" ]; then rc=2; fi
printf '%s\n' "$out" | LC_ALL=C sort -k1,1
printf '%s\n' "$out" | awk '{
    for (i = 1; i <= NF; i++) if ($i ~ /^service_pid=[0-9]+$/ && !seen[$i]++) n++
} END { print "service_pids:" (n + 0) }'

if [ -f build/tests/autoproxy.exe ]; then
    python3 - "$ntemu" <<'PY'
import http.server
import subprocess
import sys
import threading

# Serve the successful case from tests/autoproxy.py without its assertions.
pac = b"""function FindProxyForURL(url, host) {
    if (shExpMatch(host, "app.*") && dnsDomainIs(host, ".test")) return "PROXY 127.0.0.1:4567";
    return "DIRECT";
}"""

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path != '/proxy.pac':
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header('Content-Type', 'application/x-ns-proxy-autoconfig')
        self.send_header('Content-Length', str(len(pac)))
        self.end_headers()
        self.wfile.write(pac)

with http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler) as server:
    thread = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
    thread.start()
    try:
        url = f'http://127.0.0.1:{server.server_port}/proxy.pac'
        result = subprocess.run([sys.argv[1], '--log', '0', 'build/tests/autoproxy.exe', url],
                                stdout=subprocess.PIPE, text=True, timeout=15)
        summary = ' '.join(result.stdout.splitlines())[:120]
        print(f'winhttp:{summary} exit={result.returncode}')
    except subprocess.TimeoutExpired:
        print('winhttp:timeout')
    finally:
        server.shutdown()
        thread.join()
PY
else
    echo winhttp:fixture-missing
fi
account end
[ "$rc" -le 1 ] || exit "$rc"
