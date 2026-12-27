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
    python3 - "$1" "$ntemu" ${2-} ${3-} <<'PY'
import os, sys, time
from pathlib import Path

phase, binary, *initial = sys.argv[1:]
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

if phase == 'start':
    counts, _ = sample()
    print(*counts)
else:
    baseline = tuple(map(int, initial))
    start = time.monotonic()
    previous = None
    for step in range(31):
        time.sleep(max(0, start + step / 10 - time.monotonic()))
        counts, commands = sample()
        # A plateau above baseline can be the server's idle grace period.
        if step >= 2 and previous == counts == baseline:
            elapsed = round(1000 * (time.monotonic() - start))
            print(f'procs:end={counts[0]}\nprocs:settled={elapsed}')
            break
        previous = counts
    else:
        print(f'procs:end={counts[0]} procs:settled=timeout')
        for args in commands:
            print(os.fsdecode(b' '.join(args)), file=sys.stderr)
    print(f'server:sockets={counts[1]}')
PY
}

initial=$(account start)
printf 'procs:start=%s\n' "${initial% *}"

unset NTEMU_SCM_ROLE
rc=0
out=$("$ntemu" --log 0 "$base.exe") || rc=$?
if [ -z "$out" ]; then rc=2; fi
printf '%s\n' "$out" | LC_ALL=C sort -k1,1

if [ -f build/tests/autoproxy.exe ]; then
    proxy_rc=0
    proxy=$("$ntemu" --log 0 build/tests/autoproxy.exe) || proxy_rc=$?
    summary=$(printf '%s' "$proxy" | tr '\r\n' '  ' | cut -c1-120)
    printf 'winhttp:%s exit=%s\n' "$summary" "$proxy_rc"
else
    echo winhttp:fixture-missing
fi
account end "${initial% *}" "${initial#* }"
[ "$rc" -le 1 ] || exit "$rc"
