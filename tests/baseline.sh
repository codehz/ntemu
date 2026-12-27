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
import os, sys
from pathlib import Path

phase, binary = sys.argv[1:]
root = Path(os.getenv('NTEMU_ROOT') or 'rootfs').resolve()
count = 0
for proc in Path('/proc').glob('[0-9]*'):
    try:
        args = (proc / 'cmdline').read_bytes().rstrip(b'\0').split(b'\0')
        if not args[0] or not (proc / 'exe').samefile(binary):
            continue
        if args[1:2] == [b'--server']:
            path = args[3]
        elif b'--root' in args:
            path = args[args.index(b'--root') + 1]
        else:
            env = (proc / 'environ').read_bytes().split(b'\0')
            path = next((v[11:] for v in env if v.startswith(b'NTEMU_ROOT=')), b'') or b'rootfs'
        if (proc / 'cwd' / os.fsdecode(path)).resolve() == root:
            count += 1
    except (OSError, IndexError):
        continue  # process exited or inaccessible
print(f'procs:{phase}={count}')
if phase == 'end':
    directory = Path(os.getenv('XDG_RUNTIME_DIR') or '/tmp') / f'ntemu-{os.getuid()}'
    sockets = {str(p) for p in directory.glob('session-' + '[0-9a-f]' * 16 + '.sock') if p.is_socket()}
    listeners = {f[7] for row in Path('/proc/net/unix').read_text().splitlines()
                 if len(f := row.split(None, 7)) == 8 and f[3] == '00010000'}
    print(f'server:sockets={len(sockets & listeners)}')
PY
}

account start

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
account end
[ "$rc" -le 1 ] || exit "$rc"
