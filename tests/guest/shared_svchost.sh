#!/bin/sh
set -eu
source=$(realpath -e "${NTEMU_ROOT:-rootfs}")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM
export NTEMU_ROOT="$work/template" NTEMU_INSTANCE="$work/instance" NTEMU_SERVER="$work/shared.sock"
cp -a --reflink=auto "$source" "$NTEMU_ROOT"
cp "$2/shared_service.dll" "$NTEMU_ROOT/Windows/System32/"
rc=0
mode=N
if [ "${NTEMU_NATIVE_SCM:-1}" = 0 ]; then mode=B; fi
timeout -k 2 40 "$1" --log 0 "$2/shared_svchost.exe" "$mode" >"$work/output" 2>&1 || rc=$?
if [ "$rc" -ne 0 ] || [ "$(cat "$work/output")" != 'shared svchost ok' ]; then
    echo "FAIL shared svchost (exit $rc)" >&2
    cat "$work/output" >&2
    exit 1
fi
