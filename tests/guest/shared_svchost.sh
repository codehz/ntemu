#!/bin/sh
set -eu
source=$(realpath -e "${NTEMU_ROOT:-rootfs}")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM
export NTEMU_ROOT="$work/template"
cp -a --reflink=auto "$source" "$NTEMU_ROOT"
cp "$2/shared_service.dll" "$NTEMU_ROOT/Windows/System32/"
rc=0
expected='shared svchost ok'
if [ "${3:-}" = --com ]; then expected='shared com ok'; fi
emulator=$1
client=$2/shared_svchost.exe
shift 2
python3 "$(dirname "$0")/../with_session.py" timeout -k 2 40 "$emulator" --log 0 "$client" "$@" >"$work/output" 2>&1 || rc=$?
if [ "$rc" -ne 0 ] || [ "$(cat "$work/output")" != "$expected" ]; then
    echo "FAIL shared svchost (exit $rc)" >&2
    cat "$work/output" >&2
    exit 1
fi
