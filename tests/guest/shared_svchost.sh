#!/bin/sh
set -eu
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM
rc=0
expected='shared svchost ok'
if [ "${3:-}" = --com ]; then expected='shared com ok'; fi
emulator=$1
fixtures=$2
shift 2
tests=$(dirname "$0")/..
python3 "$tests/with_template.py" --system32 "$fixtures/shared_service.dll" -- \
    python3 "$tests/with_session.py" timeout -k 2 40 "$emulator" run --log 0 "$fixtures/shared_svchost.exe" "$@" >"$work/output" 2>&1 || rc=$?
if [ "$rc" -ne 0 ] || [ "$(cat "$work/output")" != "$expected" ]; then
    echo "FAIL shared svchost (exit $rc)" >&2
    cat "$work/output" >&2
    exit 1
fi
