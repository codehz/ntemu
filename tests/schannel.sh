#!/bin/sh
# Only the simulator executables, not their sibling replacement DLLs, belong here.
set -eu
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp "$1" "$work/ntemu"
bindir=$(dirname "$1")
cp "$bindir/ntemu-runtime" "$bindir/ntemu-host" "$bindir/ntemu-driver" "$work/"
export NTEMU_ROOT="${NTEMU_ROOT:-rootfs}"
python3 "$(dirname "$0")/with_session.py" "$work/ntemu" run --log 3 "$2" 2>"$work/log" || { tail -60 "$work/log" >&2; exit 1; }
if grep -iE 'nttls\.dll|NtemuTls' "$work/log"; then exit 1; fi
