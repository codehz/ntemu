#!/bin/sh
# Only the simulator, not its sibling replacement DLLs, belongs in this run.
set -eu
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp "$1" "$work/ntemu"
export NTEMU_ROOT="${NTEMU_ROOT:-rootfs}" NTEMU_INSTANCE="$work/instance" NTEMU_SERVER="$work/server.sock"
"$work/ntemu" --log 3 "$2" 2>"$work/log" || { tail -60 "$work/log" >&2; exit 1; }
if grep -iE 'nttls\.dll|NtemuTls' "$work/log"; then exit 1; fi
