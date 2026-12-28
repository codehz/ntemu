#!/bin/sh
set -eu
ntemu=${1:-./build/ntemu}
dir=${2:-build/tests}
system=$(realpath -e "${NTEMU_ROOT:-rootfs}/Windows/System32")
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
trap 'exit 1' HUP INT TERM

# Share only baseline Windows files, never the source registry overlay or server.
dest="$root/Windows/System32"
mkdir -p "$dest/config"
find "$system" -maxdepth 1 \( -iname '*.nls' -o -iregex '.*/\(ntdll\|kernel32\|kernelbase\|apisetschema\|kernel.appcore\|ucrtbase\|msvcrt\|advapi32\|sechost\|rpcrt4\|bcrypt\|bcryptprimitives\|cryptbase\)\.dll' \) -exec cp -t "$dest" {} +
ln -s "$system/config/SYSTEM" "$dest/config/SYSTEM"
cp "$dir/service_pe.exe" "$root/service_pe.exe"
export NTEMU_ROOT="$root" NTEMU_SERVER="$root/service.sock"
rc=0
timeout -k 2 30 "$ntemu" --root "$root" --log 0 "$dir/service_client.exe" >"$root/output" 2>&1 || rc=$?
out=$(cat "$root/output")
if [ "$rc" -ne 0 ] || [ "$out" != 'service_pe ok' ]; then
    printf 'FAIL service_pe (exit %s): %s\n' "$rc" "$out" >&2
    exit 1
fi
printf 'OK service_pe\n'
