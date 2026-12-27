#!/bin/sh
# Run from the repository root. Cache only verified Windows x64 archives.
set -eu
mkdir -p .work/downloads
stage=$(mktemp -d .work/toolchain.XXXXXX)
trap 'rm -rf "$stage"' EXIT

fetch() {
    url=https://github.com/$1/releases/download/$2/$3
    archive=.work/downloads/$2-$3
    if [ ! -f "$archive" ]; then
        curl -fsSL --retry 3 "$url" -o "$stage/$3"
        echo "$4  $stage/$3" | sha256sum -c -
        mv "$stage/$3" "$archive"
    else
        echo "$4  $archive" | sha256sum -c -
    fi
    7z x -y "-o$5" "$archive" >/dev/null
}

llvm=llvm-mingw-20250613-ucrt-x86_64
fetch mstorsjo/llvm-mingw 20250613 "$llvm.zip" \
    45145c035d9246e1de16f1873aa9afa863d93909f4a8f363e2eb38a04031d3c3 .work
fetch ninja-build/ninja v1.13.1 ninja-win.zip \
    26a40fa8595694dec2fad4911e62d29e10525d2133c9a4230b66397774ae25bf .work/ninja
fetch Kitware/CMake v3.31.8 cmake-3.31.8-windows-x86_64.zip \
    81aa9964dbabd71fe02e7ec50472fd3ad56138c49944515ece9001efbff8d719 .work
