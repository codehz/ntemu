#!/bin/sh
set -eu
mkdir -p .work/downloads
stage=$(mktemp -d .work/projects.XXXXXX)
trap 'rm -rf "$stage"' EXIT
dest=${1:-.work/projects}
fetch() {
    name=${1#*/}-$2.zip
    file=.work/downloads/$name
    if [ ! -f "$file" ]; then
        curl -fsSL --retry 3 "https://codeload.github.com/$1/zip/refs/tags/$2" -o "$stage/$name"
        echo "$3  $stage/$name" | sha256sum -c -
        mv "$stage/$name" "$file"
    else
        echo "$3  $file" | sha256sum -c -
    fi
    7z x -y "-o$dest" "$file" >/dev/null
}
fetch madler/zlib v1.3.1 50b24b47bf19e1f35d2a21ff36d2a366638cdf958219a66f30ce0861201760e6
fetch fmtlib/fmt 11.1.4 7e85cbf6125a76daa0f83cd9240eff863d988aca68cd5f66c01ff7b59fa886b6
fetch zeux/pugixml v1.15 0dd4dc16e38bbc1c889d3a59660072450127bac7d19415f3cf5d5d6b25c58b35
fetch libuv/libuv v1.50.0 038f48e48b3d15c9341dfe1fa5099b83b52ac30f15c97a67269163f8f8ab99ac
fetch catchorg/Catch2 v3.8.1 11e422a9d5a0a1732b3845ebb374c2d17e9d04337f3e717b21210be4ec2ec45b
