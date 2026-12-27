#!/bin/sh
# Runs the guest regression fixtures built by `make tests`.
ntemu=${1:-./build/ntemu}
dir=${2:-build/tests}
fail=0

run() {
    name=$1
    want=$2
    out=$(timeout 20 "$ntemu" --log 0 "$dir/$name.exe" 2>&1)
    rc=$?
    if [ "$rc" -ne 0 ]; then
        echo "FAIL $name (exit $rc): $out"
        fail=1
    elif [ "$out" != "$want" ]; then
        echo "FAIL $name output: '$out'"
        fail=1
    else
        echo "OK $name"
    fi
}

rm -f "$dir"/nt-file-*.tmp "$dir"/nt-dir-*.tmp
run process "$(printf 'child ok\nprocess ok')"
run wnf "wnf ok"
run registry "registry ok"
run object "object ok"
run directory "dir ok"
run thread "thread ok"
run ctx "context ok"
run file "file ok"
run sync "sync ok"
run sync_edge "sync edge ok"
run pipes "pipes ok"
rm -f "$dir"/nt-file-*.tmp "$dir"/nt-dir-*.tmp

if [ "$fail" -eq 0 ]; then
    echo "ALL OK"
    exit 0
fi
exit 1
