#!/bin/sh
# Runs the guest regression fixtures built by `make tests`.
ntemu=${1:-./build/ntemu}
dir=${2:-build/tests}
fail=0
export NTEMU_DISPLAY=headless

run() {
    name=$1
    want=$2
    if [ "${3:-0}" -eq 0 ]; then
        out=$(timeout 20 "$ntemu" --log 0 "$dir/$name.exe" 2>&1)
    else
        # An uncaught exception may also report missing WerFault on stderr.
        out=$(timeout 20 "$ntemu" --log 0 "$dir/$name.exe")
    fi
    rc=$?
    if [ "$rc" -ne "${3:-0}" ]; then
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
run process_shutdown "process shutdown ok"
DISPLAY= WAYLAND_DISPLAY= NTEMU_TERMINAL= run console "console ok"
run console_ctrl "console ctrl ok"
DISPLAY= WAYLAND_DISPLAY= NTEMU_TERMINAL= python3 tests/console_tty.py "$ntemu" "$dir/console_tty.exe" "$dir/console_gui.exe" || fail=1
run wnf "wnf ok"
run registry "registry ok"
run registry_abi "registry_abi ok"
run registry_process "registry_process ok"
run registry_notify "registry_notify ok"
run registry_security "registry_security ok"
run registry_transaction "registry_transaction ok"
run object "object ok"
run ob_remote "ob_remote ok"
run ob_counts "ob_counts ok"
run transfer "transfer ok"
run job "job ok"
run job_limits "job limits ok"
run directory "dir ok"
run notify "notify ok"
run thread "thread ok"
run token "token ok"
run security "security ok"
run namespace "namespace ok"
run lpc "lpc ok"
run csr "csr ok"
run desktop "desktop ok"
run user_queue "user queue ok"
run user_layout "user_layout ok"
run user_timer "user_timer ok"
run user_callback "user_callback ok"
run user_menu "user_menu ok"
run user_shortcut "user_shortcut ok"
run user_class "user_class ok"
run user_atoms "user_atoms ok"
run user_window "user_window ok"
run user_destroy "user_destroy ok"
run user_send "user_send ok"
run user_find "user_find ok"
run user_position "user_position ok"
run user_dpi "user_dpi ok"
run user_dpi_pmv2 "user_dpi_pmv2 ok"
run user_gdi "user_gdi ok"
run user_metrics "user_metrics ok"
run user_icons "user_icons ok"
run user_branding "user_branding ok"
run dwrite "dwrite ok"
run user_font "user_font ok"
run user_enumfont "user_enumfont ok"
run user_glyph "user_glyph ok"
run user_dib "user_dib ok"
run user_blit "user_blit ok"
run user_gradient "user_gradient ok"
run user_dc "user_dc ok"
run user_controls "user_controls ok"
run user_combo "user_combo ok"
run user_scroll "user_scroll ok"
run user_control "user_control ok"
run user_common "user_common ok"
run user_common6 "user_common ok"
run user_dialog "user_dialog ok"
run user_dlu "user_dlu ok"
run user_file_dialog "user_file_dialog ok"
run user_ole "user_ole ok"
run user_paint "user_paint ok"
run user_monitor "user_monitor ok"
run user_seamless "user_seamless ok"
run user_shape "user_shape ok"
python3 tests/csr_session.py "$ntemu" "$dir/csr.exe" || fail=1
run alpc "alpc ok"
run alpc_sid "alpc sid ok"
run alpc_async "alpc async ok"
run lrpc_host "lrpc host ok"
run epm_resolve "ncalrpc:[NTSVCS] scm ok"
run lsa "lsa catalog and username ok"
run scm_query "scm query ok"
sh tests/service_pe.sh "$ntemu" "$dir" || fail=1
run ctx "context ok"
run seh "seh ok"
run x87 "x87 OK"
run stack_guard "stack guard ok"
run unwind "unwind ok"
run unwind_dll "unwind_dll ok"
run unwind_rethrow "unwind_rethrow ok"
run unhandled "" 5
run file "file ok"
run range_wait "range wait ok"
run sync "sync ok"
run sync_edge "sync edge ok"
run iocp "iocp ok"
run threadpool "threadpool ok"
run apc "apc ok"
run timer "timer ok"
run overlapped "overlapped ok"
run io_remote "io remote ok"
run tp_io "pool io ok"
run pipes "pipes ok"
run winsock "winsock ok"
run inet6 "inet6 ok"
run resolve "resolve ok"
run adapters "adapters ok"
run routes "routes ok"
rm -f "$dir"/nt-file-*.tmp "$dir"/nt-dir-*.tmp

if [ "$fail" -eq 0 ]; then
    echo "ALL OK"
    exit 0
fi
exit 1
