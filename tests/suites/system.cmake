nt_scenario(extra.architecture-baseline LABELS system architecture-baseline
    INPUTS ntemu guest_sync_edge guest_thread guest_process_shutdown guest_job_limits
        guest_ob_remote guest_transfer guest_overlapped guest_io_remote guest_user_position guest_user_destroy
    COMMAND "${Python3_EXECUTABLE}" tests/architecture_baseline.py)
nt_scenario(extra.registry-cold LABELS system registry-cold INPUTS ntemu guest_registry_read guest_registry_cold
    COMMAND "${Python3_EXECUTABLE}" tests/registry_cold.py)
nt_scenario(extra.instance-isolation LABELS system instance-isolation INPUTS ntemu
    COMMAND "${Python3_EXECUTABLE}" tests/instance_isolation.py)
nt_scenario(extra.administrator LABELS system administrator INPUTS ntemu guest_administrator
    COMMAND "${Python3_EXECUTABLE}" tests/administrator.py)
nt_scenario(extra.compat LABELS system compat INPUTS ntemu
    COMMAND "${Python3_EXECUTABLE}" tests/compat.py)
nt_scenario(extra.file-slow LABELS system file-slow INPUTS ntemu guest_file guest_pipes
    COMMAND "${Python3_EXECUTABLE}" tests/file_slow.py "${CMAKE_BINARY_DIR}/ntemu" "${CMAKE_BINARY_DIR}/tests")
nt_scenario(extra.server-orphan LABELS system server-orphan INPUTS ntemu guest_epm_resolve
    COMMAND sh tests/server_orphan.sh)
nt_scenario(extra.host-lifecycle LABELS system host-lifecycle TIMEOUT 240
    INPUTS ntemu guest_autoproxy guest_scm_lifecycle lifecycle_epm lifecycle_gate
    COMMAND sh tests/host_lifecycle.sh)
nt_scenario(extra.native-scm LABELS system native-scm
    INPUTS ntemu guest_sleep guest_schannel guest_dwrite guest_scm_restart guest_user_theme
    COMMAND "${Python3_EXECUTABLE}" tests/native_scm.py)
nt_scenario(extra.themes-start LABELS system themes-start INPUTS ntemu guest_user_theme guest_user_seamless
    COMMAND "${Python3_EXECUTABLE}" tests/themes_start.py)
nt_scenario(extra.eventlog LABELS system eventlog TIMEOUT 60
    INPUTS ntemu guest_event_classic guest_event_write guest_event_subscribe
    COMMAND "${Python3_EXECUTABLE}" tests/eventlog.py)
nt_scenario(extra.wmi LABELS system wmi TIMEOUT 60 INPUTS ntemu guest_wmi guest_scm_restart
    COMMAND "${Python3_EXECUTABLE}" tests/wmi.py)
set_tests_properties(extra.server-orphan extra.host-lifecycle extra.native-scm PROPERTIES RUN_SERIAL TRUE)
