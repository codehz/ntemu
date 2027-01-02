function(nt_host_test name)
    add_executable(${name} ${ARGN})
    set_target_properties(${name} PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${fixtures}")
    target_compile_options(${name} PRIVATE -UNDEBUG)
    target_link_libraries(${name} PRIVATE nt_host)
    if(name STREQUAL "resize_preview")
        target_include_directories(${name} PRIVATE "${PROJECT_SOURCE_DIR}/components/display" "${PROJECT_SOURCE_DIR}/src/common")
    else()
        target_link_libraries(${name} PRIVATE nt_core_headers)
    endif()
    add_dependencies(test-inputs ${name})
    add_test(NAME host.${name} COMMAND ${name} WORKING_DIRECTORY "${PROJECT_SOURCE_DIR}")
    set_tests_properties(host.${name} PROPERTIES LABELS host ENVIRONMENT "${test_environment}")
endfunction()

set(src "${PROJECT_SOURCE_DIR}/src")
set(reg "${src}/registry")
set(hive "${reg}/hive_view.cpp" "${reg}/registry_name.cpp")
set(tree ${hive} "${reg}/tree.cpp" "${reg}/tree_index.cpp" "${reg}/key_security.cpp")
set(mutation ${tree} "${reg}/mutation.cpp")
set(hive_io ${mutation} "${reg}/hive_io.cpp" "${src}/common/util.cpp")
set(store "${reg}/store.cpp" "${reg}/journal.cpp" "${reg}/snapshot.cpp")
nt_host_test(kernel_wire kernel_wire.cpp "${src}/common/protocol.cpp")
nt_host_test(driver_io driver_io.cpp "${src}/common/driver_io.cpp" "${src}/common/util.cpp" "${src}/server/condrv_queue.cpp")
set_property(TEST host.driver_io APPEND PROPERTY LABELS driver)
nt_host_test(lrpc_codec rpc/codec.cpp "${src}/rpc/lrpc.cpp")
nt_host_test(cm_names registry/names.cpp "${reg}/registry_name.cpp")
nt_host_test(cm_hive registry/hive.cpp ${hive})
nt_host_test(cm_info registry/info.cpp "${reg}/registry_info.cpp")
nt_host_test(cm_tree registry/tree.cpp ${tree})
nt_host_test(cm_mutation registry/mutation.cpp ${mutation})
nt_host_test(cm_store registry/store.cpp ${store})
nt_host_test(cm_hive_io registry/hive_io.cpp ${hive_io})
nt_host_test(cm_manager registry/manager.cpp ${hive_io} ${store}
    "${reg}/cm_manager.cpp" "${reg}/overlay_codec.cpp" "${src}/common/ntsync.cpp")
nt_host_test(menu_position menu_position.cpp)
nt_host_test(user_input user_input.cpp)
nt_host_test(resize_preview resize_preview.cpp)
add_test(NAME host.layers COMMAND "${Python3_EXECUTABLE}" tests/check_layers.py WORKING_DIRECTORY "${PROJECT_SOURCE_DIR}")
set_tests_properties(host.layers PROPERTIES LABELS host ENVIRONMENT "${test_environment}")

add_test(NAME host.driver_condrv COMMAND "${Python3_EXECUTABLE}" tests/driver_routes.py
    "$<TARGET_FILE:ntemu-driver>" --probe-condrv WORKING_DIRECTORY "${PROJECT_SOURCE_DIR}")
set_tests_properties(host.driver_condrv PROPERTIES LABELS "host;driver" TIMEOUT 10)
add_test(NAME host.driver_routes COMMAND "${Python3_EXECUTABLE}" tests/driver_routes.py
    "$<TARGET_FILE:ntemu-driver>" WORKING_DIRECTORY "${PROJECT_SOURCE_DIR}")
set_tests_properties(host.driver_routes PROPERTIES LABELS "host;driver" TIMEOUT 10)

nt_scenario(driver.files LABELS guest driver TIMEOUT 30
    INPUTS ntemu-driver guest_driver_sys guest_driver_files
    ENVIRONMENT "NTEMU_NATIVE_DRIVER=${fixtures}/driver_files.sys"
    COMMAND "${Python3_EXECUTABLE}" tests/run_case.py driver_files --stdout-only "--expect=driver files ok")
nt_scenario(driver.service LABELS guest driver TIMEOUT 30
    INPUTS ntemu-driver guest_driver_sys guest_driver_service
    ENVIRONMENT "NTEMU_DRIVER_ALLOWLIST=${fixtures}/driver_files.sys"
    COMMAND "${Python3_EXECUTABLE}" tests/run_case.py driver_service --stdout-only "--expect=driver service ok")
nt_scenario(driver.scm LABELS guest driver TIMEOUT 30
    INPUTS ntemu-driver guest_driver_sys guest_driver_scm
    ENVIRONMENT "NTEMU_DRIVER_ALLOWLIST=${fixtures}/driver_files.sys"
    COMMAND "${Python3_EXECUTABLE}" tests/run_case.py driver_scm --stdout-only "--expect=driver scm ok")
nt_scenario(driver.manager LABELS guest driver TIMEOUT 30
    INPUTS ntemu-driver guest_driver_sys guest_driver_peer_sys guest_driver_manager
    ENVIRONMENT "NTEMU_NATIVE_DRIVERS=${fixtures}/driver_files.sys:${fixtures}/driver_peer.sys"
    COMMAND "${Python3_EXECUTABLE}" tests/run_case.py driver_manager --stdout-only "--expect=driver manager ok")
nt_scenario(driver.raw_condrv LABELS guest driver TIMEOUT 30
    INPUTS ntemu-driver guest_driver_raw_condrv
    COMMAND "${Python3_EXECUTABLE}" tests/run_case.py driver_raw_condrv --stdout-only "--expect=raw condrv ok")
nt_scenario(driver.manager_condrv LABELS guest driver TIMEOUT 30
    INPUTS ntemu-driver guest_driver_sys guest_driver_raw_condrv
    ENVIRONMENT "NTEMU_NATIVE_DRIVERS=${fixtures}/driver_files.sys"
    COMMAND "${Python3_EXECUTABLE}" tests/run_case.py driver_raw_condrv --stdout-only "--expect=raw condrv ok")

set_property(TEST host.layers APPEND PROPERTY LABELS check-layers)
set_property(TEST host.kernel_wire APPEND PROPERTY LABELS architecture-baseline)
set_property(TEST host.lrpc_codec APPEND PROPERTY LABELS lrpc-codec)
set_property(TEST host.cm_names host.cm_hive host.cm_tree host.cm_info host.cm_hive_io APPEND PROPERTY LABELS registry-host)
set_property(TEST host.cm_tree APPEND PROPERTY LABELS registry-tree-host)
set_property(TEST host.cm_info APPEND PROPERTY LABELS registry-info-host)
set_property(TEST host.cm_mutation APPEND PROPERTY LABELS registry-mutation-host)
set_property(TEST host.cm_store host.cm_manager host.cm_hive_io APPEND PROPERTY LABELS registry-persistence-host)
