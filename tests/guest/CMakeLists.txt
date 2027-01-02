include(imports.cmake)
add_custom_target(guest-fixtures)

# Generate only the kernel imports used by the trusted software device, without a WDK.
set(kernel_imports "${CMAKE_CURRENT_BINARY_DIR}/ntoskrnl.lib")
set(kernel_def "${CMAKE_CURRENT_SOURCE_DIR}/driver/ntoskrnl.def")
add_custom_command(OUTPUT "${kernel_imports}"
    COMMAND "${NTEMU_LLD_LINK}" /lib /machine:x64 "/def:${kernel_def}" "/out:${kernel_imports}"
    DEPENDS "${kernel_def}" "${NTEMU_LLD_LINK}" VERBATIM)
function(nt_test_driver target image)
    nt_pe(${target} OUTPUT "${fixtures}/${image}.sys" ENTRY DriverEntry SUBSYSTEM native
        SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/driver/device.c" LIBS "${kernel_imports}"
        DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/driver/protocol.h"
        COMPILE_OPTIONS -ffreestanding -fno-stack-protector ${ARGN} LINK_OPTIONS /driver)
endfunction()
nt_test_driver(guest_driver_sys driver_files)
nt_test_driver(guest_driver_peer_sys driver_peer -DSECOND_DRIVER)

function(nt_guest name)
    cmake_parse_arguments(PARSE_ARGV 1 arg "" "SOURCE" "LIBS;COMPILE_OPTIONS;LINK_OPTIONS;DEPENDS")
    if(arg_UNPARSED_ARGUMENTS OR arg_KEYWORDS_MISSING_VALUES)
        message(FATAL_ERROR "Invalid fixture ${name}: ${arg_UNPARSED_ARGUMENTS} ${arg_KEYWORDS_MISSING_VALUES}")
    endif()
    if(NOT arg_SOURCE)
        set(arg_SOURCE "${CMAKE_CURRENT_SOURCE_DIR}/${name}.c")
    endif()
    set(options)
    foreach(key IN ITEMS LIBS LINK_OPTIONS DEPENDS)
        if(DEFINED arg_${key})
            list(APPEND options ${key} ${arg_${key}})
        endif()
    endforeach()
    nt_pe(guest_${name} OUTPUT "${fixtures}/${name}.exe" SOURCES "${arg_SOURCE}"
        COMPILE_OPTIONS -fno-builtin ${arg_COMPILE_OPTIONS} ${options})
    add_dependencies(guest-fixtures guest_${name})
endfunction()

set(menu "${fixtures}/user_menu.res")
add_custom_command(OUTPUT "${menu}"
    COMMAND "${NTEMU_LLVM_RC}" /fo "${menu}" "${CMAKE_CURRENT_SOURCE_DIR}/user_menu.rc"
    DEPENDS user_menu.rc "${NTEMU_LLVM_RC}" VERBATIM)
set(manifest "${CMAKE_CURRENT_SOURCE_DIR}/user_dpi.manifest")
set(source_user_common6 user_common)
set(source_user_combo6 user_combo)
set(source_user_scroll6 user_scroll)
set(source_user_dpi_pmv2 user_dpi)
set(source_registry_read registry)
set(compile_user_common6 -DCOMMON_V6)
set(compile_user_scroll6 -DCOMMON_V6)
set(compile_registry_read -DREGISTRY_READ_ONLY)
set(compile_user_dpi_pmv2 -DDPI_PMV2)
set(link_user_dpi_pmv2 /manifest:embed "/manifestinput:${manifest}")
set(dep_user_dpi_pmv2 "${manifest}")
set(dep_user_icons "${CMAKE_CURRENT_SOURCE_DIR}/animated_cursor.h")
foreach(name IN ITEMS driver_files driver_manager driver_service)
    set(dep_${name} "${CMAKE_CURRENT_SOURCE_DIR}/driver/protocol.h" "${CMAKE_CURRENT_SOURCE_DIR}/driver_nt.h")
endforeach()
set(dep_driver_scm "${CMAKE_CURRENT_SOURCE_DIR}/driver/protocol.h")
set(dep_user_seamless "${CMAKE_CURRENT_SOURCE_DIR}/animated_cursor.h")
set(dep_shared_svchost "${CMAKE_CURRENT_SOURCE_DIR}/shared/classes.h")
foreach(name IN ITEMS alpc_sid registry registry_read registry_security security)
    set(dep_${name} "${CMAKE_CURRENT_SOURCE_DIR}/current_sid.h")
endforeach()

file(GLOB sources CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/*.c")
list(REMOVE_ITEM sources "${CMAKE_CURRENT_SOURCE_DIR}/user_menu.c")
set(names user_common6 user_combo6 user_scroll6 user_dpi_pmv2 registry_read)
foreach(source IN LISTS sources)
    get_filename_component(name "${source}" NAME_WE)
    list(APPEND names "${name}")
endforeach()
foreach(name IN LISTS names)
    set(options)
    if(DEFINED source_${name})
        list(APPEND options SOURCE "${CMAKE_CURRENT_SOURCE_DIR}/${source_${name}}.c")
    endif()
    if(DEFINED compile_${name})
        list(APPEND options COMPILE_OPTIONS ${compile_${name}})
    endif()
    if(DEFINED libs_${name})
        list(APPEND options LIBS ${libs_${name}})
    endif()
    if(DEFINED link_${name})
        list(APPEND options LINK_OPTIONS ${link_${name}})
    endif()
    if(DEFINED dep_${name})
        list(APPEND options DEPENDS ${dep_${name}})
    endif()
    nt_guest(${name} ${options})
endforeach()
set(sxs_manifest "${CMAKE_CURRENT_SOURCE_DIR}/sxs_control.manifest")
configure_file("${sxs_manifest}" "${fixtures}/sxs_control.manifest" COPYONLY)
nt_pe(guest_sxs_control DLL OUTPUT "${fixtures}/sxs_control.dll"
    SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/sxs/control.c" LIBS libuser32.a
    LINK_OPTIONS /manifest:embed,id=2 "/manifestinput:${sxs_manifest}" DEPENDS "${sxs_manifest}")
add_dependencies(guest_user_actctx guest_user_control guest_sxs_control)
nt_guest(user_menu LIBS ${libs_user_menu} LINK_OPTIONS "${menu}" DEPENDS "${menu}")
nt_guest(scm_lifecycle SOURCE "${CMAKE_CURRENT_SOURCE_DIR}/scm_observe.c"
    COMPILE_OPTIONS -DSCM_LIFECYCLE LIBS ${libs_scm_observe})
nt_pe(guest_shared_service DLL OUTPUT "${fixtures}/shared_service.dll"
    SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/shared/service.c"
    DEPENDS "${dep_shared_svchost}"
    COMPILE_OPTIONS -fno-builtin ${nt_wine_headers} LIBS ${libs_shared_service})
add_dependencies(guest_shared_svchost guest_shared_service)
nt_pe(guest_com_surrogate DLL OUTPUT "${fixtures}/com_surrogate.dll"
    SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/com_local.c"
    COMPILE_OPTIONS -fno-builtin -DCOM_SURROGATE ${nt_wine_headers} LIBS ${libs_com_local}
    LINK_OPTIONS /export:DllGetClassObject /export:DllCanUnloadNow)
add_dependencies(guest-fixtures guest_com_surrogate)
nt_pe(guest_console_gui OUTPUT "${fixtures}/console_gui.exe" SUBSYSTEM windows
    SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/console.c" COMPILE_OPTIONS -fno-builtin -DGUI_SUBSYSTEM)
add_dependencies(guest_console guest_console_gui)
add_dependencies(guest_process guest_child guest_sleep)

set(unwind_flags -std=c++17 -fexceptions -fcxx-exceptions -fno-rtti)
nt_pe(guest_thrower DLL OUTPUT "${fixtures}/thrower.dll" IMPLIB "${fixtures}/thrower.lib"
    SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/thrower.cpp" COMPILE_OPTIONS -fno-builtin ${unwind_flags} LIBS libmsvcrt.a)
foreach(name IN ITEMS unwind unwind_rethrow unwind_dll)
    set(libs libmsvcrt.a)
    if(name STREQUAL "unwind_dll")
        list(PREPEND libs "${fixtures}/thrower.lib")
    endif()
    nt_guest(${name} SOURCE "${CMAKE_CURRENT_SOURCE_DIR}/${name}.cpp" COMPILE_OPTIONS ${unwind_flags} LIBS ${libs})
endforeach()
add_dependencies(guest_unwind_dll guest_thrower)
foreach(name IN ITEMS hello hello_exit)
    nt_pe(guest_${name} OUTPUT "${fixtures}/${name}.exe" SOURCES "${PROJECT_SOURCE_DIR}/tools/${name}.c")
    add_dependencies(guest-fixtures guest_${name})
endforeach()
