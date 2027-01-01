find_package(Python3 3.10 REQUIRED COMPONENTS Interpreter)
add_custom_target(test-inputs ALL)
add_dependencies(test-inputs ntemu)
set(fixtures "${CMAKE_CURRENT_BINARY_DIR}")
add_subdirectory(guest)

add_custom_target(observation-inputs)
add_dependencies(observation-inputs ntemu guest_scm_observe guest_autoproxy)

# Lifecycle probes must never replace the ordinary resolver fixture.
set(lifecycle "${fixtures}/lifecycle")
nt_pe(lifecycle_epm OUTPUT "${lifecycle}/epm_resolve.exe" ENTRY entry
    SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/support/epm_entry.c" "${CMAKE_CURRENT_SOURCE_DIR}/guest/epm_resolve.c"
    COMPILE_OPTIONS -fno-builtin "-I${CMAKE_CURRENT_SOURCE_DIR}/guest"
    LIBS librpcrt4.a libadvapi32.a)
nt_pe(lifecycle_gate OUTPUT "${lifecycle}/gate.exe"
    SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/support/gate.c"
    COMPILE_OPTIONS -fno-builtin "-I${CMAKE_CURRENT_SOURCE_DIR}/guest" LIBS libadvapi32.a)

set(test_environment "NTEMU_BUILD_DIR=${CMAKE_BINARY_DIR}" PYTHONOPTIMIZE=0)
function(nt_scenario name)
    cmake_parse_arguments(PARSE_ARGV 1 arg "" "TIMEOUT" "LABELS;INPUTS;COMMAND;ENVIRONMENT")
    if(arg_UNPARSED_ARGUMENTS OR arg_KEYWORDS_MISSING_VALUES OR NOT arg_COMMAND)
        message(FATAL_ERROR "Invalid scenario ${name}: ${arg_UNPARSED_ARGUMENTS} ${arg_KEYWORDS_MISSING_VALUES}")
    endif()
    foreach(input IN LISTS arg_INPUTS)
        if(NOT TARGET "${input}")
            message(FATAL_ERROR "${name}: unknown input ${input}")
        endif()
        add_dependencies(test-inputs "${input}")
    endforeach()
    if(NOT DEFINED arg_TIMEOUT)
        set(arg_TIMEOUT 0)
    endif()
    add_test(NAME "${name}" COMMAND "${Python3_EXECUTABLE}" tests/with_session.py ${arg_COMMAND}
        WORKING_DIRECTORY "${PROJECT_SOURCE_DIR}")
    set_tests_properties("${name}" PROPERTIES LABELS "${arg_LABELS}" TIMEOUT "${arg_TIMEOUT}"
        RESOURCE_LOCK ntemu_root ENVIRONMENT "${test_environment};NTEMU_DISPLAY=headless;${arg_ENVIRONMENT}")
endfunction()

include(host.cmake)
include(regular.cmake)

foreach(scenario boot launch profile)
    nt_scenario(runtime.${scenario} LABELS runtime INPUTS guest_hello guest_hello_exit guest_sleep TIMEOUT 90
        COMMAND "${Python3_EXECUTABLE}" tests/runtime_${scenario}.py)
endforeach()
find_program(SOCKET_ACTIVATE systemd-socket-activate)
if(NTEMU_HAVE_SYSTEMD AND SOCKET_ACTIVATE)
    nt_scenario(runtime.activation LABELS runtime INPUTS guest_hello_exit TIMEOUT 60
        COMMAND "${Python3_EXECUTABLE}" tests/runtime_activation.py)
endif()

set(available_suites system desktop wayland network python soak toolchain upstream)
list(REMOVE_DUPLICATES NTEMU_SUITES)
foreach(suite IN LISTS NTEMU_SUITES)
    if(NOT suite IN_LIST available_suites)
        message(FATAL_ERROR "Unknown NTEMU_SUITES group '${suite}'. Choose from: ${available_suites}")
    endif()
    if(suite STREQUAL "wayland" AND NOT NTEMU_HAVE_WAYLAND)
        message(FATAL_ERROR "The wayland suite requires the Wayland display backend")
    endif()
    include("suites/${suite}.cmake")
endforeach()
