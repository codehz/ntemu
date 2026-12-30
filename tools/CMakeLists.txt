add_executable(engcopybits EXCLUDE_FROM_ALL engcopybits.cpp ../src/memory/image.cpp)
target_link_libraries(engcopybits PRIVATE nt_host nt_core_headers cairo)
target_compile_options(engcopybits PRIVATE -ffunction-sections)
target_link_options(engcopybits PRIVATE -Wl,--gc-sections)

foreach(name gui_classes gui_digits)
    set(libs libuser32.a)
    if(name STREQUAL "gui_digits")
        list(APPEND libs libgdi32.a)
    endif()
    nt_pe(${name} OUTPUT "${PROJECT_BINARY_DIR}/${name}.exe"
        SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/${name}.c"
        COMPILE_OPTIONS -fno-builtin "-I${PROJECT_SOURCE_DIR}/tests/guest" LIBS ${libs})
endforeach()
