set(nttls_args LIBS libcrypt32.a)
set(ntdigest_args LIBS libbcrypt.a)
set(winbrand_args LIBS libadvapi32.a libuser32.a libgdi32.a libole32.a
    LINK_OPTIONS "/def:${CMAKE_CURRENT_SOURCE_DIR}/winbrand.def" DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/winbrand.def")
foreach(name netns winnsi nttls ntdigest winbrand)
    set(options -ffreestanding)
    if(name STREQUAL "winbrand")
        list(APPEND options ${nt_wine_headers})
    endif()
    nt_pe(${name} DLL OUTPUT "${PROJECT_BINARY_DIR}/${name}.dll"
        SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/${name}.c" COMPILE_OPTIONS ${options} ${${name}_args})
endforeach()
