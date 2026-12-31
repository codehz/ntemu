set(lsasrv_args LIBS libadvapi32.a)
set(ntdigest_args LIBS libbcrypt.a)
foreach(name netns lsasrv ntdigest)
    nt_pe(${name} DLL OUTPUT "${PROJECT_BINARY_DIR}/${name}.dll"
        SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/${name}.c" COMPILE_OPTIONS -ffreestanding ${${name}_args})
endforeach()
