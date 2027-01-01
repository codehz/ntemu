nt_pe(ntdigest DLL OUTPUT "${PROJECT_BINARY_DIR}/ntdigest.dll"
    SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/ntdigest.c" COMPILE_OPTIONS -ffreestanding LIBS libbcrypt.a)
