add_library(nt_core STATIC
    common/driver_io.cpp
    fs/provision.cpp
    boot/boot.cpp
    client/csr_client.cpp
    client/handle_table.cpp
    client/import_object.cpp
    client/kernel_client.cpp
    client/rpc_file.cpp
    client/rpc_memory.cpp
    client/rpc_object.cpp
    client/rpc_process.cpp
    client/rpc_registry.cpp
    client/rpc_sync.cpp
    client/surface.cpp
    common/log.cpp
    common/nt_clock.cpp
    common/ntsync.cpp
    common/object.cpp
    common/protocol.cpp
    common/util.cpp
    console/console.cpp
    console/condrv_transport.cpp
    console/condrv_client.cpp
    console/terminal_bridge.cpp
    devices/afd.cpp
    devices/afd_poll.cpp
    devices/nsi.cpp
    devices/nsi_subscription.cpp
    executive/nt_atom.cpp
    executive/nt_create_process.cpp
    executive/nt_hard_error.cpp
    executive/nt_job.cpp
    executive/nt_object.cpp
    executive/nt_process.cpp
    executive/nt_sync.cpp
    executive/nt_system.cpp
    executive/etw_consumer.cpp
    executive/etw_provider.cpp
    executive/wnf_system.cpp
    executive/nt_thread.cpp
    executive/nt_token.cpp
    executive/nt_worker.cpp
    executive/policy_algorithm.cpp
    executive/worker_factory.cpp
    executive/worker_manager.cpp
    fs/dir_notify.cpp
    fs/fs.cpp
    fs/instance.cpp
    gdi/font_catalog.cpp
    gdi/font_service.cpp
    gdi/font_transport.cpp
    gdi/nt_gdi.cpp
    gdi/nt_gdi_blit.cpp
    gdi/nt_gdi_dc.cpp
    gdi/nt_gdi_draw.cpp
    gdi/nt_gdi_drawstream.cpp
    gdi/nt_gdi_gradient.cpp
    gdi/nt_gdi_objects.cpp
    gdi/nt_gdi_region.cpp
    gdi/nt_gdi_text.cpp
    host/csr_host.cpp
    io/file_completion.cpp
    io/file_handle.cpp
    io/file_pending.cpp
    io/ksec_device.cpp
    io/nt_directory.cpp
    io/nt_file.cpp
    io/driver_file.cpp
    io/nt_driver.cpp
    io/nt_file_control.cpp
    io/nt_file_info.cpp
    io/nt_file_io.cpp
    io/pipe_message.cpp
    ipc/nt_ipc.cpp
    ipc/nt_ipc_attributes.cpp
    memory/image.cpp
    memory/manifest.cpp
    memory/sxs.cpp
    memory/nt_mem.cpp
    memory/nt_section.cpp
    memory/vm.cpp
    net/pac.cpp
    net/proxy.cpp
    registry/cm_manager.cpp
    registry/hive_io.cpp
    registry/hive_view.cpp
    registry/journal.cpp
    registry/key_security.cpp
    registry/mutation.cpp
    registry/nt_hive.cpp
    registry/nt_reg_notify.cpp
    registry/nt_reg_transaction.cpp
    registry/nt_registry.cpp
    registry/overlay_codec.cpp
    registry/registry_info.cpp
    registry/registry_name.cpp
    registry/registry_roots.cpp
    registry/registry_wire.cpp
    registry/snapshot.cpp
    registry/store.cpp
    registry/tree.cpp
    registry/tree_index.cpp
    rpc/lrpc.cpp
    runtime/callback.cpp
    runtime/syscall.cpp
    runtime/trap.cpp
)
add_executable(ntemu-runtime server/main.cpp
    server/activation.cpp
    devices/nsi_changes.cpp
    server/atom_table.cpp
    server/condrv.cpp
    server/condrv_launch.cpp
    server/condrv_queue.cpp
    server/driver_host.cpp
    server/driver_manager.cpp
    server/native_condrv.cpp
    server/caret.cpp
    server/clipboard.cpp
    server/display_events.cpp
    server/display_surface.cpp
    server/display_transport.cpp
    server/file_worker.cpp
    server/handle_file.cpp
    server/handle_ipc.cpp
    server/handle_job.cpp
    server/handle_memory.cpp
    server/handle_object.cpp
    server/handle_process.cpp
    server/handle_queue.cpp
    server/handle_sync.cpp
    server/handle_trace.cpp
    server/handle_wnf.cpp
    server/handle_thread.cpp
    server/handle_user.cpp
    server/host_supervisor.cpp
    server/host_spawn.cpp
    server/kernel.cpp
    server/launch.cpp
    server/launch_spec.cpp
    server/menu.cpp
    server/namespace.cpp
    server/presentation.cpp
    server/registry_worker.cpp
    server/auto_logger.cpp
    server/server.cpp
    server/server_core.cpp
    server/session.cpp
    server/session_user.cpp
    server/spawn_host.cpp
    server/user_table.cpp
    server/window_store.cpp
)
target_sources(nt_core PRIVATE
    services/csr_blob.cpp
    services/csr_section.cpp
    services/csr_sxs.cpp
    net/proxy_adapter.cpp
    user/nt_console.cpp
    user/caption_atlas.cpp
    user/default_window.cpp
    user/dpi.cpp
    user/frame.cpp
    user/menu_text.cpp
    user/native_frame.cpp
    user/nt_accelerator.cpp
    user/nt_callback.cpp
    user/nt_caret.cpp
    user/nt_class.cpp
    user/nt_clipboard.cpp
    user/nt_controls.cpp
    user/nt_desktop.cpp
    user/nt_dialog.cpp
    user/nt_icons.cpp
    user/nt_input.cpp
    user/nt_layout.cpp
    user/nt_menu.cpp
    user/nt_message.cpp
    user/nt_monitor.cpp
    user/nt_paint.cpp
    user/nt_parameters.cpp
    user/nt_position.cpp
    user/nt_queue.cpp
    user/nt_theme.cpp
    user/nt_user_atom.cpp
    user/nt_user_shared.cpp
    user/nt_user_thread.cpp
    user/nt_user_timer.cpp
    user/nt_window.cpp
    user/nt_window_info.cpp
    user/shell_drop.cpp
    user/theme_paint.cpp
)
# Shared translation units also contain guest-only entry points. Keep them
# and their embedded Windows images out of the runtime link.
target_compile_options(nt_core PRIVATE -ffunction-sections -fdata-sections)
target_link_options(ntemu-runtime PRIVATE -Wl,--gc-sections)
target_link_libraries(nt_core PUBLIC nt_host nt_core_headers uring crypto idn2 expat cairo)
target_link_options(nt_core PUBLIC -Wl,-z,noexecstack)
add_executable(ntemu-host host/main.cpp)
# Guest handlers register through global constructors, not linker references.
target_link_libraries(ntemu-host PRIVATE "$<LINK_LIBRARY:WHOLE_ARCHIVE,nt_core>")
target_link_libraries(ntemu-runtime PRIVATE nt_core)

# The instance server supervises drivers but never maps a .sys itself.
add_executable(ntemu-driver driver/main.cpp driver/image_loader.cpp
    driver/kernel.cpp driver/io.cpp driver/mdl.cpp driver/objects.cpp
    driver/file_routes.cpp
    driver/condrv_probe.cpp driver/condrv_host.cpp)
target_link_libraries(ntemu-driver PRIVATE nt_core)
target_link_options(ntemu-driver PRIVATE -Wl,--gc-sections)
add_dependencies(ntemu-runtime ntemu-driver)

add_library(nt_control STATIC common/control.cpp common/profile.cpp)
target_link_libraries(nt_control PUBLIC nt_host nt_core_headers)
target_link_libraries(ntemu-runtime PRIVATE nt_control)
target_link_libraries(ntemu-host PRIVATE nt_control)
add_executable(ntemu cli/main.cpp cli/terminal.cpp cli/private_runtime.cpp)
target_link_libraries(ntemu PRIVATE nt_control)
add_dependencies(ntemu ntemu-runtime ntemu-host ntpac)
if(TARGET ntdisplay)
    add_dependencies(ntemu ntdisplay)
    install(TARGETS ntdisplay)
endif()

set_property(SOURCE gdi/font_catalog.cpp gdi/nt_gdi_text.cpp gdi/font_transport.cpp
    gdi/font_service.cpp io/nt_file_control.cpp host/main.cpp APPEND PROPERTY OBJECT_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/gdi/font_wire.h")
set_property(SOURCE gdi/font_service.cpp gdi/font_transport.cpp gdi/nt_gdi_text.cpp
    APPEND PROPERTY OBJECT_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/gdi/font_cache.h")

nt_pe(font_host OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/font_host.pe"
    SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/gdi/font_host.c"
            "${CMAKE_CURRENT_SOURCE_DIR}/gdi/font_faces.c"
            "${CMAKE_CURRENT_SOURCE_DIR}/gdi/font_render.c"
    COMPILE_OPTIONS -ffreestanding ${nt_wine_headers} LIBS libdwrite.a libmsvcrt.a)
nt_pe(administrator OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/administrator.pe"
    SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/boot/administrator.c" "${CMAKE_CURRENT_SOURCE_DIR}/boot/session.c"
            "${CMAKE_CURRENT_SOURCE_DIR}/boot/appearance.c" "${CMAKE_CURRENT_SOURCE_DIR}/boot/environment.c"
    COMPILE_OPTIONS -ffreestanding ${nt_wine_headers} LIBS libnetapi32.a libadvapi32.a librpcrt4.a libntdll.a libuserenv.a
    DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/common/theme_image.hpp")

# objcopy derives the ELF symbol names from the literal input basename.
foreach(host font_host administrator)
    set(object "${CMAKE_CURRENT_BINARY_DIR}/${host}.o")
    add_custom_command(OUTPUT "${object}"
        COMMAND "${NTEMU_OBJCOPY}" -I binary -O elf64-x86-64 -B i386:x86-64
            --rename-section .data=.rodata,alloc,load,readonly,data,contents ${host}.pe ${host}.o
        WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
        DEPENDS "${CMAKE_CURRENT_BINARY_DIR}/${host}.pe" "${NTEMU_OBJCOPY}" VERBATIM)
    set_source_files_properties("${object}" PROPERTIES GENERATED TRUE EXTERNAL_OBJECT TRUE)
    target_sources(ntemu-host PRIVATE "${object}")
endforeach()

include(GNUInstallDirs)
install(TARGETS ntemu ntemu-host ntemu-runtime ntemu-driver ntpac)
set(NTEMU_SYSTEMD AUTO CACHE STRING "Enable systemd user socket activation")
set_property(CACHE NTEMU_SYSTEMD PROPERTY STRINGS AUTO ON OFF)
find_package(PkgConfig QUIET)
nt_packages(SYSTEMD libsystemd)
if(NTEMU_HAVE_SYSTEMD)
    target_compile_definitions(ntemu-runtime PRIVATE NTEMU_SYSTEMD)
    set(NTEMU_HAVE_SYSTEMD TRUE PARENT_SCOPE)
    target_link_libraries(ntemu-runtime PRIVATE PkgConfig::SYSTEMD)
    configure_file(server/ntemu@.service.in ntemu@.service @ONLY)
    install(FILES server/ntemu@.socket "${CMAKE_CURRENT_BINARY_DIR}/ntemu@.service"
        DESTINATION "${CMAKE_INSTALL_LIBDIR}/systemd/user")
endif()
