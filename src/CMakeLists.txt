add_executable(ntemu
    main.cpp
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
    console/host.cpp
    console/host_encoding.cpp
    console/host_input.cpp
    console/host_screen.cpp
    devices/afd.cpp
    devices/afd_poll.cpp
    devices/nsi.cpp
    devices/nsi_changes.cpp
    executive/nt_atom.cpp
    executive/nt_create_process.cpp
    executive/nt_hard_error.cpp
    executive/nt_job.cpp
    executive/nt_object.cpp
    executive/nt_process.cpp
    executive/nt_sync.cpp
    executive/nt_system.cpp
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
    host/host.cpp
    io/file_completion.cpp
    io/file_handle.cpp
    io/file_pending.cpp
    io/ksec_device.cpp
    io/nt_directory.cpp
    io/nt_file.cpp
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
    rpc/association.cpp
    rpc/lrpc.cpp
    rpc/ole_window.cpp
    runtime/callback.cpp
    runtime/syscall.cpp
    runtime/trap.cpp
    server/atom_table.cpp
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
    server/handle_service_state.cpp
    server/handle_thread.cpp
    server/handle_user.cpp
    server/host_supervisor.cpp
    server/kernel.cpp
    server/menu.cpp
    server/namespace.cpp
    server/presentation.cpp
    server/registry_worker.cpp
    server/server.cpp
    server/server_core.cpp
    server/session.cpp
    server/session_user.cpp
    server/spawn_host.cpp
    server/user_table.cpp
    server/window_store.cpp
    services/csr_blob.cpp
    services/csr_section.cpp
    services/csr_sxs.cpp
    services/epm_rpc.cpp
    services/service_demand.cpp
    services/scm_rpc.cpp
    services/service_config.cpp
    services/service_control.cpp
    services/service_management.cpp
    services/service_runtime.cpp
    services/winhttp_rpc.cpp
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
target_link_libraries(ntemu PRIVATE nt_host nt_core_headers uring crypto idn2 expat cairo)
target_link_options(ntemu PRIVATE -Wl,-z,noexecstack)
add_dependencies(ntemu ntpac netns ntdigest)
if(TARGET ntdisplay)
    add_dependencies(ntemu ntdisplay)
endif()

set_property(SOURCE gdi/font_catalog.cpp gdi/nt_gdi_text.cpp gdi/font_transport.cpp
    gdi/font_service.cpp io/nt_file_control.cpp main.cpp APPEND PROPERTY OBJECT_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/gdi/font_wire.h")
set_property(SOURCE gdi/font_service.cpp gdi/font_transport.cpp gdi/nt_gdi_text.cpp
    APPEND PROPERTY OBJECT_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/gdi/font_cache.h")

nt_pe(font_host OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/font_host.pe"
    SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/gdi/font_host.c"
            "${CMAKE_CURRENT_SOURCE_DIR}/gdi/font_faces.c"
            "${CMAKE_CURRENT_SOURCE_DIR}/gdi/font_render.c"
    COMPILE_OPTIONS -ffreestanding ${nt_wine_headers} LIBS libdwrite.a libmsvcrt.a)
nt_pe(theme_host OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/theme_host.pe"
    SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/user/theme_host.c"
    COMPILE_OPTIONS -ffreestanding LIBS libntdll.a libadvapi32.a
    DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/common/theme_image.hpp")
nt_pe(service_host OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/service_host.pe"
    SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/services/service_host.c"
    COMPILE_OPTIONS -ffreestanding LIBS libadvapi32.a)
nt_pe(administrator OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/administrator.pe"
    SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/boot/administrator.c"
    COMPILE_OPTIONS -ffreestanding LIBS libnetapi32.a libadvapi32.a)

# objcopy derives the ELF symbol names from the literal input basename.
foreach(host font_host theme_host service_host administrator)
    set(object "${CMAKE_CURRENT_BINARY_DIR}/${host}.o")
    add_custom_command(OUTPUT "${object}"
        COMMAND "${NTEMU_OBJCOPY}" -I binary -O elf64-x86-64 -B i386:x86-64
            --rename-section .data=.rodata,alloc,load,readonly,data,contents ${host}.pe ${host}.o
        WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
        DEPENDS "${CMAKE_CURRENT_BINARY_DIR}/${host}.pe" "${NTEMU_OBJCOPY}" VERBATIM)
    set_source_files_properties("${object}" PROPERTIES GENERATED TRUE EXTERNAL_OBJECT TRUE)
    target_sources(ntemu PRIVATE "${object}")
endforeach()
