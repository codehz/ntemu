nt_scenario(extra.wayland-dpi.wayland_dpi LABELS wayland wayland-dpi
    INPUTS ntemu ntdisplay guest_user_dpi guest_user_dpi_pmv2
    COMMAND "${Python3_EXECUTABLE}" tests/wayland_dpi.py)
nt_scenario(extra.wayland-dpi.resize_wayland LABELS wayland wayland-dpi
    INPUTS ntemu ntdisplay guest_user_dpi_pmv2
    COMMAND "${Python3_EXECUTABLE}" tests/resize_wayland.py --app user_dpi_pmv2)
