nt_scenario(extra.gui-baseline LABELS desktop gui-baseline INPUTS ntemu gui_classes
    COMMAND "${Python3_EXECUTABLE}" tests/gui_baseline.py)
nt_scenario(extra.user-font-host LABELS desktop user-font-host INPUTS ntemu guest_user_font_host
    COMMAND "${Python3_EXECUTABLE}" tests/user_font_host.py)
nt_scenario(extra.user-theme LABELS desktop user-theme
    INPUTS ntemu guest_user_theme guest_user_common guest_user_common6 guest_user_menu
        guest_user_scroll guest_user_scroll6 guest_user_seamless
    COMMAND "${Python3_EXECUTABLE}" tests/user_theme.py)
nt_scenario(extra.menu-audit LABELS desktop menu-audit INPUTS ntemu guest_user_theme
    ENVIRONMENT NTEMU_THEME=1
    COMMAND "${Python3_EXECUTABLE}" tests/run_case.py user_theme -- --menu-audit)
foreach(dpi IN ITEMS 96 120 144 168 192)
    nt_scenario(extra.user-dlu.${dpi} LABELS desktop user-dlu INPUTS ntemu guest_user_dlu
        ENVIRONMENT NTEMU_HEADLESS_DPI=${dpi}
        COMMAND "${Python3_EXECUTABLE}" tests/run_case.py user_dlu -- --dpi=${dpi})
endforeach()
