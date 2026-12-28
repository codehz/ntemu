#pragma once

static int extra_controls(HWND parent) {
    enum {
        TB_ENABLEBUTTON = 0x401, TB_ISBUTTONENABLED = 0x409, TB_DELETEBUTTON = 0x416,
        TB_BUTTONCOUNT = 0x418, TB_COMMANDTOINDEX = 0x419, TB_BUTTONSTRUCTSIZE = 0x41e,
        TB_ADDBUTTONSW = 0x444,
        SB_SETPARTS = 0x404, SB_GETPARTS = 0x406, SB_SETTEXTW = 0x40b, SB_GETTEXTW = 0x40d,
        TTM_GETTOOLCOUNT = 0x40d, TTM_ADDTOOLW = 0x432, TTM_DELTOOLW = 0x433,
        TTM_GETTEXTW = 0x438, TTM_UPDATETIPTEXTW = 0x439,
        TCM_GETITEMCOUNT = 0x1304, TCM_DELETEITEM = 0x1308, TCM_GETCURSEL = 0x130b,
        TCM_SETCURSEL = 0x130c, TCM_GETITEMW = 0x133c, TCM_INSERTITEMW = 0x133e,
        PBM_SETPOS = 0x402, PBM_SETSTEP = 0x404, PBM_STEPIT = 0x405,
        PBM_SETRANGE32 = 0x406, PBM_GETPOS = 0x408,
        TBM_GETPOS = 0x400, TBM_GETRANGEMIN = 0x401, TBM_GETRANGEMAX = 0x402,
        TBM_SETPOS = 0x405, TBM_SETRANGEMIN = 0x407, TBM_SETRANGEMAX = 0x408
    };
    HWND bar = control(parent, L"ToolbarWindow32", 0, 100);
    if (!bar) return 100;
    struct {
        int bitmap, command;
        BYTE state, style, reserved[6];
        ULONG_PTR data;
        LONG_PTR string;
    } button = {.bitmap = -2, .command = 42, .state = 4, .string = -1}; // I_IMAGENONE, TBSTATE_ENABLED
    SendMessageW(bar, TB_BUTTONSTRUCTSIZE, sizeof(button), 0);
    if (!SendMessageW(bar, TB_ADDBUTTONSW, 1, (LONG_PTR)&button)) return 101;
    if (SendMessageW(bar, TB_BUTTONCOUNT, 0, 0) != 1) return 102;
    if (SendMessageW(bar, TB_COMMANDTOINDEX, 42, 0) != 0) return 103;
    if (!SendMessageW(bar, TB_ISBUTTONENABLED, 42, 0)) return 104;
    if (!SendMessageW(bar, TB_ENABLEBUTTON, 42, 0)) return 105;
    if (SendMessageW(bar, TB_ISBUTTONENABLED, 42, 0)) return 106;
    if (!SendMessageW(bar, TB_DELETEBUTTON, 0, 0)) return 107;
    if (SendMessageW(bar, TB_BUTTONCOUNT, 0, 0)) return 108;
    if (!DestroyWindow(bar)) return 109;

    HWND status = control(parent, L"msctls_statusbar32", 0, 110);
    if (!status) return 110;
    int edges[] = {100, -1}, parts[2] = {0};
    if (!SendMessageW(status, SB_SETPARTS, 2, (LONG_PTR)edges)) return 111;
    if (SendMessageW(status, SB_GETPARTS, 2, (LONG_PTR)parts) != 2) return 112;
    if (parts[0] != 100 || parts[1] != -1) return 113;
    if (!SendMessageW(status, SB_SETTEXTW, 0, (LONG_PTR)L"Ready")) return 114;
    if (!SendMessageW(status, SB_SETTEXTW, 1, (LONG_PTR)L"42")) return 115;
    WORD text[128] = {0};
    if ((WORD)SendMessageW(status, SB_GETTEXTW, 0, (LONG_PTR)text) != 5 || !same_text(text, L"Ready")) return 116;
    if ((WORD)SendMessageW(status, SB_GETTEXTW, 1, (LONG_PTR)text) != 2 || !same_text(text, L"42")) return 117;
    if (!DestroyWindow(status)) return 118;

    HWND tip = CreateWindowExW(0, L"tooltips_class32", 0, WS_POPUP, 0, 0, 0, 0, parent, 0, instance, 0);
    if (!tip) return 120;
    struct {
        unsigned size, flags;
        HWND owner;
        ULONG_PTR id;
        int rect[4];
        HANDLE module;
        const WORD *text;
        LONG_PTR data;
    } tool = {.size = sizeof(tool), .owner = parent, .id = 1, .rect = {0, 0, 40, 20}, .text = L"Open"};
    if (!SendMessageW(tip, TTM_ADDTOOLW, 0, (LONG_PTR)&tool)) return 121;
    if (SendMessageW(tip, TTM_GETTOOLCOUNT, 0, 0) != 1) return 122;
    tool.text = text;
    SendMessageW(tip, TTM_GETTEXTW, 128, (LONG_PTR)&tool);
    if (!same_text(text, L"Open")) return 123;
    tool.text = L"Close";
    SendMessageW(tip, TTM_UPDATETIPTEXTW, 0, (LONG_PTR)&tool);
    tool.text = text;
    SendMessageW(tip, TTM_GETTEXTW, 128, (LONG_PTR)&tool);
    if (!same_text(text, L"Close")) return 124;
    SendMessageW(tip, TTM_DELTOOLW, 0, (LONG_PTR)&tool);
    if (SendMessageW(tip, TTM_GETTOOLCOUNT, 0, 0)) return 125;
    if (!DestroyWindow(tip)) return 126;

    HWND tabs = control(parent, L"SysTabControl32", 0, 130);
    if (!tabs) return 130;
    struct {
        unsigned mask, state, state_mask;
        const WORD *text;
        int capacity, image;
        LONG_PTR data;
    } item = {.mask = 9, .text = L"General", .data = 11}; // TCIF_TEXT | TCIF_PARAM
    if (SendMessageW(tabs, TCM_INSERTITEMW, 0, (LONG_PTR)&item) != 0) return 131;
    item.text = L"Details";
    item.data = 22;
    if (SendMessageW(tabs, TCM_INSERTITEMW, 1, (LONG_PTR)&item) != 1) return 132;
    if (SendMessageW(tabs, TCM_SETCURSEL, 1, 0) != 0) return 133;
    if (SendMessageW(tabs, TCM_GETCURSEL, 0, 0) != 1) return 134;
    if (!SendMessageW(tabs, TCM_DELETEITEM, 0, 0)) return 135;
    if (SendMessageW(tabs, TCM_GETITEMCOUNT, 0, 0) != 1) return 136;
    item.text = text;
    item.capacity = 128;
    item.data = 0;
    if (!SendMessageW(tabs, TCM_GETITEMW, 0, (LONG_PTR)&item)) return 137;
    if (!same_text(text, L"Details") || item.data != 22) return 138;
    if (!DestroyWindow(tabs)) return 139;

    HWND progress = control(parent, L"msctls_progress32", 0, 140);
    if (!progress) return 140;
    SendMessageW(progress, PBM_SETRANGE32, 10, 90000);
    SendMessageW(progress, PBM_SETPOS, 70000, 0);
    SendMessageW(progress, PBM_SETSTEP, 17, 0);
    if (SendMessageW(progress, PBM_STEPIT, 0, 0) != 70000) return 141;
    if (SendMessageW(progress, PBM_GETPOS, 0, 0) != 70017) return 142;
    SendMessageW(progress, PBM_SETPOS, 95000, 0);
    if (SendMessageW(progress, PBM_GETPOS, 0, 0) != 90000) return 143;
    if (!DestroyWindow(progress)) return 144;

    HWND slider = control(parent, L"msctls_trackbar32", 0, 150);
    if (!slider) return 150;
    SendMessageW(slider, TBM_SETRANGEMIN, 0, 12);
    SendMessageW(slider, TBM_SETRANGEMAX, 0, 80);
    if (SendMessageW(slider, TBM_GETRANGEMIN, 0, 0) != 12) return 151;
    if (SendMessageW(slider, TBM_GETRANGEMAX, 0, 0) != 80) return 152;
    SendMessageW(slider, TBM_SETPOS, 0, 47);
    if (SendMessageW(slider, TBM_GETPOS, 0, 0) != 47) return 153;
    SendMessageW(slider, TBM_SETPOS, 0, 5);
    if (SendMessageW(slider, TBM_GETPOS, 0, 0) != 12) return 154;
    if (!DestroyWindow(slider)) return 155;
    return 0;
}
