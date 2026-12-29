// Optional --menu-audit probe for the installed Aero resources. Bitmap
// properties return borrowed DIBs; inspect the original premultiplied pixels.
API long GetThemeInt(HANDLE, int, int, int, int*);
API long GetThemeBool(HANDLE, int, int, int, int*);
API long GetThemeMargins(HANDLE, HANDLE, int, int, int, const Bounds*, int*);
API long GetThemePartSize(HANDLE, HANDLE, int, int, const Bounds*, int, int*);
API int wsprintfA(char*, const char*, ...);

static void audit_images(HANDLE theme, HANDLE dc, int part, int state) {
    static const int props[] = {2, 3, 4, 5, 6, 7, 22, 23, 8};
    static DWORD pixels[64 * 256];
    char line[192];
    for (unsigned i = 0; i < sizeof(props)/sizeof(props[0]); i++) {
        HANDLE bitmap = 0;
        if (GetThemeBitmap(theme, part, state, props[i], 1, &bitmap) || !bitmap) continue;
        Info h = {sizeof(h)};
        CHECK(GetDIBits(dc, bitmap, 0, 0, 0, &h, 0));
        int w = h.width, rows = h.height;
        CHECK(w > 0 && rows > 0 && w <= 64 && rows <= 256);
        h.height = -rows;
        CHECK(GetDIBits(dc, bitmap, 0, rows, pixels, &h, 0) == rows);
        DWORD hash = 2166136261u, lo = 255, hi = 0;
        for (int j = 0; j < w * rows; j++) {
            DWORD a = pixels[j] >> 24;
            if (a < lo) lo = a;
            if (a > hi) hi = a;
            hash = (hash ^ pixels[j]) * 16777619u;
        }
        wsprintfA(line, " bmp%d=%dx%d:%08x:%d-%d", props[i], w, rows, hash, lo, hi);
        test_out(line);
        if (!state && props[i] == 2 && w <= 20) {
            for (int y = 0; y < rows; y++) {
                int n = 0;
                for (int x = 0; x < w; x++) n += wsprintfA(line+n, "%c%08x", x ? ',' : '/', pixels[y*w+x]);
                test_out(line);
            }
        }
    }
}

static void audit_menu(void) {
    static const int dpis[] = {96, 120, 144, 168, 192, 240, 288, 384};
    static const int props[] = {2201,2203,2210,2211,2212,2213,2401,2403,2404,2405,2419,
        2420,2421,2422,2423,2424,2433,2434,3801,3802,3803,4001,4004,4012,4013,4015};
    HANDLE dc = CreateCompatibleDC(0);
    CHECK(dc && IsThemeActive());
    for (int dark = 0; dark <= 1; dark++) {
        for (unsigned i = 0; i < sizeof(dpis)/sizeof(dpis[0]); i++) {
            HANDLE theme = OpenThemeDataForDpi(0, dark ? L"DarkMode::Menu" : L"Menu", dpis[i]);
            CHECK(theme);
            // Include Win11 extensions beyond the legacy MENU_SYSTEMRESTORE (20).
            for (int p = 1; p <= 64; p++) {
                if (!IsThemePartDefined(theme, p, 0)) continue;
                int count = 1;
                GetThemeInt(theme, p, 0, 2401, &count);
                CHECK(count >= 0 && count <= 64);
                for (int s = 0; s <= count; s++) {
                    char line[128];
                    wsprintfA(line, "%s dpi=%d part=%d state=%d", dark ? "dark" : "light", dpis[i], p, s);
                    test_out(line);
                    for (unsigned j = 0; j < sizeof(props)/sizeof(props[0]); ++j) {
                        int id = props[j], v = 0;
                        DWORD color;
                        long hr;
                        if (id < 2400) hr = GetThemeBool(theme, p, s, id, &v);
                        else if (id < 3800) hr = GetThemeInt(theme, p, s, id, &v);
                        else if (id < 4000) {
                            hr = GetThemeColor(theme, p, s, id, &color);
                            if (!hr) v = color;
                        } else hr = GetThemeEnumValue(theme, p, s, id, &v);
                        if (!hr) {
                            wsprintfA(line, id >= 3800 && id < 4000 ? " %d=%06x" : " %d=%d", id, v);
                            test_out(line);
                        }
                    }
                    int v[4];
                    for (int id = 3601; id <= 3602; id++) {
                        if (!GetThemeMargins(theme, 0, p, s, id, 0, v)) {
                            wsprintfA(line, " %d=%d,%d,%d,%d", id, v[0],v[1],v[2],v[3]);
                            test_out(line);
                        }
                    }
                    if (!GetThemePartSize(theme, 0, p, s, 0, 1, v)) {
                        wsprintfA(line, " size=%dx%d", v[0], v[1]);
                        test_out(line);
                    }
                    audit_images(theme, dc, p, s);
                    test_out("\n");
                }
            }
            CHECK(!CloseThemeData(theme));
        }
    }
    CHECK(DeleteDC(dc));
    ExitProcess(0);
}
