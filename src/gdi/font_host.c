// Isolated guest PE. Only this process owns DWrite objects. The parent
// serializes access to the shared mailbox and waits for a byte per batch.
#define INITGUID
#include "font_host.h"

int _fltused;
IDWriteFactory2* factory;
IDWriteFontCollection* collection;
IDWriteFontFallback* fallback;

void mainCRTStartup(void) {
    const WCHAR* p = GetCommandLineW();
    while (*p && *p != ' ') ++p;
    while (*p == ' ') ++p;
    ULONG_PTR address = 0;
    while (*p >= '0' && *p <= '9') address = address * 10 + *p++ - '0';
    FontMessage* m = (FontMessage*)address;
    if (!m || *p || FAILED(DWriteCreateFactory(DWRITE_FACTORY_TYPE_ISOLATED, &IID_IDWriteFactory2,
            (IUnknown**)&factory)) || FAILED(IDWriteFactory2_GetSystemFontCollection(factory, &collection, FALSE)) ||
            FAILED(IDWriteFactory2_GetSystemFontFallback(factory, &fallback))) ExitProcess(1);

    HANDLE in = GetStdHandle(STD_INPUT_HANDLE), out = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD n;
    BYTE b;
    while (ReadFile(in, &b, 1, &n, NULL) && n == 1) {
        b = m->op == FontGlyphs || m->op == FontBitmap ? font_render(m) : font_catalog(m);
        if (!WriteFile(out, &b, 1, &n, NULL) || n != 1) break;
    }
    ExitProcess(0);
}
