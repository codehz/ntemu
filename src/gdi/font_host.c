// One factory per kernel server. A request owns its mailbox until the
// next dispatch, so DirectWrite and its caches remain single-threaded.
#define INITGUID
#include "font_host.h"

int _fltused;
IDWriteFactory2* factory;
IDWriteFontCollection* collection;
IDWriteFontFallback* fallback;
IDWriteGdiInterop1* interop;

void mainCRTStartup(void) {
    IDWriteGdiInterop* base;
    if (FAILED(DWriteCreateFactory(DWRITE_FACTORY_TYPE_ISOLATED, &IID_IDWriteFactory2,
            (IUnknown**)&factory)) || FAILED(IDWriteFactory2_GetSystemFontCollection(factory, &collection, FALSE)) ||
            FAILED(IDWriteFactory2_GetSystemFontFallback(factory, &fallback)) ||
            FAILED(IDWriteFactory2_GetGdiInterop(factory, &base)) ||
            FAILED(IDWriteGdiInterop_QueryInterface(base, &IID_IDWriteGdiInterop1, (void**)&interop))) ExitProcess(1);
    IDWriteGdiInterop_Release(base);

    HANDLE control = GetStdHandle(STD_OUTPUT_HANDLE);
    FontMessage* m;
    DWORD n;
    BYTE b = 0;
    while (DeviceIoControl(control, FontNextRequest, &b, sizeof(b), &m, sizeof(m), &n, NULL)) {
        b = m->op == FontGlyphs || m->op == FontBitmap ? font_render(m) : font_catalog(m);
    }
    ExitProcess(0);
}
