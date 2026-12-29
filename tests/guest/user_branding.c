#include "user_window.h"

__declspec(dllimport) HANDLE LoadLibraryW(const WORD*);
__declspec(dllimport) BOOL FreeLibrary(HANDLE);
__declspec(dllimport) HANDLE LocalFree(HANDLE);
__declspec(dllimport) int GetObjectW(HANDLE, int, void*);
__declspec(dllimport) BOOL DeleteObject(HANDLE);

typedef struct {
    int type, width, height, stride;
    WORD planes, bpp;
    DWORD* bits;
} Bitmap;

void mainCRTStartup(void) {
    HANDLE lib = LoadLibraryW(L"winbrand.dll");
    CHECK(lib);
    WORD* (*format)(const WORD*) = GetProcAddress(lib, "BrandingFormatString");
    HANDLE (*image)(const WORD*, const WORD*, unsigned, int, int, unsigned) = GetProcAddress(lib, "BrandingLoadImage");
    CHECK(format && image);
    WORD* product = format(L"%WINDOWS_LONG%");
    WORD* copyright = format(L"%WINDOWS_COPYRIGHT%");
    CHECK(product && *product && *product != '%');
    CHECK(copyright && *copyright && *copyright != '%');
    LocalFree(product);
    LocalFree(copyright);

    // ShellAbout requests the native-size banner. Its color-key blit ignores
    // alpha, so premultiplication would turn the transparent margin black.
    HANDLE banner = image(L"Basebrd", (const WORD*)121, 0, 0, 0, 0);
    Bitmap bm;
    CHECK(banner && GetObjectW(banner, sizeof(bm), &bm) == sizeof(bm));
    CHECK(bm.bits && bm.bpp == 32 && bm.width > 0 && bm.height > 0 && bm.stride == bm.width * 4);
    CHECK(bm.bits[0] && !(bm.bits[0] >> 24));
    int foreground = 0;
    for (int i = 0; i < bm.width * bm.height; ++i) {
        if ((bm.bits[i] >> 24) == 255 && ((bm.bits[i] ^ bm.bits[0]) & 0xffffff)) {
            foreground = 1;
            break;
        }
    }
    CHECK(foreground && DeleteObject(banner));
    CHECK(FreeLibrary(lib));
    test_out("user_branding ok\n");
    ExitProcess(0);
}
