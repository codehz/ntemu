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

static DWORD query_branding(void) {
    typedef struct { WORD length, maximum; const WORD* buffer; } Name;
    DWORD (*query)(const Name*, DWORD*, void*, DWORD, DWORD*) =
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryLicenseValue");
    CHECK(query);
    static const WORD field[] = L"Kernel-BrandingInfo";
    Name name = {sizeof(field) - 2, sizeof(field), field};
    DWORD type = 0, size = 0, id = 0;
    CHECK(query(&name, &type, 0, 0, &size) == 0xc0000023 && size == sizeof(id) && type == 4);
    CHECK(query(&name, 0, &id, sizeof(id) - 1, &size) == 0xc0000023 && !id && size == sizeof(id));
    CHECK(query(&name, 0, &id, sizeof(id), &size) == 0 && id && size == sizeof(id));
    CHECK(query(&name, 0, (void*)1, sizeof(id), &size) == 0xc0000005);
    name.length -= 2; // A prefix is not a request for display metadata.
    DWORD untouched = 0x12345678;
    CHECK(query(&name, 0, &untouched, sizeof(untouched), &size) == 0xc0000034 && untouched == 0x12345678);
    name.length++;
    CHECK(query(&name, 0, &untouched, sizeof(untouched), &size) == 0xc000000d);
    return id;
}

void mainCRTStartup(void) {
    DWORD edition = query_branding();
    HANDLE lib = LoadLibraryW(L"winbrand.dll");
    CHECK(lib);
    WORD* (*format)(const WORD*) = GetProcAddress(lib, "BrandingFormatString");
    WORD* (*format_edition)(const WORD*, DWORD, DWORD) = GetProcAddress(lib, "BrandingFormatStringForEdition");
    HANDLE (*image)(const WORD*, const WORD*, unsigned, int, int, unsigned) = GetProcAddress(lib, "BrandingLoadImage");
    CHECK(format && format_edition && image);
    WORD* product = format(L"%WINDOWS_LONG%");
    WORD* copyright = format(L"%WINDOWS_COPYRIGHT%");
    CHECK(product && *product && *product != '%');
    CHECK(copyright && *copyright && *copyright != '%');
    WORD* expected = format_edition(L"%WINDOWS_LONG%", edition, 0);
    CHECK(same_text(product, expected));
    LocalFree(expected);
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
