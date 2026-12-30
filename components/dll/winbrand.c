// Winbrand's implicit edition comes from the installed image, not the host.
// Delegate localized text and formatting to the original ForEdition APIs.
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <wincodec.h>

int _fltused = 1;  // IWICFormatConverter::Initialize takes a double.

static DWORD branding_id(const DWORD *policy, DWORD bytes) {
    static const WCHAR name[] = L"Kernel-BrandingInfo";
    // ProductPolicy v1: five DWORDs followed by aligned, length-prefixed records.
    if (bytes < 20 || policy[0] != bytes || policy[4] != 1 || policy[1] > bytes - 20) return 0;
    const BYTE *p = (const BYTE *)(policy + 5);
    for (DWORD left = policy[1]; left >= 16;) {
        const WORD *entry = (const WORD *)p;
        DWORD size = entry[0], length = entry[1];
        if (size < 16 || size > left || (size & 3) || length + entry[3] > size - 16) break;
        if (entry[2] == REG_DWORD && entry[3] == 4 && length == sizeof(name) - 2 &&
            CompareStringOrdinal((LPCWSTR)(p + 16), length / 2, name, length / 2, FALSE) == CSTR_EQUAL) {
            DWORD value;
            __builtin_memcpy(&value, p + 16 + length, sizeof(value));
            return value;
        }
        p += size;
        left -= size;
    }
    return 0;
}

static BOOL CALLBACK read_edition(INIT_ONCE *once, void *param, void **context) {
    static const WCHAR key[] = L"SYSTEM\\CurrentControlSet\\Control\\ProductOptions";
    DWORD bytes = 0;
    if (RegGetValueW(HKEY_LOCAL_MACHINE, key, L"ProductPolicy", RRF_RT_REG_BINARY, NULL, NULL, &bytes)) return FALSE;
    DWORD *policy = LocalAlloc(0, bytes);
    if (!policy) return FALSE;
    DWORD id = 0;
    if (!RegGetValueW(HKEY_LOCAL_MACHINE, key, L"ProductPolicy", RRF_RT_REG_BINARY, NULL, policy, &bytes))
        id = branding_id(policy, bytes);
    LocalFree(policy);
    *(DWORD *)param = id;
    return id != 0;
}

static DWORD edition(void) {
    static INIT_ONCE once = INIT_ONCE_STATIC_INIT;
    static DWORD id;
    return InitOnceExecuteOnce(&once, read_edition, &id, NULL) ? id : 0;
}

static BOOL CALLBACK load_native(INIT_ONCE *once, void *param, void **context) {
    *context = LoadLibraryW(L"ntwinbrand.dll");
    return *context != NULL;
}

static FARPROC native_branding(const char *name) {
    static INIT_ONCE once = INIT_ONCE_STATIC_INIT;
    void *module;
    return InitOnceExecuteOnce(&once, load_native, NULL, &module) ? GetProcAddress(module, name) : NULL;
}

LPWSTR WINAPI BrandingFormatString(LPCWSTR format) {
    typedef LPWSTR (WINAPI *Format)(LPCWSTR, DWORD, DWORD);
    Format fn = (Format)native_branding("BrandingFormatStringForEdition");
    return fn ? fn(format, edition(), 0) : NULL;
}

int WINAPI BrandingLoadString(LPCWSTR brand, UINT id, LPWSTR buffer, int count) {
    typedef int (WINAPI *Load)(LPCWSTR, UINT, DWORD, LPWSTR, int, DWORD);
    Load fn = (Load)native_branding("BrandingLoadStringForEdition");
    return fn ? fn(brand, id, edition(), buffer, count, 0) : 0;
}

// The two image columns follow the five string columns in each packed Basebrd row.
static UINT image_id(HMODULE module, UINT id) {
    if (id != 120 && id != 121) return id;
    HRSRC r = FindResourceW(module, L"RES_REQUIRED_RESOURCEID_MAP", L"BRANDING_REQUIRED_RESOURCEID_MAP");
    if (!r) return 0;
    const WORD *row = LockResource(LoadResource(module, r));
    DWORD sku = edition();
    if (!row || !sku) return 0;
    for (DWORD n = SizeofResource(module, r) / 18; n; --n, row += 9)
        if ((DWORD)MAKELONG(row[0], row[1]) == sku) return row[7 + id - 120];
    return 0;
}

static HBITMAP decode_image(BYTE *data, DWORD bytes, int cx, int cy) {
    HRESULT init = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    if (FAILED(init) && init != RPC_E_CHANGED_MODE) return NULL;
    IWICImagingFactory *factory = NULL;
    IWICStream *stream = NULL;
    IWICBitmapDecoder *decoder = NULL;
    IWICBitmapFrameDecode *frame = NULL;
    IWICBitmapScaler *scaler = NULL;
    IWICFormatConverter *pixels = NULL;
    HBITMAP bitmap = NULL;
    if (FAILED(CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&factory)) ||
        FAILED(IWICImagingFactory_CreateStream(factory, &stream)) ||
        FAILED(IWICStream_InitializeFromMemory(stream, data, bytes)) ||
        FAILED(IWICImagingFactory_CreateDecoderFromStream(factory, (IStream *)stream, NULL, WICDecodeMetadataCacheOnLoad, &decoder)) ||
        FAILED(IWICBitmapDecoder_GetFrame(decoder, 0, &frame))) goto done;
    IWICBitmapSource *source = (IWICBitmapSource *)frame;
    if (cx > 0 && cy > 0) {
        if (FAILED(IWICImagingFactory_CreateBitmapScaler(factory, &scaler)) ||
            FAILED(IWICBitmapScaler_Initialize(scaler, source, cx, cy, WICBitmapInterpolationModeFant))) goto done;
        source = (IWICBitmapSource *)scaler;
    }
    // TransparentBlt compares RGB even at zero alpha. Keep the PNG's original matte.
    UINT w, h;
    if (FAILED(IWICBitmapSource_GetSize(source, &w, &h)) || !w || !h || w > 0xffffffffu / 4 / h ||
        FAILED(IWICImagingFactory_CreateFormatConverter(factory, &pixels)) ||
        FAILED(IWICFormatConverter_Initialize(pixels, source, &GUID_WICPixelFormat32bppBGRA,
                                             WICBitmapDitherTypeNone, NULL, 0, WICBitmapPaletteTypeCustom))) goto done;
    BITMAPINFO info = {{sizeof(BITMAPINFOHEADER), (LONG)w, -(LONG)h, 1, 32, BI_RGB}};
    void *bits;
    bitmap = CreateDIBSection(NULL, &info, DIB_RGB_COLORS, &bits, NULL, 0);
    if (bitmap && FAILED(IWICFormatConverter_CopyPixels(pixels, NULL, w * 4, w * 4 * h, bits))) {
        DeleteObject(bitmap);
        bitmap = NULL;
    }
done:
    if (pixels) IWICFormatConverter_Release(pixels);
    if (scaler) IWICBitmapScaler_Release(scaler);
    if (frame) IWICBitmapFrameDecode_Release(frame);
    if (decoder) IWICBitmapDecoder_Release(decoder);
    if (stream) IWICStream_Release(stream);
    if (factory) IWICImagingFactory_Release(factory);
    if (SUCCEEDED(init)) CoUninitialize();
    return bitmap;
}

HANDLE WINAPI BrandingLoadImage(LPCWSTR brand, LPCWSTR name, UINT type, int cx, int cy, UINT flags) {
    if (type != IMAGE_BITMAP || !IS_INTRESOURCE(name) || !brand || lstrcmpiW(brand, L"Basebrd")) {
        typedef HANDLE (WINAPI *Load)(LPCWSTR, LPCWSTR, UINT, int, int, UINT);
        Load fn = (Load)native_branding("BrandingLoadImage");
        return fn ? fn(brand, name, type, cx, cy, flags) : NULL;
    }
    WCHAR path[MAX_PATH];
    static const WCHAR suffix[] = L"\\Branding\\Basebrd\\basebrd.dll";
    UINT n = GetWindowsDirectoryW(path, MAX_PATH);
    if (!n || n > MAX_PATH - ARRAYSIZE(suffix)) return NULL;
    __builtin_memcpy(path + n, suffix, sizeof(suffix));
    HMODULE module = LoadLibraryExW(path, NULL, LOAD_LIBRARY_AS_DATAFILE);
    if (!module) return NULL;
    UINT id = image_id(module, LOWORD(name));
    HANDLE result = NULL;
    if (id) {
        UINT dpi = GetDpiForSystem();
        id += dpi >= 144 ? 2000 : dpi >= 120 ? 1000 : 0;
        HRSRC r = FindResourceW(module, MAKEINTRESOURCEW(id), L"IMAGE");
        BYTE *data = r ? LockResource(LoadResource(module, r)) : NULL;
        if (data) result = decode_image(data, SizeofResource(module, r), cx, cy);
        if (!result) result = LoadImageW(module, MAKEINTRESOURCEW(id), type, cx, cy, flags);
    }
    FreeLibrary(module);
    return result;
}

HBITMAP WINAPI BrandingLoadBitmap(LPCWSTR brand, LPCWSTR name) {
    return BrandingLoadImage(brand, name, IMAGE_BITMAP, 0, 0, 0);
}
