#include "user_window.h"

typedef struct {
    DWORD size, flags;
    const WORD* source;
    WORD arch, lang;
    const WORD *directory, *resource, *application;
    HANDLE module;
} Context;
typedef struct {
    DWORD size, version;
    DWORD* data;
    DWORD length;
    void* global;
    DWORD global_length;
    BYTE* base;
    DWORD total;
    HANDLE context;
    DWORD roster, flags;
    ULONG_PTR metadata[5];
} Key;
__declspec(dllimport) HANDLE CreateActCtxW(const Context*);
__declspec(dllimport) BOOL ActivateActCtx(HANDLE, ULONG_PTR*);
__declspec(dllimport) BOOL DeactivateActCtx(DWORD, ULONG_PTR);
__declspec(dllimport) void ReleaseActCtx(HANDLE);
__declspec(dllimport) BOOL FindActCtxSectionStringW(DWORD, void*, DWORD, const WORD*, Key*);
__declspec(dllimport) BOOL GetClassInfoExW(HANDLE, const WORD*, WNDCLASSEXW*);
__declspec(dllimport) ULONG_PTR GetClassLongPtrW(HANDLE, int);
__declspec(dllimport) int GetClassNameW(HANDLE, WORD*, int);
__declspec(dllimport) DWORD RealGetWindowClassW(HANDLE, WORD*, DWORD);
__declspec(dllimport) HANDLE __stdcall CreateFileW(const WORD*, DWORD, DWORD, void*, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL __stdcall DeleteFileW(const WORD*);
__declspec(dllimport) DWORD __stdcall GetLastError(void);
__declspec(dllimport) LONG_PTR SendMessageW(HANDLE, DWORD, ULONG_PTR, LONG_PTR);
__declspec(dllimport) LONG_PTR DefWindowProcW(HANDLE, DWORD, ULONG_PTR, LONG_PTR);
__declspec(dllimport) DWORD GetModuleFileNameW(HANDLE, WORD*, DWORD);
__declspec(dllimport) BOOL QueryActCtxW(DWORD, HANDLE, void*, DWORD, void*, ULONG_PTR, ULONG_PTR*);

static void check_roster(HANDLE ctx, const WORD* source) {
    static struct {
        DWORD flags, version, count, source_type, source_length, config_type, config_length, dir_type, dir_length;
        const WORD *source, *config, *directory;
        WORD strings[1200];
    } detail;
    ULONG_PTR size;
    CHECK(QueryActCtxW(0, ctx, 0, 2, &detail, sizeof(detail), &size));
    CHECK(detail.version == 1 && detail.count >= 2 && same_text(detail.source, source));
    CHECK(detail.dir_length && detail.directory && detail.directory[detail.dir_length - 1] == '\\');
}

static WNDPROC edit_proc(void) {
    WNDCLASSEXW wc = {sizeof(wc)};
    CHECK(GetClassInfoExW(0, L"Edit", &wc));
    return wc.lpfnWndProc;
}

static DWORD __stdcall other_thread(void* expected) {
    CHECK(edit_proc() == (WNDPROC)expected);
    return 0;
}

static LONG_PTR __stdcall host(HANDLE hwnd, unsigned message, ULONG_PTR wp, LONG_PTR lp) {
    if (message == 0x400) {
        HANDLE edit = create_window(L"Edit", L"", hwnd);
        LONG_PTR proc = GetClassLongPtrW(edit, -24);
        CHECK(DestroyWindow(edit));
        return proc;
    }
    return DefWindowProcW(hwnd, message, wp, lp);
}

static void sibling(WORD* path, const WORD* file) {
    DWORD n = GetModuleFileNameW(0, path, 600);
    CHECK(n && n < 600);
    while (n && path[n - 1] != '\\') --n;
    CHECK(n && n < 560);
    while ((path[n++] = *file++)) {}
}


// A required dependency that is not installed in WinSxS must fail the whole
// context (STATUS_SXS_CANT_GEN_ACTCTX), never produce a partial one; an
// optional dependency may be absent and the context still succeeds.
static void missing_dependencies(void) {
    static const WORD required[] = L"<?xml version=\"1.0\"?>"
        L"<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
        L"<assemblyIdentity name=\"Test.Missing\" version=\"1.0.0.0\" processorArchitecture=\"amd64\" type=\"win32\"/>"
        L"<dependency><dependentAssembly><assemblyIdentity name=\"NoSuch.Dependency\" version=\"1.0.0.0\" "
        L"processorArchitecture=\"amd64\" publicKeyToken=\"0123456789abcdef\" type=\"win32\"/></dependentAssembly></dependency>"
        L"</assembly>";
    static const WORD optional[] = L"<?xml version=\"1.0\"?>"
        L"<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
        L"<assemblyIdentity name=\"Test.Optional\" version=\"1.0.0.0\" processorArchitecture=\"amd64\" type=\"win32\"/>"
        L"<dependency optional=\"yes\"><dependentAssembly><assemblyIdentity name=\"NoSuch.Dependency\" version=\"1.0.0.0\" "
        L"processorArchitecture=\"amd64\" publicKeyToken=\"0123456789abcdef\" type=\"win32\"/></dependentAssembly></dependency>"
        L"</assembly>";
    WORD path[600];
    sibling(path, L"sxs_missing_required.manifest");
    HANDLE file = CreateFileW(path, 0x40000000, 0, 0, 2, 0, 0);
    CHECK(file != INVALID_HANDLE_VALUE);
    DWORD written;
    CHECK(WriteFile(file, required, sizeof(required) - 2, &written, 0) && written == sizeof(required) - 2);
    CHECK(CloseHandle(file));
    Context spec = {sizeof(spec), 0, path};
    CHECK(CreateActCtxW(&spec) == INVALID_HANDLE_VALUE);
    sibling(path, L"sxs_missing_optional.manifest");
    file = CreateFileW(path, 0x40000000, 0, 0, 2, 0, 0);
    CHECK(file != INVALID_HANDLE_VALUE);
    CHECK(WriteFile(file, optional, sizeof(optional) - 2, &written, 0) && written == sizeof(optional) - 2);
    CHECK(CloseHandle(file));
    Context optional_spec = {sizeof(optional_spec), 0, path};
    HANDLE ctx = CreateActCtxW(&optional_spec);
    CHECK(ctx != INVALID_HANDLE_VALUE);
    ReleaseActCtx(ctx);
    sibling(path, L"sxs_missing_required.manifest");
    CHECK(DeleteFileW(path));
    sibling(path, L"sxs_missing_optional.manifest");
    CHECK(DeleteFileW(path));
}
static void private_classes(void) {
    WORD path[600];
    sibling(path, L"sxs_control.manifest");
    Context spec = {sizeof(spec), 0, path};
    HANDLE ctx = CreateActCtxW(&spec);
    ULONG_PTR cookie;
    CHECK(ctx != INVALID_HANDLE_VALUE && ActivateActCtx(ctx, &cookie));
    Key cls = {sizeof(cls)};
    CHECK(FindActCtxSectionStringW(0, 0, 3, L"SxsPlain", &cls));
    CHECK(same_text((WORD*)((BYTE*)cls.data + cls.data[3]), L"SxsPlain"));
    CHECK(!GetModuleHandleW(L"sxs_control.dll"));
    HANDLE hwnd = create_window(L"SxsWidget", L"", 0);
    HANDLE dll = GetModuleHandleW(L"sxs_control.dll");
    CHECK(dll && SendMessageW(hwnd, 0x401, 0, 0) == 1234);
    CHECK(DestroyWindow(hwnd) && DeactivateActCtx(0, cookie));
    ReleaseActCtx(ctx);
    // A DLL resource creates an independent binding to the same class.
    Context resource = {sizeof(resource), 0x88, 0, 0, 0, 0, (const WORD*)2, 0, dll};
    HANDLE embedded = CreateActCtxW(&resource);
    CHECK(embedded != INVALID_HANDLE_VALUE);
    WNDCLASSEXW wc = {sizeof(wc)};
    CHECK(!GetClassInfoExW(0, L"SxsWidget", &wc));
    register_class(L"SxsWidget", host);
    CHECK(ActivateActCtx(embedded, &cookie));
    CHECK(GetClassInfoExW(instance, L"SxsWidget", &wc) && wc.lpfnWndProc != host);
    CHECK(UnregisterClassW(L"SxsWidget", dll));
    CHECK(DeactivateActCtx(0, cookie));
    ReleaseActCtx(embedded);
    CHECK(GetClassInfoExW(instance, L"SxsWidget", &wc) && wc.lpfnWndProc == host);
    CHECK(UnregisterClassW(L"SxsWidget", instance));
}

void mainCRTStartup(void) {
    register_class(L"SxsHost", host);
    WNDPROC plain = edit_proc();
    HANDLE classic = create_window(L"Edit", L"", 0);
    ULONG_PTR atom = GetClassLongPtrW(classic, -32);
    CHECK(atom && GetClassLongPtrW(classic, -24) == (ULONG_PTR)plain);
    WORD wide[600];
    sibling(wide, L"user_control.exe");
    Context spec = {sizeof(spec), 8, wide, 0, 0, 0, (const WORD*)1};
    HANDLE ctx = CreateActCtxW(&spec);
    CHECK(ctx != INVALID_HANDLE_VALUE);
    check_roster(ctx, wide);
    ULONG_PTR cookie;
    CHECK(ActivateActCtx(ctx, &cookie));
    Key dll = {sizeof(dll)}, cls = {sizeof(cls)};
    CHECK(FindActCtxSectionStringW(0, 0, 2, L"COMCTL32.DLL", &dll));
    CHECK(FindActCtxSectionStringW(0, 0, 3, L"eDiT", &cls));
    CHECK(cls.roster == dll.roster && cls.roster > 1 && cls.length >= 24);
    CHECK(same_text((WORD*)(cls.base + cls.data[5]), L"comctl32.dll"));
    const WORD* versioned = (WORD*)((BYTE*)cls.data + cls.data[3]);
    while (*versioned && *versioned != '!') ++versioned;
    CHECK(*versioned == '!' && same_text(versioned + 1, L"Edit"));
    WNDPROC modern = edit_proc(); // Must lazy-load the assembly even before CreateWindowExW.
    CHECK(modern && modern != plain);
    HANDLE parent = create_window(L"SxsHost", L"", 0);
    HANDLE edit = create_window((const WORD*)atom, L"", parent);
    WORD name[64];
    CHECK(GetClassNameW(edit, name, 64) && same_text(name, L"Edit"));
    CHECK(RealGetWindowClassW(edit, name, 64) && same_text(name, L"Edit"));
    CHECK(GetClassLongPtrW(edit, -32) == atom && GetClassLongPtrW(edit, -24) == (ULONG_PTR)modern);
    CHECK(GetClassLongPtrW(classic, -24) == (ULONG_PTR)plain);
    CHECK(DeactivateActCtx(0, cookie));
    HANDLE thread = CreateThread(0, 0, other_thread, (void*)plain, CREATE_SUSPENDED, 0);
    CHECK(thread && ActivateActCtx(ctx, &cookie));
    CHECK(ResumeThread(thread) != (DWORD)-1 && WaitForSingleObject(thread, 5000) == 0);
    CHECK(CloseHandle(thread) && edit_proc() == modern);
    CHECK(DeactivateActCtx(0, cookie) && edit_proc() == plain);
    ReleaseActCtx(ctx);
    CHECK(SendMessageW(parent, 0x400, 0, 0) == (LONG_PTR)modern);
    CHECK(edit_proc() == plain);
    CHECK(DestroyWindow(parent) && DestroyWindow(classic));
    private_classes();
    missing_dependencies();
    test_out("user_actctx ok\n");
    ExitProcess(0);
}
