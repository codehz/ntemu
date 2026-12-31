// Managed DLL service host. Win11's KeyIsoServiceMain hands the caller a
// rundown tuple rather than blocking like an ordinary SCM ServiceMain.
typedef unsigned long DWORD;
typedef unsigned short WCHAR;
typedef void* HANDLE;
typedef struct {
    DWORD (*cleanup)(void*);
    HANDLE stop;
    void* context;
} Rundown;
typedef DWORD (*Start)(DWORD, WCHAR**, Rundown*);
typedef struct { WCHAR* name; void (*main)(DWORD, WCHAR**); } Entry;
#define API __declspec(dllimport)
API int StartServiceCtrlDispatcherW(Entry*);
API HANDLE LoadLibraryExW(const WCHAR*, HANDLE, DWORD);
API void* GetProcAddress(HANDLE, const char*);
API DWORD WaitForSingleObject(HANDLE, DWORD);
API DWORD GetLastError(void);
API __declspec(noreturn) void ExitProcess(DWORD);

static void key_iso(DWORD argc, WCHAR** argv) {
    HANDLE module = LoadLibraryExW(L"keyiso.dll", 0, 0x800 /* LOAD_LIBRARY_SEARCH_SYSTEM32 */);
    if (!module) ExitProcess(GetLastError());
    Start start = (Start)GetProcAddress(module, "KeyIsoServiceMain");
    if (!start) ExitProcess(GetLastError());
    Rundown run = {0};
    DWORD error = start(argc, argv, &run);
    if (error) ExitProcess(error);
    if (!run.cleanup || !run.stop) ExitProcess(13);
    if (WaitForSingleObject(run.stop, ~0u) != 0) ExitProcess(GetLastError());
    run.cleanup(run.context);
}

void mainCRTStartup(void) {
    static Entry services[] = {{L"KeyIso", key_iso}, {0, 0}};
    ExitProcess(StartServiceCtrlDispatcherW(services) ? 0 : GetLastError());
}
