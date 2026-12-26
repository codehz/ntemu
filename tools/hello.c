// Minimal CRT-free console program: only imports kernel32.dll.
typedef unsigned long DWORD;
typedef void* HANDLE;
typedef int BOOL;
typedef unsigned long long ULONG_PTR;
typedef ULONG_PTR SIZE_T;
__declspec(dllimport) HANDLE __stdcall GetStdHandle(DWORD nStdHandle);
__declspec(dllimport) BOOL __stdcall WriteFile(HANDLE h, const void* buf, DWORD n, DWORD* written, void* ovl);
__declspec(dllimport) void __stdcall ExitProcess(DWORD code);
__declspec(dllimport) DWORD __stdcall GetLastError(void);

static const char msg[] = "hello world\n";

void mainCRTStartup(void) {
    HANDLE h = GetStdHandle((DWORD)-11); // STD_OUTPUT_HANDLE
    DWORD written = 0;
    WriteFile(h, msg, sizeof(msg) - 1, &written, 0);
    ExitProcess(0);
}
