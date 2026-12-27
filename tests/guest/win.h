// Minimal CRT-free declarations shared by the guest regression programs.
#pragma once
typedef unsigned long DWORD;
typedef void* HANDLE;
typedef int BOOL;
typedef unsigned long long ULONG_PTR;
typedef char* LPSTR;
typedef const char* LPCSTR;
typedef unsigned short WORD;
typedef unsigned char BYTE;
typedef void* LPVOID;

#define STD_OUTPUT_HANDLE ((DWORD)-11)
#define INVALID_HANDLE_VALUE ((HANDLE)-1)
#define WAIT_OBJECT_0 0u
#define WAIT_TIMEOUT 258u
#define CREATE_SUSPENDED 4u
#define WAIT_ABANDONED 0x80u
#define INFINITE ((DWORD)-1)
#define EVENT_ALL_ACCESS 0x1F0003u
#define FILE_FLAG_DELETE_ON_CLOSE 0x04000000u

struct STARTUPINFOA {
    DWORD cb;
    LPSTR lpReserved;
    LPSTR lpDesktop;
    LPSTR lpTitle;
    DWORD dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
    WORD wShowWindow, cbReserved2;
    BYTE* lpReserved2;
    HANDLE hStdInput, hStdOutput, hStdError;
};

struct PROCESS_INFORMATION {
    HANDLE hProcess;
    HANDLE hThread;
    DWORD dwProcessId;
    DWORD dwThreadId;
};

__declspec(dllimport) HANDLE __stdcall GetStdHandle(DWORD nStdHandle);
__declspec(dllimport) BOOL __stdcall WriteFile(HANDLE h, const void* buf, DWORD n, DWORD* written, void* ovl);
__declspec(dllimport) __declspec(noreturn) void __stdcall ExitProcess(DWORD code);
__declspec(dllimport) void __stdcall Sleep(DWORD ms);
__declspec(dllimport) BOOL __stdcall CloseHandle(HANDLE h);
__declspec(dllimport) DWORD __stdcall GetModuleFileNameA(HANDLE module, char* buf, DWORD size);
__declspec(dllimport) DWORD __stdcall GetEnvironmentVariableW(const unsigned short*, unsigned short*, DWORD);
__declspec(dllimport) BOOL __stdcall SetEnvironmentVariableW(const unsigned short*, const unsigned short*);

__declspec(dllimport) BOOL __stdcall CreateProcessA(LPCSTR app, LPSTR cmd, void* pa, void* ta, BOOL inherit,
                                                   DWORD flags, void* env, LPCSTR cwd, struct STARTUPINFOA* si,
                                                   struct PROCESS_INFORMATION* pi);
__declspec(dllimport) DWORD __stdcall WaitForSingleObject(HANDLE h, DWORD ms);
__declspec(dllimport) DWORD __stdcall WaitForMultipleObjects(DWORD n, HANDLE* hs, BOOL all, DWORD ms);
__declspec(dllimport) BOOL __stdcall GetExitCodeProcess(HANDLE h, DWORD* code);
__declspec(dllimport) BOOL __stdcall TerminateProcess(HANDLE h, DWORD code);
__declspec(dllimport) BOOL __stdcall CreatePipe(HANDLE* rd, HANDLE* wr, void* sa, DWORD size);
__declspec(dllimport) BOOL __stdcall ReadFile(HANDLE h, void* buf, DWORD n, DWORD* read, void* ovl);
__declspec(dllimport) HANDLE __stdcall CreateNamedPipeA(LPCSTR name, DWORD mode, DWORD pipe_mode, DWORD instances,
                                                        DWORD out_buf, DWORD in_buf, DWORD timeout, void* sa);
__declspec(dllimport) BOOL __stdcall ConnectNamedPipe(HANDLE h, void* ovl);
__declspec(dllimport) BOOL __stdcall DisconnectNamedPipe(HANDLE h);

__declspec(dllimport) HANDLE __stdcall CreateThread(void* sa, unsigned long stack,
                                                   DWORD (__stdcall* start)(void*), void* param, DWORD flags,
                                                   DWORD* tid);
__declspec(dllimport) DWORD __stdcall SuspendThread(HANDLE h);
__declspec(dllimport) DWORD __stdcall ResumeThread(HANDLE h);
__declspec(dllimport) BOOL __stdcall GetThreadContext(HANDLE h, void* ctx);
__declspec(dllimport) BOOL __stdcall SetThreadContext(HANDLE h, const void* ctx);

__declspec(dllimport) HANDLE __stdcall CreateEventA(void* sa, BOOL manual, BOOL initial, LPCSTR name);
__declspec(dllimport) BOOL __stdcall SetEvent(HANDLE h);
__declspec(dllimport) HANDLE __stdcall CreateSemaphoreA(void* sa, long initial, long maximum, LPCSTR name);
__declspec(dllimport) BOOL __stdcall ReleaseSemaphore(HANDLE h, long count, long* prev);
__declspec(dllimport) HANDLE __stdcall CreateMutexA(void* sa, BOOL initial, LPCSTR name);
__declspec(dllimport) BOOL __stdcall ReleaseMutex(HANDLE h);
__declspec(dllimport) HANDLE __stdcall OpenEventA(DWORD access, BOOL inherit, LPCSTR name);
__declspec(dllimport) BOOL __stdcall ResetEvent(HANDLE h);
__declspec(dllimport) BOOL __stdcall PulseEvent(HANDLE h);

__declspec(dllimport) HANDLE __stdcall CreateFileA(LPCSTR name, DWORD access, DWORD share, void* sa, DWORD disp,
                                                   DWORD flags, HANDLE tmpl);
__declspec(dllimport) BOOL __stdcall MoveFileExA(LPCSTR from, LPCSTR to, DWORD flags);
__declspec(dllimport) DWORD __stdcall GetFileAttributesA(LPCSTR name);
__declspec(dllimport) BOOL __stdcall DeleteFileA(LPCSTR name);
__declspec(dllimport) void* __stdcall GetModuleHandleA(LPCSTR name);
__declspec(dllimport) void* __stdcall GetProcAddress(void* module, LPCSTR name);
__declspec(dllimport) HANDLE __stdcall GetCurrentProcess(void);
__declspec(dllimport) BOOL __stdcall DuplicateHandle(HANDLE src_proc, HANDLE src, HANDLE dst_proc, HANDLE* out,
                                                     DWORD access, BOOL inherit, DWORD options);
typedef struct {
    DWORD dwFileAttributes;
    DWORD ftCreationTime[2];
    DWORD ftLastAccessTime[2];
    DWORD ftLastWriteTime[2];
    DWORD nFileSizeHigh;
    DWORD nFileSizeLow;
    DWORD dwReserved0;
    DWORD dwReserved1;
    char cFileName[260];
    char cAlternateFileName[14];
    char pad[2];
} WIN32_FIND_DATAA;

__declspec(dllimport) HANDLE __stdcall FindFirstFileA(LPCSTR pattern, WIN32_FIND_DATAA* data);
__declspec(dllimport) BOOL __stdcall FindNextFileA(HANDLE find, WIN32_FIND_DATAA* data);
__declspec(dllimport) BOOL __stdcall FindClose(HANDLE find);

static unsigned test_strlen(const char* s) {
    unsigned n = 0;
    while (s[n]) ++n;
    return n;
}

static void test_out(const char* s) {
    DWORD written = 0;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), s, test_strlen(s), &written, 0);
}

static __declspec(noreturn) void test_fail(const char* msg, DWORD code) {
    test_out(msg);
    ExitProcess(code);
}

static void test_zero(void* p, unsigned long n) {
    volatile unsigned char* q = (volatile unsigned char*)p;
    while (n--) *q++ = 0;
}

static void test_copy(char* dst, const char* src) {
    while ((*dst++ = *src++)) {
    }
}

// Builds a path to a sibling fixture next to the current executable.
static void test_sibling(char* dst, DWORD cap, const char* name) {
    char full[600];
    DWORD n = GetModuleFileNameA(0, full, sizeof(full));
    if (n == 0 || n >= sizeof(full)) test_fail("module path failed\n", 90);
    DWORD slash = n;
    while (slash > 0 && full[slash - 1] != '\\' && full[slash - 1] != '/') --slash;
    unsigned name_len = test_strlen(name);
    if (slash + name_len + 1 > cap) test_fail("path too long\n", 91);
    for (DWORD i = 0; i < slash; ++i) dst[i] = full[i];
    for (unsigned i = 0; i <= name_len; ++i) dst[slash + i] = name[i];
}
