#include "win.h"

#define CHECK(x) do { if (!(x)) test_fail("user layout: " #x "\n", __LINE__); } while (0)
#define US ((HANDLE)0x04090409)
#define KLF_ACTIVATE 1u

__declspec(dllimport) DWORD GetLastError(void);
__declspec(dllimport) void SetLastError(DWORD);
__declspec(dllimport) DWORD GetCurrentThreadId(void);
__declspec(dllimport) HANDLE GetKeyboardLayout(DWORD);
__declspec(dllimport) int GetKeyboardLayoutList(int, HANDLE*);
__declspec(dllimport) BOOL GetKeyboardLayoutNameW(unsigned short*);
__declspec(dllimport) HANDLE ActivateKeyboardLayout(HANDLE, DWORD);
__declspec(dllimport) HANDLE LoadKeyboardLayoutW(const unsigned short*, DWORD);
__declspec(dllimport) char* GetCommandLineA(void);
__declspec(dllimport) DWORD MapVirtualKeyExW(DWORD, DWORD, HANDLE);
__declspec(dllimport) int ToUnicodeEx(DWORD, DWORD, const BYTE*, WORD*, int, DWORD, HANDLE);
__declspec(dllimport) short VkKeyScanExW(WORD, HANDLE);
__declspec(dllimport) BOOL GetKeyboardState(BYTE*);
__declspec(dllimport) BOOL SetKeyboardState(const BYTE*);
__declspec(dllimport) short GetKeyState(int);

static void conversion(void) {
    CHECK(MapVirtualKeyExW('A', 0, US) == 0x1e);
    CHECK(MapVirtualKeyExW(0x36, 1, US) == 16);
    CHECK(MapVirtualKeyExW(0x36, 3, US) == 0xa1);
    CHECK(MapVirtualKeyExW(0xe01d, 3, US) == 0xa3);
    CHECK(MapVirtualKeyExW(0xa5, 4, US) == 0xe038);
    CHECK(MapVirtualKeyExW(0x25, 4, US) == 0xe04b);
    CHECK(MapVirtualKeyExW('A', 2, US) == 'A');
    CHECK(MapVirtualKeyExW(0xde, 2, US) == '\'');
    CHECK(VkKeyScanExW('a', US) == 'A');
    CHECK(VkKeyScanExW('?', US) == 0x1bf);
    CHECK(VkKeyScanExW(0x4e00, US) == -1);

    BYTE keys[256], saved[256], current[256];
    WORD out[2] = {0, 0xbeef};
    test_zero(keys, sizeof(keys));
    CHECK(ToUnicodeEx('A', 30, keys, out, 1, 0, US) == 1 && out[0] == 'a');
    keys[0xa1] = 128;
    CHECK(ToUnicodeEx('A', 30, keys, out, 1, 0, US) == 1 && out[0] == 'A');
    keys[20] = 1;
    CHECK(ToUnicodeEx('A', 30, keys, out, 1, 0, US) == 1 && out[0] == 'a');
    CHECK(ToUnicodeEx('1', 2, keys, out, 1, 0, US) == 1 && out[0] == '!');
    keys[0xa2] = 128;
    CHECK(ToUnicodeEx('C', 46, keys, out, 1, 0, US) == 1 && out[0] == 3);
    CHECK(!ToUnicodeEx('C', 0x802e, keys, out, 1, 0, US) && out[1] == 0xbeef);
    CHECK(GetKeyboardState(saved));
    CHECK(SetKeyboardState(keys));
    CHECK(GetKeyboardState(current));
    CHECK(current[16] && current[17] && current[0xa1] && !current[0xa0]);
    CHECK(GetKeyState(0xa2) < 0 && GetKeyState(0xa3) == 0 && GetKeyState(20) == 1);
    CHECK(SetKeyboardState(saved));
}

static DWORD __stdcall worker(void* event) {
    return WaitForSingleObject(event, 5000);
}

void mainCRTStartup(void) {
    CHECK(GetKeyboardLayout(0) == US);
    CHECK(GetKeyboardLayout(GetCurrentThreadId()) == US);
    char *line = GetCommandLineA();
    if (*line == '#') {
        DWORD parent_tid = 0;
        while (*++line) parent_tid = parent_tid * 10 + (*line - '0');
        CHECK(parent_tid && GetKeyboardLayout(parent_tid) == US);
        ExitProcess(0);
    }
    char path[600], cmd[12] = {0};
    char* p = cmd + 11;
    DWORD current = GetCurrentThreadId();
    do { *--p = '0' + current % 10; } while ((current /= 10));
    *--p = '#';
    struct STARTUPINFOA si;
    struct PROCESS_INFORMATION pi;
    test_zero(&si, sizeof(si));
    si.cb = sizeof(si);
    CHECK(GetModuleFileNameA(0, path, sizeof(path)));
    CHECK(CreateProcessA(path, p, 0, 0, 0, 0, 0, 0, &si, &pi));
    DWORD code;
    CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0);
    CHECK(GetExitCodeProcess(pi.hProcess, &code) && !code);
    CHECK(CloseHandle(pi.hThread) && CloseHandle(pi.hProcess));
    DWORD tid;
    HANDLE event = CreateEventA(0, 0, 0, 0);
    CHECK(event);
    HANDLE thread = CreateThread(0, 0, worker, event, 0, &tid);
    CHECK(thread && tid && tid != GetCurrentThreadId());
    CHECK(GetKeyboardLayout(tid) == US);
    CHECK(SetEvent(event));
    CHECK(WaitForSingleObject(thread, 5000) == WAIT_OBJECT_0);
    CHECK(CloseHandle(thread));
    CHECK(CloseHandle(event));
    SetLastError(0);
    CHECK(!GetKeyboardLayout(0xffffffffu) && GetLastError() == 1444);

    HANDLE list[8];
    for (int i = 0; i < 8; ++i) list[i] = (HANDLE)-1;
    CHECK(GetKeyboardLayoutList(0, 0) == 1);
    CHECK(GetKeyboardLayoutList(1, list) == 1 && list[0] == US);
    list[0] = 0;
    CHECK(GetKeyboardLayoutList(8, list) == 1 && list[0] == US);
    for (int i = 1; i < 8; ++i) CHECK(list[i] == (HANDLE)-1);
    CHECK(!GetKeyboardLayoutList(-1, list));
    CHECK(!GetKeyboardLayoutList(1, (HANDLE*)1));

    unsigned short name[10];
    for (int i = 0; i < 10; ++i) name[i] = 0xffff;
    CHECK(GetKeyboardLayoutNameW(name));
    for (int i = 0; i < 9; ++i) CHECK(name[i] == L"00000409"[i]);
    CHECK(name[9] == 0xffff);
    CHECK(ActivateKeyboardLayout(0, 0) == US);
    CHECK(ActivateKeyboardLayout((HANDLE)1, 0) == US);
    CHECK(ActivateKeyboardLayout(US, 0) == US);
    CHECK(!ActivateKeyboardLayout((HANDLE)0x04070407, 0));
    CHECK(GetKeyboardLayout(0) == US);
    CHECK(LoadKeyboardLayoutW(L"00000409", KLF_ACTIVATE) == US);
    CHECK(!LoadKeyboardLayoutW(L"ffffffff", 0));
    CHECK(GetKeyboardLayout(0) == US);
    conversion();
    test_out("user_layout ok\n");
    ExitProcess(0);
}
