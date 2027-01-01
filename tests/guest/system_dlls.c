// A successful SEC_IMAGE mapping does not imply a successful DLL_PROCESS_ATTACH.
#include "win.h"

#define CHECK(x) do { if (!(x)) test_fail("system_dlls failed\n", __LINE__); } while (0)
__declspec(dllimport) HANDLE LoadLibraryA(LPCSTR);
__declspec(dllimport) BOOL FreeLibrary(HANDLE);
__declspec(dllimport) DWORD NtQueryVolumeInformationFile(HANDLE, void*, void*, DWORD, DWORD);
__declspec(dllimport) DWORD NtDeviceIoControlFile(HANDLE, HANDLE, void*, void*, void*, DWORD, void*, DWORD, void*, DWORD);
__declspec(dllimport) DWORD NtPowerInformation(DWORD, void*, DWORD, void*, DWORD);

static void check_load(LPCSTR name) {
    HANDLE dll = LoadLibraryA(name);
    CHECK(dll && LoadLibraryA(name) == dll);
    CHECK(FreeLibrary(dll) && GetModuleHandleA(name) == dll);
    CHECK(FreeLibrary(dll));
}

void mainCRTStartup(void) {
    check_load("clbcatq.dll");
    check_load("cfgmgr32.dll");
    BYTE caps[77];
    for (int i = 0; i < 77; ++i) caps[i] = 0xff;
    CHECK(NtPowerInformation(4, 0, 0, caps, 75) == 0xc0000023 && caps[0] == 0xff);
    HANDLE power = LoadLibraryA("powrprof.dll");
    CHECK(power);
    BYTE (*capabilities)(BYTE*) = GetProcAddress(power, "GetPwrCapabilities");
    CHECK(capabilities && capabilities(caps));
    CHECK(!caps[3] && !caps[6] && !caps[20] && !caps[30] && caps[76] == 0xff);
    CHECK(FreeLibrary(power));

    HANDLE h = CreateFileA("\\\\?\\GLOBALROOT\\Device\\DeviceApi\\CMApi", 0x80000000, 0, 0, 3, 0, 0);
    CHECK(h != INVALID_HANDLE_VALUE);
    ULONG_PTR iosb[2];
    DWORD info[2];
    CHECK(!NtQueryVolumeInformationFile(h, iosb, info, sizeof(info), 4) && info[0] == 0x47);
    CHECK(NtDeviceIoControlFile(h, 0, 0, 0, iosb, 0xffffffff, 0, 0, 0, 0) == 0xc0000010);
    CHECK(CloseHandle(h));
    test_out("system_dlls ok\n");
    ExitProcess(0);
}
