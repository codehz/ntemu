// Exercise the driver launch path independently of the caller's own console.
#include "win.h"

#define CHECK(x) do { if (!(x)) test_fail("condrv: " #x "\n", __LINE__); } while (0)
typedef struct { WORD length, maximum; const WORD* data; } String;
typedef struct { DWORD size; HANDLE root; String* name; DWORD flags; void* sd; void* qos; } Attributes;
typedef struct { ULONG_PTR status, information; } Io;
typedef DWORD (*Create)(HANDLE*, DWORD, Attributes*, Io*, void*, DWORD, DWORD, DWORD, DWORD, void*, DWORD);
typedef DWORD (*Control)(HANDLE, HANDLE, void*, void*, Io*, DWORD, void*, DWORD, void*, DWORD);
__declspec(dllimport) DWORD GetCurrentProcessId(void);

__declspec(dllimport) HANDLE OpenProcess(DWORD, BOOL, DWORD);
static HANDLE open_device(Create create, HANDLE root, const WORD* name, DWORD length) {
    String str = {(WORD)(length - 2), (WORD)length, name};
    Attributes attrs = {sizeof(attrs), root, &str, 0x40};
    Io io;
    HANDLE h = 0;
    CHECK(!create(&h, 0x12019f, &attrs, &io, 0, 0, 7, root ? 1 : 2, 0x20, 0, 0));
    return h;
}

void mainCRTStartup(void) {
    HANDLE dll = GetModuleHandleA("ntdll.dll");
    Create create = (Create)GetProcAddress(dll, "NtCreateFile");
    Control control = (Control)GetProcAddress(dll, "NtDeviceIoControlFile");
    CHECK(create && control);
    static const WORD server_name[] = L"\\Device\\ConDrv\\Server", ref_name[] = L"\\Reference";
    HANDLE server = open_device(create, 0, server_name, sizeof(server_name));
    HANDLE ref = open_device(create, server, ref_name, sizeof(ref_name));
    Io io;
    ULONG_PTR pid = 0;
    CHECK(!control(ref, 0, 0, 0, &io, 0x500037, 0, 0, 0, 0));
    CHECK(!control(ref, 0, 0, 0, &io, 0x500023, 0, 0, &pid, sizeof(pid)));
    CHECK(io.information == sizeof(pid) && pid && pid != GetCurrentProcessId());
    HANDLE host = OpenProcess(0x100000, 0, (DWORD)pid);
    CHECK(host && WaitForSingleObject(host, 0) == WAIT_TIMEOUT);
    CHECK(control(server, 0, 0, 0, &io, 0x500006, 0, 0, &io, sizeof(io)) != 0);
    HANDLE copy;
    CHECK(DuplicateHandle(GetCurrentProcess(), ref, GetCurrentProcess(), &copy, 0, 0, 2));
    CloseHandle(ref);
    CloseHandle(server);
    CHECK(WaitForSingleObject(host, 0) == WAIT_TIMEOUT);
    CHECK(!control(copy, 0, 0, 0, &io, 0x500023, 0, 0, &pid, sizeof(pid)));
    CloseHandle(copy);
    CHECK(WaitForSingleObject(host, 3000) == WAIT_OBJECT_0);
    CloseHandle(host);
    test_out("condrv ok\n");
    ExitProcess(0);
}
