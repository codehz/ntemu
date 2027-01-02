// Exercise the native Session 0 SCM. The client never enables a privilege,
// edits Services directly or calls NtLoadDriver itself.
#include <windows.h>
#include "driver/protocol.h"

#define SERVICE_NAME L"NtemuScmDriver"
#define DEVICE_PATH L"\\\\.\\" DOS_ALIAS

static void output(const char* text) {
    DWORD written;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), text, lstrlenA(text), &written, NULL);
}

static void fail(const char* expression, DWORD error) {
    char digits[12];
    char* p = digits + sizeof(digits);
    *--p = 0;
    do {
        *--p = '0' + error % 10;
        error /= 10;
    } while (error);
    output(expression);
    output(": ");
    output(p);
    output("\n");
    ExitProcess(1);
}
#define CHECK(expr) do { if (!(expr)) fail(#expr, GetLastError()); } while (0)

static void state(SC_HANDLE service, DWORD expected) {
    SERVICE_STATUS_PROCESS status;
    DWORD needed;
    CHECK(QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, (BYTE*)&status, sizeof(status), &needed));
    CHECK(status.dwServiceType == SERVICE_KERNEL_DRIVER && !status.dwProcessId);
    if (status.dwCurrentState != expected) fail("unexpected driver state", status.dwCurrentState);
}

static HANDLE open_device(void) {
    return CreateFileW(DEVICE_PATH, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                       NULL, OPEN_EXISTING, 0, NULL);
}

static void exercise(SC_HANDLE service, SC_HANDLE observer, DWORD value) {
    CHECK(StartServiceW(service, 0, NULL));
    state(observer, SERVICE_RUNNING);
    CHECK(!StartServiceW(service, 0, NULL) && GetLastError() == ERROR_SERVICE_ALREADY_RUNNING);
    HANDLE file = open_device();
    CHECK(file != INVALID_HANDLE_VALUE);
    WCHAR path[128];
    DWORD size, result;
    CHECK(DeviceIoControl(file, IOCTL_REGISTRY_PATH, NULL, 0, path, sizeof(path) - sizeof(WCHAR), &size, NULL));
    path[size / sizeof(WCHAR)] = 0;
    CHECK(!lstrcmpiW(path, L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\" SERVICE_NAME));
    CHECK(WriteFile(file, &value, sizeof(value), &size, NULL) && size == sizeof(value));
    SERVICE_STATUS status;
    CHECK(!ControlService(service, SERVICE_CONTROL_STOP, &status) && GetLastError() == ERROR_INVALID_SERVICE_CONTROL);
    state(observer, SERVICE_RUNNING);
    CHECK(ReadFile(file, &result, sizeof(result), &size, NULL) && size == sizeof(result) && result == value);
    CHECK(CloseHandle(file));
    CHECK(ControlService(service, SERVICE_CONTROL_STOP, &status));
    state(observer, SERVICE_STOPPED);
    CHECK(open_device() == INVALID_HANDLE_VALUE);
}

void mainCRTStartup(void) {
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE);
    CHECK(scm);
    SC_HANDLE service = CreateServiceW(scm, SERVICE_NAME, NULL,
        SERVICE_START | SERVICE_STOP | SERVICE_CHANGE_CONFIG | SERVICE_QUERY_STATUS | DELETE,
        SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
        L"C:\\Windows\\System32\\drivers\\driver_peer.sys", NULL, NULL, NULL, NULL, NULL);
    CHECK(service);
    SC_HANDLE observer = OpenServiceW(scm, SERVICE_NAME, SERVICE_QUERY_STATUS);
    CHECK(observer);
    state(observer, SERVICE_STOPPED);
    CHECK(!StartServiceW(observer, 0, NULL) && GetLastError() == ERROR_ACCESS_DENIED);
    // Correct the missing image through SCM and retry on the same service.
    CHECK(!StartServiceW(service, 0, NULL) && GetLastError() == ERROR_FILE_NOT_FOUND);
    state(observer, SERVICE_STOPPED);
    CHECK(open_device() == INVALID_HANDLE_VALUE);
    WCHAR image[600];
    DWORD length = GetModuleFileNameW(NULL, image, ARRAYSIZE(image));
    CHECK(length && length < ARRAYSIZE(image));
    while (length && image[length - 1] != L'\\') --length;
    CHECK(length && length + ARRAYSIZE(L"driver_files.sys") <= ARRAYSIZE(image));
    lstrcpyW(image + length, L"driver_files.sys");
    CHECK(ChangeServiceConfigW(service, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE,
                               image,
                               NULL, NULL, NULL, NULL, NULL, NULL));
    exercise(service, observer, 0x12345678);
    exercise(service, observer, 0x87654321);
    CHECK(DeleteService(service));
    CHECK(CloseServiceHandle(observer) && CloseServiceHandle(service) && CloseServiceHandle(scm));
    output("driver scm ok\n");
    ExitProcess(0);
}
