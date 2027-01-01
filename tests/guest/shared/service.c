#include <windows.h>
#include <winsvc.h>

static DWORD WINAPI control(DWORD code, DWORD type, void* data, void* event) {
    if (code == SERVICE_CONTROL_INTERROGATE) return ERROR_SUCCESS;
    if (code != SERVICE_CONTROL_STOP) return ERROR_CALL_NOT_IMPLEMENTED;
    return SetEvent(event) ? ERROR_SUCCESS : GetLastError();
}

// Only a real STOP delivered to this ServiceMain can produce its PID receipt.
static DWORD record_stop(const WCHAR* name) {
    const WCHAR* path;
    if (!lstrcmpiW(name, L"NtemuSharedA")) path = L"C:\\A.stop";
    else if (!lstrcmpiW(name, L"NtemuSharedB")) path = L"C:\\B.stop";
    else return ERROR_INVALID_NAME;
    HANDLE file = CreateFileW(path, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (file == INVALID_HANDLE_VALUE) return GetLastError();
    DWORD pid = GetCurrentProcessId(), written;
    BOOL ok = WriteFile(file, &pid, sizeof(pid), &written, NULL);
    CloseHandle(file);
    return ok && written == sizeof(pid) ? ERROR_SUCCESS : ERROR_WRITE_FAULT;
}

__declspec(dllexport) void WINAPI ServiceMain(DWORD argc, WCHAR** argv) {
    // Each concurrent dispatcher invocation owns its own handler context.
    HANDLE event = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!event) return;
    SERVICE_STATUS_HANDLE handle = RegisterServiceCtrlHandlerExW(argv[0], control, event);
    if (!handle) {
        CloseHandle(event);
        return;
    }
    SERVICE_STATUS status = {SERVICE_WIN32_SHARE_PROCESS, SERVICE_RUNNING, SERVICE_ACCEPT_STOP, 0, 0, 0, 0};
    if (SetServiceStatus(handle, &status)) {
        DWORD result = WaitForSingleObject(event, 30000);
        status.dwWin32ExitCode = result == WAIT_OBJECT_0 ? record_stop(argv[0]) : ERROR_TIMEOUT;
    } else {
        status.dwWin32ExitCode = GetLastError();
    }
    CloseHandle(event);
    status.dwCurrentState = SERVICE_STOPPED;
    status.dwControlsAccepted = 0;
    SetServiceStatus(handle, &status);
}
