#include "classes.h"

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

typedef struct {
    IClassFactory iface;
    LONG refs, serial;
} Factory;

static ULONG WINAPI retain(IClassFactory* self) { return InterlockedIncrement(&((Factory*)self)->refs); }
static ULONG WINAPI release(IClassFactory* self) { return InterlockedDecrement(&((Factory*)self)->refs); }
static HRESULT WINAPI query(IClassFactory* self, REFIID iid, void** result) {
    *result = NULL;
    if (!IsEqualIID(iid, &IID_IUnknown) && !IsEqualIID(iid, &IID_IClassFactory)) return E_NOINTERFACE;
    *result = self;
    retain(self);
    return S_OK;
}
static HRESULT WINAPI lock(IClassFactory* self, BOOL acquire) {
    if (acquire) retain(self); else release(self);
    return S_OK;
}
static HRESULT WINAPI create(IClassFactory*, IUnknown*, REFIID, void**);
static IClassFactoryVtbl methods = {query, retain, release, create, lock};
static Factory factories[] = {{{&methods}, 1, 0}, {{&methods}, 1, 0}};

static HRESULT WINAPI create(IClassFactory* self, IUnknown* outer, REFIID iid, void** result) {
    *result = NULL;
    if (outer) return CLASS_E_NOAGGREGATION;
    IStream* stream;
    HRESULT hr = CreateStreamOnHGlobal(NULL, TRUE, &stream);
    if (FAILED(hr)) return hr;
    Factory* factory = (Factory*)self;
    DWORD data[] = {GetCurrentProcessId(), (DWORD)(factory - factories), InterlockedIncrement(&factory->serial)};
    LARGE_INTEGER zero = {0};
    hr = IStream_Write(stream, data, sizeof(data), NULL);
    if (SUCCEEDED(hr)) hr = IStream_Seek(stream, zero, STREAM_SEEK_SET, NULL);
    if (SUCCEEDED(hr)) hr = IStream_QueryInterface(stream, iid, result);
    IStream_Release(stream);
    return hr;
}

static void serve(WCHAR** argv, BOOL com) {
    // Each concurrent dispatcher invocation owns its own handler context.
    HANDLE event = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!event) return;
    SERVICE_STATUS_HANDLE handle = RegisterServiceCtrlHandlerExW(argv[0], control, event);
    if (!handle) {
        CloseHandle(event);
        return;
    }
    SERVICE_STATUS status = {SERVICE_WIN32_SHARE_PROCESS, SERVICE_RUNNING, SERVICE_ACCEPT_STOP, 0, 0, 0, 0};
    DWORD cookie = 0;
    HRESULT init = S_FALSE, registration = S_OK;
    if (com) {
        int index = !lstrcmpiW(argv[0], L"NtemuSharedB");
        init = CoInitializeEx(NULL, COINIT_MULTITHREADED);
        registration = FAILED(init) ? init : CoRegisterClassObject(&shared_classes[index],
            (IUnknown*)&factories[index].iface, CLSCTX_LOCAL_SERVER, REGCLS_MULTIPLEUSE, &cookie);
    }
    if (FAILED(registration)) {
        status.dwWin32ExitCode = registration;
    } else if (SetServiceStatus(handle, &status)) {
        DWORD result = WaitForSingleObject(event, 30000);
        status.dwWin32ExitCode = result == WAIT_OBJECT_0 ? record_stop(argv[0]) : ERROR_TIMEOUT;
    } else {
        status.dwWin32ExitCode = GetLastError();
    }
    if (com && SUCCEEDED(init)) {
        if (SUCCEEDED(registration)) {
            HRESULT hr = CoRevokeClassObject(cookie);
            if (FAILED(hr)) status.dwWin32ExitCode = hr;
        }
        CoUninitialize();
    }
    CloseHandle(event);
    status.dwCurrentState = SERVICE_STOPPED;
    status.dwControlsAccepted = 0;
    SetServiceStatus(handle, &status);
}

__declspec(dllexport) void WINAPI ServiceMain(DWORD argc, WCHAR** argv) { serve(argv, FALSE); }
__declspec(dllexport) void WINAPI ComServiceMain(DWORD argc, WCHAR** argv) { serve(argv, TRUE); }
