// Exercise stock COM registration and standard marshaling between two MTA processes.
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <objbase.h>

static const CLSID clsid = {0xd730a683, 0xe8ed, 0x4dce, {0xb3, 0x30, 0x84, 0x74, 0x36, 0x25, 0x01, 0x35}};
static HANDLE ready, stop;
static LONG serial;

static void out(const char* text) {
    DWORD n;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), text, lstrlenA(text), &n, NULL);
}
static void fail(const char* text, DWORD code) {
    char hex[] = " 00000000\n";
    for (int i = 8; i; --i, code >>= 4) hex[i] = "0123456789abcdef"[code & 15];
    if (stop) SetEvent(stop);
    out(text);
    out(hex);
    ExitProcess(1);
}
#define CHECK(x) do { if (!(x)) fail(#x, GetLastError()); } while (0)
#define HR(x) do { HRESULT hr = (x); if (FAILED(hr)) fail(#x, hr); } while (0)

static LONG refs = 1;
static ULONG WINAPI retain(IClassFactory* self) { return InterlockedIncrement(&refs); }
static ULONG WINAPI release(IClassFactory* self) { return InterlockedDecrement(&refs); }
static HRESULT WINAPI query(IClassFactory* self, REFIID iid, void** result) {
    *result = NULL;
    if (!IsEqualIID(iid, &IID_IUnknown) && !IsEqualIID(iid, &IID_IClassFactory)) return E_NOINTERFACE;
    *result = self;
    retain(self);
    return S_OK;
}
static LUID desktop_logon(void) {
    HANDLE token;
    DWORD session, size;
    TOKEN_STATISTICS stats;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token));
    CHECK(GetTokenInformation(token, TokenSessionId, &session, sizeof(session), &size) && session == 1);
    CHECK(GetTokenInformation(token, TokenStatistics, &stats, sizeof(stats), &size));
    CloseHandle(token);
    return stats.AuthenticationId;
}

static HRESULT WINAPI create(IClassFactory* self, IUnknown* outer, REFIID iid, void** result) {
    *result = NULL;
    if (outer) return CLASS_E_NOAGGREGATION;
    IStream* stream;
    HRESULT hr = CreateStreamOnHGlobal(NULL, TRUE, &stream);
    if (FAILED(hr)) return hr;
    LUID logon = desktop_logon();
    DWORD data[] = {GetCurrentProcessId(), InterlockedIncrement(&serial), logon.LowPart, logon.HighPart};
    LARGE_INTEGER zero = {0};
    hr = IStream_Write(stream, data, sizeof(data), NULL);
    if (SUCCEEDED(hr)) hr = IStream_Seek(stream, zero, STREAM_SEEK_SET, NULL);
    if (SUCCEEDED(hr)) hr = IStream_QueryInterface(stream, iid, result);
    IStream_Release(stream);
    return hr;
}
static HRESULT WINAPI lock(IClassFactory* self, BOOL acquire) {
    if (acquire) retain(self); else release(self);
    return S_OK;
}
static IClassFactoryVtbl methods = {query, retain, release, create, lock};
static IClassFactory factory = {&methods};

static void serve(void) {
    DWORD cookie;
    HR(CoRegisterClassObject(&clsid, (IUnknown*)&factory, CLSCTX_LOCAL_SERVER,
                             REGCLS_MULTIPLEUSE | REGCLS_SUSPENDED, &cookie));
    HR(CoResumeClassObjects());
    CHECK(SetEvent(ready));
    CHECK(WaitForSingleObject(stop, 10000) == WAIT_OBJECT_0);
    HR(CoRevokeClassObject(cookie));
}

static DWORD activate(DWORD sequence) {
    IStream* stream;
    HR(CoCreateInstance(&clsid, NULL, CLSCTX_LOCAL_SERVER, &IID_IStream, (void**)&stream));
    DWORD data[4], read;
    HR(IStream_Read(stream, data, sizeof(data), &read));
    CHECK(read == sizeof(data) && data[0] && data[0] != GetCurrentProcessId() && data[1] == sequence);
    LUID logon = desktop_logon();
    CHECK(data[2] == logon.LowPart && data[3] == (DWORD)logon.HighPart);
    IStream_Release(stream);
    return data[0];
}

static void cold(void) {
    static const WCHAR key[] = L"Software\\Classes\\CLSID\\{D730A683-E8ED-4DCE-B330-847436250135}";
    WCHAR command[MAX_PATH + 3] = L"\"";
    DWORD n = GetModuleFileNameW(NULL, command + 1, MAX_PATH);
    CHECK(n && n < MAX_PATH);
    command[n + 1] = '"';
    command[n + 2] = 0;
    HKEY cls, server;
    CHECK(!RegCreateKeyW(HKEY_LOCAL_MACHINE, key, &cls));
    CHECK(!RegCreateKeyW(cls, L"LocalServer32", &server));
    CHECK(!RegSetValueExW(server, NULL, 0, REG_SZ, (BYTE*)command, (n + 3) * sizeof(WCHAR)));
    RegCloseKey(server);
    RegCloseKey(cls);
    DWORD pid = activate(1);
    CHECK(WaitForSingleObject(ready, 5000) == WAIT_OBJECT_0);
    CHECK(activate(2) == pid);
    HANDLE process = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    CHECK(process);
    DWORD session;
    CHECK(ProcessIdToSessionId(pid, &session) && session == 1);
    CHECK(SetEvent(stop));
    CHECK(WaitForSingleObject(process, 5000) == WAIT_OBJECT_0);
    DWORD code;
    CHECK(GetExitCodeProcess(process, &code) && !code);
    CloseHandle(process);
    CHECK(!RegDeleteTreeW(HKEY_LOCAL_MACHINE, key));
}

static void client(void) {
    WCHAR path[MAX_PATH], command[] = L"com_local.exe -Embedding";
    DWORD n = GetModuleFileNameW(NULL, path, MAX_PATH);
    CHECK(n && n < MAX_PATH);
    static STARTUPINFOW startup = {sizeof(startup)};
    PROCESS_INFORMATION child;
    CHECK(CreateProcessW(path, command, NULL, NULL, FALSE, 0, NULL, NULL, &startup, &child));
    CloseHandle(child.hThread);
    HANDLE wait[] = {ready, child.hProcess};
    CHECK(WaitForMultipleObjects(2, wait, FALSE, 8000) == WAIT_OBJECT_0);
    CHECK(activate(1) == child.dwProcessId);
    CHECK(activate(2) == child.dwProcessId);
    CHECK(SetEvent(stop));
    CHECK(WaitForSingleObject(child.hProcess, 5000) == WAIT_OBJECT_0);
    DWORD code;
    CHECK(GetExitCodeProcess(child.hProcess, &code) && !code);
    CloseHandle(child.hProcess);
}

static void revoked(void) {
    IClassFactory* stale;
    HRESULT hr = CoGetClassObject(&clsid, CLSCTX_LOCAL_SERVER, NULL, &IID_IClassFactory, (void**)&stale);
    if (hr != REGDB_E_CLASSNOTREG) fail("revoked class", hr);
}

void mainCRTStartup(void) {
    HR(CoInitializeEx(NULL, COINIT_MULTITHREADED));
    ready = CreateEventW(NULL, TRUE, FALSE, L"ntemu.com.ready");
    stop = CreateEventW(NULL, TRUE, FALSE, L"ntemu.com.stop");
    CHECK(ready && stop);
    const WCHAR* args = GetCommandLineW();
    DWORD length = lstrlenW(args);
    if (length >= 11 && !lstrcmpiW(args + length - 11, L" -Embedding")) serve();
    else {
        if (length >= 7 && !lstrcmpiW(args + length - 7, L" --cold")) cold();
        else client();
        revoked();
        out("com local ok\n");
    }
    CloseHandle(ready);
    CloseHandle(stop);
    CoUninitialize();
    ExitProcess(0);
}
