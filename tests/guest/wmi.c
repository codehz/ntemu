// Exercise repository queries and the native CIMWin32 provider via COM.
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <wbemcli.h>

static void out(const char* text) {
    DWORD n;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), text, lstrlenA(text), &n, NULL);
}

static void fail(const char* step, HRESULT hr) {
    char hex[] = " 00000000\n";
    for (int i = 8; i; --i, hr >>= 4) hex[i] = "0123456789abcdef"[hr & 15];
    out(step);
    out(hex);
    ExitProcess(1);
}
#define HR(x) do { HRESULT hr = (x); if (FAILED(hr)) fail(#x, hr); } while (0)

static IWbemServices* connect_namespace(IWbemLocator* locator, const WCHAR* name) {
    IWbemServices* svc;
    BSTR path = SysAllocString(name);
    HR(IWbemLocator_ConnectServer(locator, path, NULL, NULL, NULL, 0, NULL, NULL, &svc));
    SysFreeString(path);
    HR(CoSetProxyBlanket((IUnknown*)svc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, NULL,
                         RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE));
    return svc;
}

static IEnumWbemClassObject* select_rows(IWbemServices* svc, const WCHAR* statement) {
    IEnumWbemClassObject* rows;
    BSTR language = SysAllocString(L"WQL");
    BSTR query = SysAllocString(statement);
    HR(IWbemServices_ExecQuery(svc, language, query, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
                               NULL, &rows));
    SysFreeString(query);
    SysFreeString(language);
    return rows;
}

static void number(DWORD value) {
    char text[12] = {0};
    int pos = 10;
    text[pos] = '\t';
    do {
        text[--pos] = '0' + value % 10;
        value /= 10;
    } while (value);
    out(text + pos);
}

static DWORD uint_property(IWbemClassObject* row, const WCHAR* property) {
    VARIANT v;
    CIMTYPE type;
    VariantInit(&v);
    HR(IWbemClassObject_Get(row, property, 0, &v, &type, NULL));
    if (type != CIM_UINT32 || V_VT(&v) != VT_I4) fail("expected CIM_UINT32", E_FAIL);
    return V_I4(&v);
}

static void processes(IWbemServices* cim) {
    IEnumWbemClassObject* rows = select_rows(cim, L"SELECT ProcessId,ParentProcessId,SessionId,Name FROM Win32_Process");
    for (;;) {
        IWbemClassObject* row;
        ULONG count;
        HRESULT result = IEnumWbemClassObject_Next(rows, 10000, 1, &row, &count);
        if (result == WBEM_S_FALSE && !count) break;
        if (result != S_OK || count != 1) fail("Win32_Process Next", result);
        VARIANT name;
        VariantInit(&name);
        HR(IWbemClassObject_Get(row, L"Name", 0, &name, NULL, NULL));
        char image[4 * MAX_PATH];
        if (V_VT(&name) != VT_BSTR || !WideCharToMultiByte(CP_UTF8, 0, V_BSTR(&name), -1,
                                                           image, sizeof(image), NULL, NULL))
            fail("process name", E_FAIL);
        number(uint_property(row, L"ProcessId"));
        number(uint_property(row, L"ParentProcessId"));
        number(uint_property(row, L"SessionId"));
        out(image);
        out("\n");
        VariantClear(&name);
        IWbemClassObject_Release(row);
    }
    IEnumWbemClassObject_Release(rows);
}

static IWbemClassObject* invoke(IWbemServices* cim, IWbemClassObject* cls, const WCHAR* path,
                                const WCHAR* method, const WCHAR* property, VARIANT* value, const char* step) {
    IWbemClassObject *input = NULL, *result = NULL;
    if (property) {
        IWbemClassObject* signature;
        HR(IWbemClassObject_GetMethod(cls, method, 0, &signature, NULL));
        HR(IWbemClassObject_SpawnInstance(signature, 0, &input));
        IWbemClassObject_Release(signature);
        HR(IWbemClassObject_Put(input, property, 0, value, 0));
    }
    BSTR object = SysAllocString(path), name = SysAllocString(method);
    HRESULT hr = IWbemServices_ExecMethod(cim, object, name, 0, NULL, input, &result, NULL);
    SysFreeString(name);
    SysFreeString(object);
    if (input) IWbemClassObject_Release(input);
    if (FAILED(hr)) fail(step, hr);
    DWORD status = uint_property(result, L"ReturnValue");
    if (status) fail(step, status);
    return result;
}

static void check_owner(IWbemClassObject* result, const WCHAR* property, const WCHAR* expected) {
    VARIANT v;
    VariantInit(&v);
    HR(IWbemClassObject_Get(result, property, 0, &v, NULL, NULL));
    if (V_VT(&v) != VT_BSTR || !V_BSTR(&v) || lstrcmpiW(V_BSTR(&v), expected)) fail("owner mismatch", E_FAIL);
    char text[1024];
    if (!WideCharToMultiByte(CP_UTF8, 0, V_BSTR(&v), -1, text, sizeof(text), NULL, NULL)) fail("owner", E_FAIL);
    out(text);
    VariantClear(&v);
}

static void methods(IWbemServices* cim, IWbemClassObject* cls) {
    WCHAR command[MAX_PATH + 32];
    command[0] = '"';
    DWORD n = GetModuleFileNameW(NULL, command + 1, MAX_PATH);
    if (!n || n >= MAX_PATH) fail("module path", GetLastError());
    lstrcatW(command, L"\" --wmi-child");
    VARIANT value;
    VariantInit(&value);
    V_VT(&value) = VT_BSTR;
    V_BSTR(&value) = SysAllocString(command);
    IWbemClassObject* result = invoke(cim, cls, L"Win32_Process", L"Create", L"CommandLine", &value, "Create");
    VariantClear(&value);
    DWORD pid = uint_property(result, L"ProcessId");
    IWbemClassObject_Release(result);
    if (!pid || pid == GetCurrentProcessId()) fail("Create PID", E_FAIL);
    number(pid);
    out("created\n");
    HANDLE child = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    DWORD session;
    if (!child || !ProcessIdToSessionId(pid, &session) || session != WTSGetActiveConsoleSessionId())
        fail("child session", GetLastError());

    WCHAR path[64], digits[12];
    lstrcpyW(path, L"Win32_Process.Handle=\"");
    digits[11] = 0;
    int pos = 10;
    digits[pos] = '"';
    for (DWORD p = pid; p; p /= 10) digits[--pos] = '0' + p % 10;
    lstrcatW(path, digits + pos);
    result = invoke(cim, cls, path, L"GetOwner", NULL, NULL, "GetOwner");
    WCHAR user[257], domain[MAX_COMPUTERNAME_LENGTH + 1];
    DWORD size = ARRAYSIZE(user);
    if (!GetUserNameW(user, &size)) fail("GetUserName", GetLastError());
    size = ARRAYSIZE(domain);
    if (!GetComputerNameW(domain, &size)) fail("GetComputerName", GetLastError());
    check_owner(result, L"Domain", domain);
    out("\\");
    check_owner(result, L"User", user);
    out("\towner\n");
    IWbemClassObject_Release(result);
    processes(cim);

    V_VT(&value) = VT_I4;
    V_I4(&value) = 73;
    result = invoke(cim, cls, path, L"Terminate", L"Reason", &value, "Terminate");
    IWbemClassObject_Release(result);
    DWORD code;
    if (WaitForSingleObject(child, 5000) != WAIT_OBJECT_0 || !GetExitCodeProcess(child, &code) || code != 73)
        fail("Terminate exit", E_FAIL);
    CloseHandle(child);
    number(code);
    out("terminated\n");
}

static void service_rows(IWbemServices* cim, BOOL enumerate) {
    IEnumWbemClassObject* rows = select_rows(cim, enumerate ?
        L"SELECT Name,State,ProcessId,Started FROM Win32_Service" :
        L"SELECT Name,State,ProcessId,Started FROM Win32_Service WHERE Name='NtemuRestart'");
    for (;;) {
        IWbemClassObject* row;
        ULONG count;
        HRESULT hr = IEnumWbemClassObject_Next(rows, 10000, 1, &row, &count);
        if (hr == WBEM_S_FALSE && !count) break;
        if (hr != S_OK || count != 1) fail("Win32_Service Next", hr);
        VARIANT name, state, started;
        VariantInit(&name);
        VariantInit(&state);
        VariantInit(&started);
        HR(IWbemClassObject_Get(row, L"Name", 0, &name, NULL, NULL));
        HR(IWbemClassObject_Get(row, L"State", 0, &state, NULL, NULL));
        HR(IWbemClassObject_Get(row, L"Started", 0, &started, NULL, NULL));
        if (V_VT(&name) != VT_BSTR || V_VT(&state) != VT_BSTR || V_VT(&started) != VT_BOOL)
            fail("service properties", E_FAIL);
        char text[1024];
        if (!WideCharToMultiByte(CP_UTF8, 0, V_BSTR(&name), -1, text, sizeof(text), NULL, NULL))
            fail("service name", GetLastError());
        out(text);
        out("\t");
        number(uint_property(row, L"ProcessId"));
        number(V_BOOL(&started) == VARIANT_TRUE);
        if (!WideCharToMultiByte(CP_UTF8, 0, V_BSTR(&state), -1, text, sizeof(text), NULL, NULL))
            fail("service state", GetLastError());
        out(text);
        out("\n");
        VariantClear(&name);
        VariantClear(&state);
        IWbemClassObject_Release(row);
    }
    IEnumWbemClassObject_Release(rows);
}

static DWORD service_status(SC_HANDLE service, DWORD state) {
    typedef BOOL (WINAPI *WaitState)(SC_HANDLE, DWORD, DWORD, HANDLE);
    WaitState wait = (WaitState)GetProcAddress(GetModuleHandleW(L"sechost.dll"), "WaitServiceState");
    if (!wait || !wait(service, 1u << (state - 1), 5000, NULL)) fail("WaitServiceState", GetLastError());
    SERVICE_STATUS_PROCESS status;
    DWORD size;
    if (!QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, (BYTE*)&status, sizeof(status), &size))
        fail("QueryServiceStatusEx", GetLastError());
    if (status.dwCurrentState != state || status.dwWin32ExitCode ||
        !!status.dwProcessId != (state == SERVICE_RUNNING)) fail("SCM state", status.dwCurrentState);
    return status.dwProcessId;
}

static void services(IWbemServices* cim) {
    static const WCHAR path[] = L"Win32_Service.Name=\"NtemuRestart\"";
    WCHAR command[MAX_PATH + 32];
    command[0] = '"';
    DWORD n = GetModuleFileNameW(NULL, command + 1, MAX_PATH);
    if (!n || n >= MAX_PATH) fail("module path", GetLastError());
    while (n && command[n] != '\\') --n;
    if (!n) fail("service directory", E_FAIL);
    lstrcpyW(command + n + 1, L"scm_restart.exe\"");
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE);
    if (!scm) fail("OpenSCManager", GetLastError());
    // Never operate on a pre-existing service. The observer cannot start or stop it.
    SC_HANDLE service = CreateServiceW(scm, L"NtemuRestart", NULL, SERVICE_QUERY_STATUS | SERVICE_CHANGE_CONFIG | DELETE,
        SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, command,
        NULL, NULL, NULL, L"NT AUTHORITY\\LocalService", NULL);
    if (!service) fail("CreateService", GetLastError());
    SERVICE_SID_INFO sid = {1 /* SERVICE_SID_TYPE_UNRESTRICTED */};
    if (!ChangeServiceConfig2W(service, SERVICE_CONFIG_SERVICE_SID_INFO, &sid))
        fail("service SID", GetLastError());
    service_rows(cim, TRUE);

    IWbemClassObject* result = invoke(cim, NULL, path, L"StartService", NULL, NULL, "StartService");
    IWbemClassObject_Release(result);
    DWORD pid = service_status(service, SERVICE_RUNNING), session;
    HANDLE worker = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!worker || !ProcessIdToSessionId(pid, &session) || session) fail("service session", GetLastError());
    number(pid);
    out("started\n");
    service_rows(cim, FALSE);

    result = invoke(cim, NULL, path, L"StopService", NULL, NULL, "StopService");
    IWbemClassObject_Release(result);
    service_status(service, SERVICE_STOPPED);
    DWORD code;
    if (WaitForSingleObject(worker, 5000) != WAIT_OBJECT_0 || !GetExitCodeProcess(worker, &code) || code)
        fail("service exit", E_FAIL);
    CloseHandle(worker);
    service_rows(cim, FALSE);
    if (!DeleteService(service)) fail("DeleteService", GetLastError());
    CloseServiceHandle(service);
    CloseServiceHandle(scm);
}

void mainCRTStartup(void) {
    const WCHAR* args = GetCommandLineW();
    int len = lstrlenW(args);
    if (len >= 12 && !lstrcmpW(args + len - 12, L" --wmi-child")) {
        Sleep(20000);
        ExitProcess(2);
    }
    HR(CoInitializeEx(NULL, COINIT_MULTITHREADED));
    HR(CoInitializeSecurity(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_DEFAULT,
                            RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE, NULL));
    IWbemLocator* locator;
    HR(CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER,
                        &IID_IWbemLocator, (void**)&locator));
    IWbemServices* root = connect_namespace(locator, L"ROOT");
    IEnumWbemClassObject* rows = select_rows(root, L"SELECT Name FROM __Namespace WHERE Name='CIMV2'");
    IWbemClassObject* row;
    ULONG count;
    HR(IEnumWbemClassObject_Next(rows, 5000, 1, &row, &count));
    if (count != 1) fail("missing CIMV2", WBEM_E_NOT_FOUND);
    VARIANT name;
    VariantInit(&name);
    HR(IWbemClassObject_Get(row, L"Name", 0, &name, NULL, NULL));
    if (V_VT(&name) != VT_BSTR || lstrcmpiW(V_BSTR(&name), L"CIMV2")) fail("Name", E_FAIL);
    VariantClear(&name);
    IWbemClassObject_Release(row);
    IEnumWbemClassObject_Release(rows);
    IWbemServices_Release(root);

    IWbemServices* cim = connect_namespace(locator, L"ROOT\\CIMV2");
    if (len >= 11 && !lstrcmpW(args + len - 11, L" --services")) {
        services(cim);
    } else {
        BSTR path = SysAllocString(L"Win32_Process");
        HR(IWbemServices_GetObject(cim, path, 0, NULL, &row, NULL));
        SysFreeString(path);
        CIMTYPE type;
        HR(IWbemClassObject_Get(row, L"ProcessId", 0, NULL, &type, NULL));
        if (type != CIM_UINT32) fail("ProcessId type", E_FAIL);
        out("wmi repository ok\n");
        number(GetCurrentProcessId());
        out("client\n");
        methods(cim, row);
        IWbemClassObject_Release(row);
    }
    IWbemServices_Release(cim);
    IWbemLocator_Release(locator);
    CoUninitialize();
    ExitProcess(0);
}
