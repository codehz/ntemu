// Query the repository through the stock WMI client, not just the SCM status.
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

void mainCRTStartup(void) {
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
    BSTR path = SysAllocString(L"Win32_Process");
    HR(IWbemServices_GetObject(cim, path, 0, NULL, &row, NULL));
    SysFreeString(path);
    CIMTYPE type;
    HR(IWbemClassObject_Get(row, L"ProcessId", 0, NULL, &type, NULL));
    if (type != CIM_UINT32) fail("ProcessId type", E_FAIL);
    IWbemClassObject_Release(row);
    out("wmi repository ok\n");
    number(GetCurrentProcessId());
    out("client\n");
    processes(cim);
    IWbemServices_Release(cim);
    IWbemLocator_Release(locator);
    CoUninitialize();
    ExitProcess(0);
}
