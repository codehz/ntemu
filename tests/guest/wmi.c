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

void mainCRTStartup(void) {
    HR(CoInitializeEx(NULL, COINIT_MULTITHREADED));
    HR(CoInitializeSecurity(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_DEFAULT,
                            RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE, NULL));
    IWbemLocator* locator;
    HR(CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER,
                        &IID_IWbemLocator, (void**)&locator));
    IWbemServices* root = connect_namespace(locator, L"ROOT");
    IEnumWbemClassObject* rows;
    BSTR language = SysAllocString(L"WQL");
    BSTR query = SysAllocString(L"SELECT Name FROM __Namespace WHERE Name='CIMV2'");
    HR(IWbemServices_ExecQuery(root, language, query, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
                               NULL, &rows));
    SysFreeString(query);
    SysFreeString(language);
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
    IWbemServices_Release(cim);
    IWbemLocator_Release(locator);
    CoUninitialize();
    out("wmi repository ok\n");
    ExitProcess(0);
}
