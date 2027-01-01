#include "win.h"
#define API __declspec(dllimport)
#define CHECK(x) do { if (!(x)) test_fail("scm: " #x "\n", __LINE__); } while (0)
typedef struct { DWORD type, state, controls, exit, specific, checkpoint, hint, pid, flags; } Status;
typedef struct { WORD *name, *display; Status status; } Row;
typedef struct { DWORD type, start, error; WORD *image, *group; DWORD tag; WORD *deps, *account, *display; } Config;
API DWORD GetLastError(void);
API HANDLE OpenSCManagerW(WORD*, WORD*, DWORD);
API HANDLE OpenServiceW(HANDLE, WORD*, DWORD);
API BOOL CloseServiceHandle(HANDLE);
API BOOL StartServiceW(HANDLE, DWORD, WORD**);
API BOOL QueryServiceConfigW(HANDLE, Config*, DWORD, DWORD*);
API BOOL QueryServiceStatusEx(HANDLE, DWORD, BYTE*, DWORD, DWORD*);
API BOOL EnumServicesStatusExW(HANDLE, DWORD, DWORD, DWORD, BYTE*, DWORD, DWORD*, DWORD*, DWORD*, WORD*);
API BOOL EnumServicesStatusW(HANDLE, DWORD, DWORD, BYTE*, DWORD, DWORD*, DWORD*, DWORD*);
static ULONG_PTR buffer[2048];
static BOOL inside(WORD* s) {
    return (ULONG_PTR)s >= (ULONG_PTR)buffer && (ULONG_PTR)s < (ULONG_PTR)(buffer + 2048);
}
static DWORD running_pid(HANDLE scm, WORD* name) {
    HANDLE service = OpenServiceW(scm, name, 4);
    Status status;
    DWORD need;
    CHECK(service && QueryServiceStatusEx(service, 0, (BYTE*)&status, sizeof(status), &need));
    CHECK(status.state == 4 && status.pid && !status.exit);
    CHECK(CloseServiceHandle(service));
    return status.pid;
}
void mainCRTStartup(void) {
    HANDLE scm = OpenSCManagerW(0, 0, 5);
    CHECK(scm);
    CHECK(!OpenServiceW(scm, L"ntemu-no-such-service", 4) && GetLastError() == 1060);
    HANDLE service = OpenServiceW(scm, L"sPoOlEr", 5);
    CHECK(service);
    DWORD need = 0;
    Status status;
    CHECK(QueryServiceStatusEx(service, 0, (BYTE*)&status, sizeof(status), &need));
    CHECK((status.type & 0x30) && status.state == 1 && !status.pid);
    Config* config = (Config*)buffer;
    CHECK(!QueryServiceConfigW(service, 0, 0, &need) && GetLastError() == 122);
    CHECK(need > sizeof(Config) && need <= sizeof(buffer));
    CHECK(QueryServiceConfigW(service, config, need, &need));
    CHECK(config->type == status.type && config->start <= 4 && inside(config->image) && *config->image);
    CHECK(inside(config->display) && *config->display);
    CHECK(inside(config->deps));
    for (WORD* p = config->deps; inside(p) && *p; ++p) CHECK(*p != '/');
    CHECK(CloseServiceHandle(service));
    service = OpenServiceW(scm, L"Spooler", 4);
    CHECK(service && !QueryServiceConfigW(service, config, 4096, &need) && GetLastError() == 5);
    CHECK(!StartServiceW(service, 0, 0) && GetLastError() == 5);
    CHECK(CloseServiceHandle(service));
    DWORD count = 0, resume = 0;
    BYTE* bytes = (BYTE*)buffer;
    CHECK(!EnumServicesStatusExW(scm, 0, 0x30, 3, bytes, 0, &need, &count, &resume, 0));
    CHECK(GetLastError() == 234 && need && !count);
    DWORD total = 0;
    for (DWORD page = 0; page < 64; ++page) {
        DWORD previous = resume;
        BOOL done = EnumServicesStatusExW(scm, 0, 0x30, 3, bytes, sizeof(buffer), &need, &count, &resume, 0);
        if (!done && GetLastError() != 234) test_fail("enum status", GetLastError());
        CHECK(done || (resume > previous && need));
        CHECK(count && count <= sizeof(buffer) / (sizeof(Row)));
        Row* rows = (Row*)buffer;
        for (DWORD i = 0; i < count; ++i) {
            CHECK(inside(rows[i].name) && *rows[i].name && inside(rows[i].display));
            CHECK(rows[i].status.type & 0x30);
            // SERVICE_STATUS_PROCESS does not guarantee a PID during transitions.
            DWORD state = rows[i].status.state;
            CHECK(state >= 1 && state <= 7);
            if (state == 1) CHECK(!rows[i].status.pid);
            if (state >= 4) CHECK(rows[i].status.pid != 0);
        }
        total += count;
        if (done) break;
    }
    CHECK(total && !resume);
    HANDLE denied = OpenSCManagerW(0, 0, 1);
    CHECK(denied && !EnumServicesStatusExW(denied, 0, 0x30, 3, bytes, 256, &need, &count, 0, 0));
    CHECK(GetLastError() == 5 && CloseServiceHandle(denied));
    CHECK(EnumServicesStatusW(scm, 0x30, 1, bytes, sizeof(buffer), &need, &count, 0));
    HANDLE dns = OpenServiceW(scm, L"Dnscache", 0x14);
    HANDLE observer = OpenServiceW(scm, L"DNSCACHE", 4);
    CHECK(dns && observer);
    CHECK(QueryServiceStatusEx(observer, 0, (BYTE*)&status, sizeof(status), &need));
    if (status.state == 1) CHECK(StartServiceW(dns, 0, 0));
    for (int i = 0; i < 400; i++) {
        CHECK(QueryServiceStatusEx(observer, 0, (BYTE*)&status, sizeof(status), &need));
        if (status.state != 2) break;
        Sleep(25);
    }
    CHECK((status.type & 0x30) && status.state == 4 && status.pid && !status.exit);
    DWORD pid = status.pid;
    DWORD nsi = running_pid(scm, L"nsi");
    CHECK(nsi != pid);
    CHECK(!StartServiceW(dns, 0, 0) && GetLastError() == 1056);
    CHECK(QueryServiceStatusEx(dns, 0, (BYTE*)&status, sizeof(status), &need) && status.pid == pid);
    CHECK(CloseServiceHandle(observer) && CloseServiceHandle(dns));
    // DNS dependency activation must start the real RPCSS group, not just
    // a mapper substitute. Do not start any of these services in the probe.
    DWORD rpcss = running_pid(scm, L"RpcSs");
    CHECK(running_pid(scm, L"RpcEptMapper") == rpcss);
    DWORD dcom = running_pid(scm, L"DcomLaunch");
    CHECK(dcom != rpcss && dcom != nsi && dcom != pid);
    CHECK(rpcss != nsi && rpcss != pid);
    CHECK(CloseServiceHandle(scm));
    test_out("scm query ok\n");
    ExitProcess(0);
}
