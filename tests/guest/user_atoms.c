#include "win.h"

#define API __declspec(dllimport)
#define CHECK(x) do { if (!(x)) test_fail("user_atoms: " #x "\n", 1); } while (0)
#define BYTES(s) (sizeof(s) - sizeof(WORD))
#define NOT_FOUND 0xc0000034u

API char* GetCommandLineA(void);
API DWORD GetCurrentProcessId(void);
API BOOL ProcessIdToSessionId(DWORD, DWORD*);
API unsigned RegisterWindowMessageW(const WORD*);
API DWORD NtAddAtom(const WORD*, DWORD, WORD*);
API DWORD NtFindAtom(const WORD*, DWORD, WORD*);
API DWORD NtQueryInformationAtom(WORD, DWORD, void*, DWORD, DWORD*);
API DWORD NtDeleteAtom(WORD);

static const WORD original[] = L"Ntemu.Atoms.Native";
static const WORD folded[] = L"ntemu.atoms.native";
static const WORD message[] = L"Ntemu.Atoms.Message";
static const WORD other[] = L"Ntemu.Atoms.Other";

static void query(WORD atom, WORD refs) {
    struct { WORD usage, flags, bytes, name[64]; } info;
    DWORD size;
    CHECK(!NtQueryInformationAtom(atom, 0, &info, sizeof(info), &size));
    CHECK(info.usage == refs && info.bytes == BYTES(original));
    for (unsigned i = 0; i < BYTES(original) / sizeof(WORD); ++i)
        CHECK(info.name[i] == original[i]);
}

static void child(void) {
    WORD atom;
    CHECK(!NtFindAtom(folded, BYTES(folded), &atom));
    query(atom, 1);
    // Reverse registration order so independent allocators cannot pass by coincidence.
    unsigned b = RegisterWindowMessageW(L"NTEMU.ATOMS.OTHER");
    unsigned a = RegisterWindowMessageW(L"ntemu.atoms.message");
    CHECK(a >= 0xc000 && a <= 0xffff && b >= 0xc000 && b <= 0xffff);
    ExitProcess((b << 16) | a);
}

static void cross_process(void) {
    unsigned a = RegisterWindowMessageW(message);
    unsigned b = RegisterWindowMessageW(other);
    CHECK(a >= 0xc000 && a <= 0xffff && b >= 0xc000 && b <= 0xffff && a != b);
    CHECK(RegisterWindowMessageW(L"NTEMU.ATOMS.MESSAGE") == a);

    char path[600], cmd[] = "#atoms";
    DWORD len = GetModuleFileNameA(0, path, sizeof(path));
    CHECK(len && len < sizeof(path));
    struct STARTUPINFOA si;
    struct PROCESS_INFORMATION pi;
    test_zero(&si, sizeof(si));
    si.cb = sizeof(si);
    CHECK(CreateProcessA(path, cmd, 0, 0, 0, 0, 0, 0, &si, &pi));
    CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0);
    DWORD code;
    CHECK(GetExitCodeProcess(pi.hProcess, &code));
    CHECK(CloseHandle(pi.hThread) && CloseHandle(pi.hProcess));
    CHECK(code == ((b << 16) | a));
}

// Optional service_pe-style fixture: stage this executable at C:\user_atoms.exe
// in a disposable root and pass --service to the console instance.
typedef struct { WORD* name; void (__stdcall *main)(DWORD, WORD**); } Entry;
typedef struct { DWORD type, state, controls, exit, specific, checkpoint, hint; } Status;
typedef DWORD (__stdcall *Handler)(DWORD, DWORD, void*, void*);
API BOOL StartServiceCtrlDispatcherW(Entry*);
API HANDLE RegisterServiceCtrlHandlerExW(WORD*, Handler, void*);
API BOOL SetServiceStatus(HANDLE, Status*);
API HANDLE OpenSCManagerW(WORD*, WORD*, DWORD);
API HANDLE CreateServiceW(HANDLE, WORD*, WORD*, DWORD, DWORD, DWORD, DWORD, WORD*, WORD*, DWORD*, WORD*, WORD*, WORD*);
API BOOL StartServiceW(HANDLE, DWORD, WORD**);
API BOOL QueryServiceStatusEx(HANDLE, DWORD, BYTE*, DWORD, DWORD*);
API BOOL DeleteService(HANDLE);
API BOOL CloseServiceHandle(HANDLE);
static WORD service[] = L"NtemuAtomTest";

static DWORD __stdcall control(DWORD code, DWORD type, void* data, void* context) {
    (void)type; (void)data; (void)context;
    return code == 4 ? 0 : 120;
}

static void __stdcall service_main(DWORD argc, WORD** argv) {
    (void)argc; (void)argv;
    HANDLE h = RegisterServiceCtrlHandlerExW(service, control, 0);
    WORD atom;
    // Signal RUNNING only after proving the live console atom is absent here.
    BOOL isolated = NtFindAtom(folded, BYTES(folded), &atom) == NOT_FOUND &&
                    !NtAddAtom(folded, BYTES(folded), &atom) && !NtDeleteAtom(atom);
    Status status = {0x10, 4, 0, 0, 0, 0, 0};
    CHECK(h && SetServiceStatus(h, &status));
    status.state = 1;
    status.exit = isolated ? 0 : 1;
    CHECK(SetServiceStatus(h, &status));
}

static void check_isolation(void) {
    HANDLE scm = OpenSCManagerW(0, 0, 3);
    CHECK(scm);
    HANDLE svc = CreateServiceW(scm, service, service, 0x10014, 0x10, 3, 1,
                                L"C:\\user_atoms.exe", 0, 0, 0, L"LocalSystem", 0);
    CHECK(svc);
    BOOL started = StartServiceW(svc, 0, 0);
    struct { Status status; DWORD pid, flags; } result;
    DWORD size;
    BOOL stopped = 0;
    for (unsigned i = 0; started && i < 100; ++i) {
        if (!QueryServiceStatusEx(svc, 0, (BYTE*)&result, sizeof(result), &size)) break;
        if (result.status.state == 1) {
            stopped = 1;
            break;
        }
        Sleep(50);
    }
    CHECK(DeleteService(svc));
    CHECK(CloseServiceHandle(svc) && CloseServiceHandle(scm));
    CHECK(started && stopped && !result.status.exit);
}

void mainCRTStartup(void) {
    DWORD session;
    CHECK(ProcessIdToSessionId(GetCurrentProcessId(), &session));
    if (!session) {
        Entry entries[] = {{service, service_main}, {0, 0}};
        CHECK(StartServiceCtrlDispatcherW(entries));
        ExitProcess(0);
    }
    CHECK(session == 1);
    char* line = GetCommandLineA();
    if (*line == '#') child();
    while (*line && *line != ' ') ++line;
    while (*line == ' ') ++line;
    const char* option = "--service";
    while (*option && *line == *option) { ++line; ++option; }

    WORD atom, found;
    CHECK(NtFindAtom(original, BYTES(original), &found) == NOT_FOUND);
    CHECK(!NtAddAtom(original, BYTES(original), &atom) && atom >= 0xc000);
    CHECK(!NtAddAtom(folded, BYTES(folded), &found) && found == atom);
    query(atom, 2);
    CHECK(!NtDeleteAtom(atom));
    CHECK(!NtFindAtom(folded, BYTES(folded), &found) && found == atom);
    cross_process();
    if (!*option && !*line) check_isolation();
    query(atom, 1);
    CHECK(!NtDeleteAtom(atom));
    CHECK(NtFindAtom(folded, BYTES(folded), &found) == NOT_FOUND);
    test_out("user_atoms ok\n");
    ExitProcess(0);
}
