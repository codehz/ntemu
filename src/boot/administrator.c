// Embedded login client. Only setup may initialize policy or set the
// password. Every subsequent run must authenticate against the existing SAM.
typedef unsigned int DWORD;
typedef unsigned short WCHAR;
typedef unsigned long long QWORD;
typedef void* HANDLE;
typedef struct {
    WCHAR *name, *full_name, *comment;
    DWORD flags;
    DWORD *sid;
} UserInfo23;
typedef struct { WCHAR length, capacity; WCHAR* buffer; void* sid; } Domain;
typedef DWORD (*SetInfo)(const WCHAR*, const WCHAR*, DWORD, void*, DWORD*);
typedef DWORD (*SetPolicy)(HANDLE, DWORD, Domain*);
#define API __declspec(dllimport)
API DWORD NetUserGetInfo(const WCHAR*, const WCHAR*, DWORD, UserInfo23**);
API DWORD NetApiBufferFree(void*);
API DWORD LsaOpenPolicy(void*, void*, DWORD, HANDLE*);
API DWORD LsaQueryInformationPolicy(HANDLE, DWORD, Domain**);
API DWORD LsaFreeMemory(void*);
API DWORD LsaClose(HANDLE);
API DWORD LogonUserW(const WCHAR*, const WCHAR*, const WCHAR*, DWORD, DWORD, HANDLE*);
API DWORD GetTokenInformation(HANDLE, DWORD, void*, DWORD, DWORD*);
API DWORD GetComputerNameW(WCHAR*, DWORD*);
API DWORD RegOpenKeyExW(HANDLE, const WCHAR*, DWORD, DWORD, HANDLE*);
API DWORD RegQueryValueExW(HANDLE, const WCHAR*, DWORD*, DWORD*, void*, DWORD*);
API DWORD RegSetValueExW(HANDLE, const WCHAR*, DWORD, DWORD, const void*, DWORD);
API DWORD RegCloseKey(HANDLE);
API HANDLE GetModuleHandleW(const WCHAR*);
API void* GetProcAddress(HANDLE, const char*);
API HANDLE GetStdHandle(DWORD);
API DWORD ReadFile(HANDLE, void*, DWORD, DWORD*, void*);
API DWORD WriteFile(HANDLE, const void*, DWORD, DWORD*, void*);
API DWORD GetLastError(void);
API WCHAR* GetCommandLineW(void);
API DWORD WaitForSingleObject(HANDLE, DWORD);
API HANDLE OpenEventW(DWORD, DWORD, const WCHAR*);
API HANDLE LoadLibraryW(const WCHAR*);
API DWORD CloseHandle(HANDLE);
API __declspec(noreturn) void ExitProcess(DWORD);
DWORD notify_session(HANDLE user);
DWORD load_profile(HANDLE user, const WCHAR* name);
DWORD unload_profile(HANDLE user);
DWORD publish_environment(HANDLE user, const WCHAR* account);
DWORD wait_for_logoff(HANDLE user);
static HANDLE interactive;

enum { ACCOUNT_DISABLED = 2 };
static const WCHAR account[] = L"Administrator";
static struct { QWORD authentication_id; DWORD sid[7], error; } result;

static __declspec(noreturn) void finish(DWORD error) {
    DWORD written;
    result.error = error;
    if (!WriteFile(GetStdHandle(-11), &result, sizeof(result), &written, 0) || written != sizeof(result))
        ExitProcess(1);
    // Keep the authenticated interactive login and its token alive for
    // the console session. Setup remains a one-shot Session 0 operation.
    if (!error && result.authentication_id) {
        HANDLE ready = OpenEventW(0x100000, 0, L"Global\\TermSrvReadyEvent");
        if (!ready || WaitForSingleObject(ready, 0xffffffff)) ExitProcess(1);
        CloseHandle(ready);
        HANDLE winsta = LoadLibraryW(L"winsta.dll");
        typedef DWORD (*Connect)(void);
        Connect connect = (Connect)GetProcAddress(winsta, "_WinStationWaitForConnect");
        if (!connect || !connect()) ExitProcess(1);
        // Connecting the terminal is part of LSM startup. Account callbacks
        // need the SCM's early services and must not race that startup.
        ready = OpenEventW(0x100000, 0, L"Global\\SC_AutoStartPhase1Done");
        if (!ready || WaitForSingleObject(ready, 0xffffffff)) ExitProcess(1);
        CloseHandle(ready);
        DWORD status = load_profile(interactive, account);
        if (!status) status = publish_environment(interactive, account);
        if (!status) status = notify_session(interactive);
        Connect complete = (Connect)GetProcAddress(winsta, "WinStationReportLoggedOnCompleted");
        if (!status && (!complete || !complete())) status = GetLastError() ? GetLastError() : 1;
        if (status) {
            WriteFile(GetStdHandle(-11), &status, sizeof(status), &written, 0);
            unload_profile(interactive);
            ExitProcess(status);
        }
        // A second record confirms completion, not just authentication.
        if (!WriteFile(GetStdHandle(-11), &result.authentication_id, sizeof(QWORD), &written, 0) ||
            written != sizeof(QWORD)) ExitProcess(1);
        ExitProcess(wait_for_logoff(interactive));
    }
    ExitProcess(error != 0);
}

static DWORD query_flags(void) {
    UserInfo23* user = 0;
    DWORD status = NetUserGetInfo(0, account, 23, &user);
    if (status) finish(status);
    const DWORD* sid = user->sid;
    if (!sid || sid[0] != 0x501 || sid[1] != 0x05000000 || sid[2] != 21 || sid[6] != 500)
        finish(1337);
    for (int i = 0; i < 7; ++i) result.sid[i] = sid[i];
    DWORD flags = user->flags;
    NetApiBufferFree(user);
    return flags;
}

// Desktop clients need interface notifications and DNS at first use. Leave
// DHCP to SCM's normal autostart and dependency handling (e.g. WinHTTP).
static void early_network(void) {
    static const WCHAR names[] = L"nsi\0Dnscache\0";
    static WCHAR list[4096];
    HANDLE key;
    DWORD status = RegOpenKeyExW((HANDLE)0xffffffff80000002ULL, L"SYSTEM\\CurrentControlSet\\Control", 0, 3, &key);
    if (status) finish(status);
    DWORD type, size = sizeof(list) - sizeof(names);
    status = RegQueryValueExW(key, L"EarlyStartServices", 0, &type, list, &size);
    if (!status && type == 7 && size >= 4 && !(size & 1) && !list[size / 2 - 1] && !list[size / 2 - 2]) {
        DWORD pos = size / 2 - 1;
        for (DWORD i = 0; i < sizeof(names) / sizeof(WCHAR); ++i) list[pos++] = names[i];
        status = RegSetValueExW(key, L"EarlyStartServices", 0, type, list, pos * sizeof(WCHAR));
    }
    RegCloseKey(key);
    if (status && status != 2) finish(status);
}

static void setup(WCHAR* password, DWORD flags) {
    // MSV1_0 requires a nonempty primary domain name even on a standalone
    // workstation. Never replace an existing domain or join a network.
    QWORD attributes[6] = {48};
    HANDLE policy;
    Domain* primary;
    DWORD status = LsaOpenPolicy(0, attributes, 9 /* VIEW_LOCAL_INFORMATION | TRUST_ADMIN */, &policy);
    if (status) finish(status);
    status = LsaQueryInformationPolicy(policy, 3, &primary);
    if (status) finish(status);
    if (primary->sid) finish(1355);
    if (!primary->length) {
        Domain group = {18, 20, L"WORKGROUP", 0};
        SetPolicy set = (SetPolicy)GetProcAddress(GetModuleHandleW(L"advapi32.dll"), "LsaSetInformationPolicy");
        if (!set) finish(127);
        status = set(policy, 3, &group);
        if (status) finish(status);
    }
    LsaFreeMemory(primary);
    LsaClose(policy);
    SetInfo set = (SetInfo)GetProcAddress(GetModuleHandleW(L"netapi32.dll"), "NetUserSetInfo");
    if (!set) finish(127);
    DWORD field;
    status = set(0, account, 1003, &password, &field);
    if (status) finish(status);
    if (flags & ACCOUNT_DISABLED) {
        flags &= ~ACCOUNT_DISABLED;
        status = set(0, account, 1008, &flags, &field);
        if (status) finish(status);
        if (query_flags() != flags) finish(13);
    }
    // Pre-OOBE SAM lacks the desktop account's BUILTIN\Users membership.
    // Use the local SAM directly: name lookup can wait for services that
    // are not started during provisioning, and alias names are localized.
    typedef DWORD (*Connect)(void*, HANDLE*, DWORD, void*);
    typedef DWORD (*OpenDomain)(HANDLE, DWORD, void*, HANDLE*);
    typedef DWORD (*OpenAlias)(HANDLE, DWORD, DWORD, HANDLE*);
    typedef DWORD (*AddMember)(HANDLE, void*);
    HANDLE sam = GetModuleHandleW(L"samlib.dll");
    Connect connect = (Connect)GetProcAddress(sam, "SamConnect");
    OpenDomain open_domain = (OpenDomain)GetProcAddress(sam, "SamOpenDomain");
    OpenAlias open_alias = (OpenAlias)GetProcAddress(sam, "SamOpenAlias");
    AddMember add = (AddMember)GetProcAddress(sam, "SamAddMemberToAlias");
    if (!sam || !connect || !open_domain || !open_alias || !add) finish(127);
    HANDLE server, builtin, users;
    DWORD builtin_sid[] = {0x101, 0x05000000, 32};
    status = connect(0, &server, 0x20, attributes);
    if (!status) status = open_domain(server, 0x200, builtin_sid, &builtin);
    if (!status) status = open_alias(builtin, 1, 545, &users);
    if (status) finish(status);
    status = add(users, result.sid);
    if (status && status != 0xc0000153 /* STATUS_MEMBER_IN_ALIAS */) finish(status);
    // The WIM is a pre-OOBE image. This instance now has a machine name and
    // a local account: SCM must not wait for windeploy's OOBE completion.
    HANDLE key;
    DWORD done = 0;
    status = RegOpenKeyExW((HANDLE)0xffffffff80000002ULL, L"SYSTEM\\Setup", 0, 2, &key);
    if (status) finish(status);
    status = RegSetValueExW(key, L"SystemSetupInProgress", 0, 4, &done, sizeof(done));
    if (!status) status = RegSetValueExW(key, L"OOBEInProgress", 0, 4, &done, sizeof(done));
    RegCloseKey(key);
    if (status) finish(status);
    early_network();
}

void mainCRTStartup(void) {
    DWORD flags = query_flags();
    unsigned char input[32];
    DWORD n;
    if (!ReadFile(GetStdHandle(-10), input, sizeof(input), &n, 0) || n != sizeof(input)) finish(13);
    WCHAR password[37];
    // Printable, policy-compatible encoding with 192 random bits per instance.
    const char* alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_";
    for (int i = 0; i < 32; ++i) {
        password[i] = alphabet[input[i] & 63];
        ((volatile unsigned char*)input)[i] = 0;
    }
    password[32] = 'A'; password[33] = 'z'; password[34] = '4'; password[35] = '!'; password[36] = 0;
    if (*GetCommandLineW() == 's') {
        setup(password, flags);
    } else {
        WCHAR computer[64];
        n = 64;
        if (!GetComputerNameW(computer, &n)) finish(GetLastError());
        HANDLE token;
        // LOGON32_LOGON_SERVICE establishes the two well-known logon sessions
        // in this LSASS instance. Neither account has a user-supplied password.
        if (!LogonUserW(L"LocalService", L"NT AUTHORITY", 0, 5, 0, &token)) finish(GetLastError());
        if (!LogonUserW(L"NetworkService", L"NT AUTHORITY", 0, 5, 0, &token)) finish(GetLastError());
        if (!LogonUserW(account, computer, password, 2 /* Interactive */, 2 /* WINNT40 */, &token))
            finish(GetLastError());
        QWORD statistics[7];
        if (!GetTokenInformation(token, 10, statistics, sizeof(statistics), &n)) finish(GetLastError());
        result.authentication_id = statistics[1];
        interactive = token;
    }
    for (int i = 0; i < 37; ++i) ((volatile WCHAR*)password)[i] = 0;
    finish(0);
}
