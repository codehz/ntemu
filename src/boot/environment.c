// ntlogon's stdout is the seekable account-result memfd. Reserve bytes
// 40..47 for the completion LUID written after session notification.
#include <windows.h>
#include <winternl.h>
#include <userenv.h>

static DWORD assign(WCHAR** env, const WCHAR* name, const WCHAR* value) {
    UNICODE_STRING key, text;
    RtlInitUnicodeString(&key, name);
    RtlInitUnicodeString(&text, value);
    return RtlNtStatusToDosError(RtlSetEnvironmentVariable(env, &key, &text));
}

DWORD publish_environment(HANDLE user, const WCHAR* account) {
    WCHAR computer[MAX_COMPUTERNAME_LENGTH + 1], path[MAX_PATH];
    DWORD chars = ARRAYSIZE(computer);
    if (!GetComputerNameW(computer, &chars)) return GetLastError();
    chars = ARRAYSIZE(path);
    if (!GetUserProfileDirectoryW(user, path, &chars)) return GetLastError();
    if (!ImpersonateLoggedOnUser(user)) return GetLastError();
    DWORD type;
    void* raw = NULL;
    DWORD status = ERROR_SUCCESS;
    if (!GetProfileType(&type)) status = GetLastError();
    else if (type & PT_TEMPORARY) status = ERROR_BAD_PROFILE;
    else if (!CreateEnvironmentBlock(&raw, user, FALSE)) status = GetLastError();
    if (!RevertToSelf()) ExitProcess(1);
    if (status) return status;
    // Complete the local interactive logon fields. Outside Winlogon the
    // machine account of the SYSTEM host can otherwise leak into this block.
    WCHAR* block = raw;
    status = assign(&block, L"USERNAME", account);
    if (!status) status = assign(&block, L"USERDOMAIN", computer);
    if (!status && path[0] && path[1] == L':') {
        status = assign(&block, L"HOMEPATH", path + 2);
        path[2] = 0;
        if (!status) status = assign(&block, L"HOMEDRIVE", path);
    }
    if (status) {
        DestroyEnvironmentBlock(block);
        return status;
    }
    const WCHAR* env = block;
    const DWORD limit = 32 * 1024 * 1024 / sizeof(WCHAR);
    DWORD count = 1;
    while (count < limit && (env[count - 1] || env[count])) ++count;
    if (count == limit || !env[0]) {
        status = 13; // ERROR_INVALID_DATA
    } else {
        HANDLE output = GetStdHandle(STD_OUTPUT_HANDLE);
        DWORD bytes = (count + 1) * sizeof(WCHAR), written;
        if (!SetFilePointerEx(output, (LARGE_INTEGER){.QuadPart = 48}, NULL, FILE_BEGIN) ||
            !WriteFile(output, &bytes, sizeof(bytes), &written, 0) || written != sizeof(bytes) ||
            !WriteFile(output, block, bytes, &written, 0) || written != bytes ||
            !SetFilePointerEx(output, (LARGE_INTEGER){.QuadPart = 40}, NULL, FILE_BEGIN)) status = ERROR_WRITE_FAULT;
    }
    DestroyEnvironmentBlock(block);
    return status;
}
