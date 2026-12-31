#pragma once
#include "win.h"

// TokenUser supplies the account SID, not the per-session logon SID.
typedef struct { DWORD* sid; DWORD attributes; DWORD storage[17]; } CurrentUser;
static inline void current_user(CurrentUser* user) {
    typedef DWORD (*Query)(HANDLE, DWORD, void*, DWORD, DWORD*);
    Query query = (Query)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationToken");
    DWORD size;
    if (!query || query((HANDLE)-4, 1, user, sizeof(*user), &size) || !user->sid ||
        user->sid[0] != 0x501 || user->sid[1] != 0x05000000 || user->sid[2] != 21 || user->sid[6] != 500)
        test_fail("expected local Administrator token\n", 1);
}

// Return the character count excluding the terminator.
static inline WORD current_user_path(WORD* path, WORD capacity, const WORD* prefix, const WORD* suffix) {
    typedef struct { WORD length, capacity; WORD* buffer; } String;
    typedef DWORD (*Convert)(String*, DWORD*, BYTE);
    Convert convert = (Convert)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlConvertSidToUnicodeString");
    CurrentUser user;
    current_user(&user);
    WORD n = 0;
    while (*prefix && n < capacity) path[n++] = *prefix++;
    String text = {0, (WORD)((capacity - n) * 2), path + n};
    if (*prefix || !convert || convert(&text, user.sid, 0)) test_fail("SID conversion failed\n", 1);
    n += text.length / 2;
    while (*suffix && n < capacity) path[n++] = *suffix++;
    if (n >= capacity) test_fail("registry path too long\n", 1);
    path[n] = 0;
    return n;
}
