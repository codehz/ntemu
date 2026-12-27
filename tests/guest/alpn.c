// Exercise ALPN errors through the Windows SSPI dispatcher, without a network peer.
#include "win.h"

typedef struct { ULONG_PTR lower, upper; } SecHandle;
typedef struct { DWORD size, type; BYTE* data; } Buffer;
typedef struct { DWORD version, count; Buffer* buffers; } Desc;
#define IMPORT __declspec(dllimport)
IMPORT DWORD AcquireCredentialsHandleW(void*, const WORD*, DWORD, void*, void*, void*, void*, SecHandle*, ULONG_PTR*);
IMPORT DWORD InitializeSecurityContextW(SecHandle*, SecHandle*, const WORD*, DWORD, DWORD, DWORD,
                                        Desc*, DWORD, SecHandle*, Desc*, DWORD*, ULONG_PTR*);
IMPORT DWORD DeleteSecurityContext(SecHandle*);
IMPORT DWORD FreeCredentialsHandle(SecHandle*);

static BYTE token[65536];

void mainCRTStartup(void) {
    SecHandle cred, ctx;
    ULONG_PTR expiry;
    DWORD attrs;
    if (AcquireCredentialsHandleW(0, L"Schannel", 2, 0, 0, 0, 0, &cred, &expiry)) test_fail("credentials", 1);
    // NPN preceding ALPN puts the second extension at an odd offset.
    BYTE lists[] = {18,0,0,0, 1,0,0,0,3,0,2,'h','2', 2,0,0,0,3,0,2,'h','2'};
    Buffer offer = {sizeof(lists), 18, lists}, output;
    Desc in = {0, 1, &offer}, out = {0, 1, &output};
    for (BYTE len = 0; len <= 3; ++len) {
        if (len == 2) continue;
        lists[19] = len;
        output = (Buffer){sizeof(token), 2, token};
        if (InitializeSecurityContextW(&cred, 0, L"localhost", 0x8000, 0, 0, &in, 0, &ctx, &out, &attrs, &expiry)
            != (0x80090000u | 0x308)) test_fail("malformed protocol ID", 2);
    }
    lists[19] = 2;
    output = (Buffer){sizeof(token), 2, token};
    if (InitializeSecurityContextW(&cred, 0, L"localhost", 0x8000, 0, 0, &in, 0, &ctx, &out, &attrs, &expiry)
        != 0x90312) test_fail("client hello", 3);
    BYTE alert[] = {21, 3, 3, 0, 2, 2, 120}; // fatal no_application_protocol
    offer = (Buffer){sizeof(alert), 2, alert};
    output = (Buffer){sizeof(token), 2, token};
    if (InitializeSecurityContextW(&cred, &ctx, L"localhost", 0x8000, 0, 0, &in, 0, &ctx, &out, &attrs, &expiry)
        != 0x80090367) test_fail("protocol mismatch", 4);
    DeleteSecurityContext(&ctx);
    FreeCredentialsHandle(&cred);
    ExitProcess(0);
}
