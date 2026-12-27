// Anonymous and named pipe creation, read/write, and broken-pipe behavior.
#include "win.h"

void mainCRTStartup(void) {
    HANDLE rd = INVALID_HANDLE_VALUE, wr = INVALID_HANDLE_VALUE;
    if (!CreatePipe(&rd, &wr, 0, 4096)) test_fail("pipes: CreatePipe failed\n", 1);
    DWORD done = 0;
    if (!WriteFile(wr, "hello", 5, &done, 0) || done != 5) test_fail("pipes: write failed\n", 2);
    char buf[16];
    test_zero(buf, sizeof(buf));
    if (!ReadFile(rd, buf, sizeof(buf), &done, 0) || done != 5) test_fail("pipes: read failed\n", 3);
    if (buf[0] != 'h' || buf[4] != 'o') test_fail("pipes: bad data\n", 4);
    CloseHandle(wr);
    if (ReadFile(rd, buf, sizeof(buf), &done, 0)) test_fail("pipes: EOF not reported\n", 5);
    CloseHandle(rd);

    // A named pipe server end and a client end in the same process.
    __declspec(dllimport) DWORD __stdcall GetLastError(void);
    __declspec(dllimport) BOOL __stdcall CancelIoEx(HANDLE, void*);
    HANDLE srv = CreateNamedPipeA("\\\\.\\pipe\\nt-pipe-test", 3, 0, 1, 4096, 4096, 0, 0);
    if (srv == INVALID_HANDLE_VALUE) test_fail("pipes: CreateNamedPipe failed\n", 7);
    HANDLE cli = CreateFileA("\\\\.\\pipe\\nt-pipe-test", 0xC0000000, 0, 0, 3, 0, 0);
    if (cli == INVALID_HANDLE_VALUE) test_fail("pipes: client open failed\n", 9);
    if (ConnectNamedPipe(srv, 0) || GetLastError() != 535) test_fail("pipes: already connected\n", 14);
    if (!WriteFile(cli, "xy", 2, &done, 0) || done != 2) test_fail("pipes: client write failed\n", 10);
    if (!ReadFile(srv, buf, 2, &done, 0) || done != 2 || buf[0] != 'x') test_fail("pipes: server read failed\n", 11);
    if (!WriteFile(srv, "z", 1, &done, 0) || done != 1) test_fail("pipes: server write failed\n", 12);
    if (!ReadFile(cli, buf, 2, &done, 0) || done != 1 || buf[0] != 'z') test_fail("pipes: client read failed\n", 13);
    DisconnectNamedPipe(srv);
    CloseHandle(cli);
    CloseHandle(srv);

    srv = CreateNamedPipeA("\\\\.\\pipe\\nt-pipe-listen", 0x40000003, 0, 1, 4096, 4096, 0, 0);
    struct { unsigned long long status, bytes, offset; HANDLE event; } ov = {0};
    ov.event = CreateEventA(0, 1, 0, 0);
    if (ConnectNamedPipe(srv, &ov) || GetLastError() != 997 || WaitForSingleObject(ov.event, 0) != WAIT_TIMEOUT)
        test_fail("pipes: expected pending listen\n", 15);
    if (!CancelIoEx(srv, &ov) || WaitForSingleObject(ov.event, 2000) || ov.status != 0xc0000120)
        test_fail("pipes: cancel pending listen\n", 17);
    if (ConnectNamedPipe(srv, &ov) || GetLastError() != 997 || WaitForSingleObject(ov.event, 0) != WAIT_TIMEOUT)
        test_fail("pipes: expected pending relisten\n", 18);
    cli = CreateFileA("\\\\.\\pipe\\nt-pipe-listen", 0xC0000000, 0, 0, 3, 0, 0);
    if (cli == INVALID_HANDLE_VALUE || WaitForSingleObject(ov.event, 2000) || ov.status || ov.bytes)
        test_fail("pipes: listen completion\n", 16);
    CloseHandle(ov.event);
    CloseHandle(cli);
    CloseHandle(srv);

    __declspec(dllimport) BOOL __stdcall PeekNamedPipe(HANDLE, void*, DWORD, DWORD*, DWORD*, DWORD*);
    __declspec(dllimport) BOOL __stdcall SetNamedPipeHandleState(HANDLE, DWORD*, DWORD*, DWORD*);
    const char* name = "\\\\.\\pipe\\nt-pipe-messages";
    srv = CreateNamedPipeA(name, 3, 6, 1, 4096, 4096, 0, 0);
    cli = CreateFileA(name, 0xC0000000, 0, 0, 3, 0, 0);
    DWORD mode = 2, available, left;
    if (srv == INVALID_HANDLE_VALUE || cli == INVALID_HANDLE_VALUE || !SetNamedPipeHandleState(cli, &mode, 0, 0))
        test_fail("pipes: message setup\n", 19);
    if (!WriteFile(srv, "abcdef", 6, &done, 0) || !WriteFile(srv, "xy", 2, &done, 0))
        test_fail("pipes: message writes\n", 20);
    if (ReadFile(cli, buf, 2, &done, 0) || GetLastError() != 234 || done != 2 || buf[1] != 'b')
        test_fail("pipes: expected more data\n", 21);
    if (!PeekNamedPipe(cli, buf, 2, &done, &available, &left) || done != 2 || available != 6 || left != 2 || buf[0] != 'c')
        test_fail("pipes: message peek\n", 22);
    if (!ReadFile(cli, buf, sizeof(buf), &done, 0) || done != 4 || buf[0] != 'c' || buf[3] != 'f' ||
        !ReadFile(cli, buf, sizeof(buf), &done, 0) || done != 2 || buf[1] != 'y')
        test_fail("pipes: message boundaries\n", 23);
    if (!WriteFile(cli, "", 0, &done, 0) || !WriteFile(cli, "z", 1, &done, 0) ||
        !ReadFile(srv, buf, 0, &done, 0) || done || ReadFile(srv, buf, 0, &done, 0) || GetLastError() != 234 ||
        !ReadFile(srv, buf, sizeof(buf), &done, 0) || done != 1 || buf[0] != 'z')
        test_fail("pipes: empty message\n", 24);
    CloseHandle(cli);
    CloseHandle(srv);
    test_out("pipes ok\n");
    ExitProcess(0);
}
