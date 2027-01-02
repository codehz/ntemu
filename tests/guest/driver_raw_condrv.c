#include "driver_nt.h"

#define READ_IO 0x500006u
#define CANCELLED 0xc0000120u
#define PIPE_DISCONNECTED 0xc00000b0u

static void pending_read(HANDLE server, HANDLE reference, DWORD expected) {
    HANDLE event = CreateEventA(0, 1, 0, 0);
    CHECK(event != 0);
    ULONG_PTR descriptor[5] = {0};
    IoStatus read = {Pending, 1};
    CHECK(NtDeviceIoControlFile(server, event, 0, 0, &read, READ_IO, 0, 0,
                                descriptor, sizeof(descriptor)) == Pending);
    CHECK(WaitForSingleObject(event, 0) == WAIT_TIMEOUT);
    if (expected == CANCELLED) {
        IoStatus cancel = {Pending, 0};
        CHECK(NtCancelIoFileEx(server, &read, &cancel) == 0);
        CHECK(cancel.status == 0);
    } else {
        CHECK(NtClose(reference) == 0);
    }
    CHECK(WaitForSingleObject(event, 3000) == WAIT_OBJECT_0);
    CHECK(read.status == expected && read.information == 0);
    CHECK(NtClose(event) == 0);
}

void mainCRTStartup(void) {
    HANDLE server = open_device(0, L"\\??\\GLOBALROOT\\Device\\ConDrv\\Server", ReadWrite, Create, 0);
    HANDLE reference = open_device(server, L"\\Reference", ReadWrite, Open, 0);
    pending_read(server, reference, CANCELLED);
    pending_read(server, reference, PIPE_DISCONNECTED);
    CHECK(NtClose(server) == 0);
    test_out("raw condrv ok\n");
    ExitProcess(0);
}
