#include "driver_nt.h"
#include "driver/protocol.h"

#define ACCESS_DENIED 0xc0000022u
static BYTE input[53 * 1024 + 7];
static BYTE output[sizeof(input) + 16];

static void transfer(HANDLE writer, HANDLE reader, DWORD size) {
    for (DWORD i = 0; i < size; ++i) input[i] = (BYTE)(i * 31 + (i >> 8) + size);
    for (DWORD i = 0; i < size + 16; ++i) output[i] = 0xcc;
    IoStatus write = {Pending, 0}, read = {Pending, 0};
    CHECK(NtWriteFile(writer, 0, 0, 0, &write, input, size, 0, 0) == 0);
    CHECK(write.status == 0 && write.information == size);
    CHECK(NtReadFile(reader, 0, 0, 0, &read, output, size + 16, 0, 0) == 0);
    CHECK(read.status == 0 && read.information == size);
    for (DWORD i = 0; i < size; ++i) CHECK(output[i] == input[i]);
    for (DWORD i = size; i < size + 16; ++i) CHECK(output[i] == 0xcc);
}

static void control(HANDLE file, DWORD expected) {
    BYTE request[] = {0, 0xff, 0x55};
    BYTE reply[] = {1, 2, 3, 4, 5};
    IoStatus io = {Pending, 0};
    CHECK(NtDeviceIoControlFile(file, 0, 0, 0, &io, IOCTL_TRANSFORM, request, sizeof(request),
                                reply, sizeof(reply)) == expected);
    if (expected == 0) {
        CHECK(io.status == 0 && io.information == 3);
        CHECK(reply[0] == 0x5a && reply[1] == 0xa5 && reply[2] == 0x0f);
    } else {
        CHECK(reply[0] == 1 && reply[1] == 2 && reply[2] == 3);
    }
    CHECK(reply[3] == 4 && reply[4] == 5);
}

void mainCRTStartup(void) {
    HANDLE root = open_device(0, DEVICE_NAME, ReadWrite, Open, Sync);
    HANDLE reader = open_device(root, CHILD_NAME, 0x100001, Open, Sync);
    HANDLE writer = open_device(root, CHILD_NAME, 0x100002, Open, Sync);
    transfer(root, root, 13);
    control(root, 0);
    control(reader, ACCESS_DENIED);
    control(writer, ACCESS_DENIED);
    IoStatus io;
    CHECK(NtWriteFile(reader, 0, 0, 0, &io, input, 1, 0, 0) == ACCESS_DENIED);
    CHECK(NtReadFile(writer, 0, 0, 0, &io, output, 1, 0, 0) == ACCESS_DENIED);
    CHECK(NtClose(root) == 0);
    transfer(writer, reader, sizeof(input));
    CHECK(NtClose(writer) == 0);
    CHECK(NtClose(reader) == 0);
    test_out("driver files ok\n");
    ExitProcess(0);
}
