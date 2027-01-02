"""Exercise the plain driver file service with stock ConDrv and no conhost."""
import os
import socket
import struct
import sys

STOP, CANCEL, CREATE, CLOSE, READ, WRITE, CONTROL = range(7)
INVALID_HANDLE = 0xc0000008
READ_IO = 0x500006


def exercise(channel):
    def receive():
        data = channel.recv(65536)
        request, status, size, info = struct.unpack_from('<QIIQ', data)
        assert len(data) == 24 + size
        return request, status, info, data[24:]

    devices = {}
    while True:
        request, status, device, name = receive()
        assert not request and not status
        if not device:
            break
        devices[name.decode('utf-16-le').upper()] = device
    condrv = devices[r'\DEVICE\CONDRV']

    def send(request, op, file=0, *, device=condrv, pid=100, data=b'', code=0, output=0):
        header = struct.pack('<4Q4IQ', request, pid, file, 104, op, code, len(data), output, device)
        channel.sendall(header + data + bytes(output))

    def expect(request, status=0, info=0):
        result = receive()
        assert result[:2] == (request, status), (request, hex(result[1]), result[2])
        if info is not None:
            assert result[2] == info, result[2]

    def create(request, name, related=0, **kwargs):
        path = name.encode('utf-16-le')
        header = struct.pack('<IIHH', 0x12019f, 2 if name == r'\Server' else 1, 7, len(path))
        send(request, CREATE, related, data=header + path, **kwargs)

    create(1, r'\Reference')
    expect(1, INVALID_HANDLE)
    create(2, r'\Server')
    expect(2, info=None)  # native create result, not the file identity
    create(3, r'\Reference', 2, pid=200)
    expect(3, INVALID_HANDLE)
    create(4, r'\Reference', 2)
    expect(4, info=None)
    send(5, CLOSE, 4, device=condrv + 100)
    expect(5, INVALID_HANDLE)
    send(6, CLOSE, 4, pid=200)
    expect(6, INVALID_HANDLE)
    send(7, CONTROL, 2, code=READ_IO, output=4)
    expect(7, 0xc0000023)  # STATUS_BUFFER_TOO_SMALL from the driver
    send(8, CONTROL, 2, code=READ_IO, output=40)
    send(8, CANCEL)
    expect(8, 0xc0000120)  # STATUS_CANCELLED
    send(9, CONTROL, 2, code=READ_IO, output=40)
    send(10, CLOSE, 4)
    expect(10)
    expect(9, 0xc00000b0)  # last reference disconnected the pending read
    send(11, CLOSE, 4)
    expect(11, INVALID_HANDLE)
    send(12, CLOSE, 2)
    expect(12)
    send(0, STOP)


def main(exe, image):
    parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    with parent, child:
        parent.settimeout(3)
        pid = os.posix_spawn(exe, [exe, image, '--serve'], os.environ,
                             file_actions=[(os.POSIX_SPAWN_DUP2, child.fileno(), 3)])
        child.close()
        try:
            exercise(parent)
        finally:
            parent.close()
            _, status = os.waitpid(pid, 0)
        assert os.waitstatus_to_exitcode(status) == 0


if __name__ == '__main__':
    image = os.path.join(os.environ.get('NTEMU_ROOT') or 'rootfs', 'Windows/System32/drivers/condrv.sys')
    if sys.argv[2:] == ['--probe-condrv']:
        os.execl(sys.argv[1], sys.argv[1], image, '--probe-condrv')
    main(sys.argv[1], image)
