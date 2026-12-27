import multiprocessing as mp
from multiprocessing.shared_memory import SharedMemory


def mutate(name):
    block = SharedMemory(name)
    try:
        assert block.buf[4094:4098] == b'ping'
        block.buf[4094:4098] = b'pong'
    finally:
        block.close()


if __name__ == '__main__':
    owner = SharedMemory(create=True, size=4098)
    name = owner.name
    owner.buf[4094:4098] = b'ping'
    child = mp.Process(target=mutate, args=(name,))
    child.start()
    child.join(10)
    assert child.exitcode == 0, child.exitcode
    child.close()
    assert owner.buf[4094:4098] == b'pong'
    print('PASS child mutation')

    peer = SharedMemory(name)
    owner.unlink()
    owner.close()
    try:
        SharedMemory(name, create=True, size=64)
    except FileExistsError:
        pass
    else:
        raise AssertionError('live mapping replaced')
    probe = SharedMemory(name)
    assert probe.buf[4094:4098] == b'pong'
    probe.close()
    peer.close()
    try:
        SharedMemory(name)
    except FileNotFoundError:
        pass
    else:
        raise AssertionError('mapping survived last close')
    print('PASS last close')

    fresh = SharedMemory(name, create=True, size=8193)
    assert fresh.buf[4094:4098] == bytes(4)
    fresh.buf[8192] = 42
    fresh.close()
    print('PASS recreation')
