from concurrent.futures import ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool
import gc
import multiprocessing as mp
from multiprocessing.shared_memory import SharedMemory
import os
import threading


def initialize(started, go):
    global ready, gate
    ready, gate = started, go


def die(name):
    block = SharedMemory(name, create=True, size=4096)
    block.buf[0] = 42
    ready.release()
    if not gate.acquire(timeout=8):
        raise TimeoutError('worker not released')
    os._exit(73)


def blocked(name):
    block = SharedMemory(name, create=True, size=4096)
    block.buf[0] = 17
    ready.release()
    # The executor must terminate this worker when its peer exits.
    threading.Event().wait(10)
    raise TimeoutError('worker was not terminated')


def break_pool(ctx, names):
    ready, gate = ctx.Semaphore(0), ctx.Semaphore(0)
    with ProcessPoolExecutor(2, mp_context=ctx, initializer=initialize, initargs=(ready, gate)) as pool:
        futures = [pool.submit(die, names[0]), pool.submit(blocked, names[1])]
        assert ready.acquire(timeout=5) and ready.acquire(timeout=5)
        futures.append(pool.submit(abs, -9))
        gate.release()
        for future in futures:
            error = future.exception(timeout=5)
            assert isinstance(error, BrokenProcessPool), error
        try:
            pool.submit(abs, -1)
        except BrokenProcessPool:
            pass
        else:
            raise AssertionError('broken executor accepted work')
    assert not mp.active_children()
    for name in names:
        # Neither worker ran Python cleanup. Both mappings must be gone.
        fresh = SharedMemory(name, create=True, size=4096)
        assert fresh.buf[0] == 0
        fresh.close()


if __name__ == '__main__':
    ctx = mp.get_context('spawn')
    names = [f'broken_{os.getpid()}_{i}' for i in range(2)]
    before = set(threading.enumerate())
    for _ in range(2):
        break_pool(ctx, names)
        gc.collect()
        assert set(threading.enumerate()) == before
    print('PASS BrokenProcessPool cleanup')
    with ProcessPoolExecutor(1, mp_context=ctx) as replacement:
        assert replacement.submit(abs, -42).result(timeout=5) == 42
    assert not mp.active_children()
    print('PASS executor recovery')
