"""Windows workloads. The host samples only at acknowledged idle boundaries."""
from concurrent.futures import ProcessPoolExecutor
from contextlib import nullcontext
import gc
import multiprocessing as mp
import os
import sys
import threading


def pools(ctx, iteration):
    values = list(range(-16, 0))
    expected = [abs(i) for i in values]
    pool = ctx.Pool(2)
    try:
        assert pool.map_async(abs, values, chunksize=2).get(8) == expected
        pool.close()
    except BaseException:
        pool.terminate()
        raise
    finally:
        pool.join()
    with ProcessPoolExecutor(2, mp_context=ctx) as executor:
        assert list(executor.map(abs, values, chunksize=2, timeout=8)) == expected


def update(values, index, ready, start):
    ready.release()
    assert start.acquire(timeout=8)
    for seq in range(8):
        values[index] = (os.getpid(), seq)
        assert values[index] == (os.getpid(), seq)


def clients(ctx, values):
    ready, start = ctx.Semaphore(0), ctx.Semaphore(0)
    children = [ctx.Process(target=update, args=(values, j, ready, start)) for j in range(4)]
    try:
        for child in children:
            child.start()
        for child in children:
            assert ready.acquire(timeout=8)
        for child in children:
            start.release()
        for child in children:
            child.join(8)
            assert child.exitcode == 0, child.exitcode
        assert values.copy() == {j: (child.pid, 7) for j, child in enumerate(children)}
        values.clear()
    finally:
        for child in children:
            if child.is_alive():
                child.terminate()
                child.join(5)
            child.close()


def checkpoint(i, manager):
    gc.collect()
    assert mp.active_children() == ([manager._process] if manager else [])
    assert threading.active_count() == 1, threading.enumerate()
    print('IDLE', i, flush=True)
    assert sys.stdin.readline().strip() == 'next'


if __name__ == '__main__':
    ctx = mp.get_context('spawn')
    scenario, count = sys.argv[1:]
    with ctx.Manager() if scenario == 'manager' else nullcontext() as manager:
        values = manager.dict() if manager else None
        for i in range(int(count)):
            if manager:
                clients(ctx, values)
            else:
                pools(ctx, i)
            checkpoint(i, manager)
    if manager:
        assert manager._process.exitcode == 0
        manager._process.close()
    assert not mp.active_children()
