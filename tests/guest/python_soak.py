"""Windows workloads. The host samples only at acknowledged idle boundaries."""
from concurrent.futures import ProcessPoolExecutor
from contextlib import nullcontext
import gc
import multiprocessing as mp
from multiprocessing.shared_memory import SharedMemory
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


def abandon(name, ready, stop):
    block = SharedMemory(name, create=True, size=8192)
    block.buf[4094:4098] = b'live'
    ready.release()
    assert stop.acquire(timeout=10)
    os._exit(73)


def mappings(ctx, iteration):
    name = f'soak_{os.getpid()}'
    ready, stop = ctx.Semaphore(0), ctx.Semaphore(0)
    child = ctx.Process(target=abandon, args=(name, ready, stop))
    child.start()
    try:
        assert ready.acquire(timeout=8)
        peer = SharedMemory(name)
        try:
            if iteration % 2:
                child.terminate()
            else:
                stop.release()
            child.join(8)
            expected = -15 if iteration % 2 else 73
            assert child.exitcode == expected, (expected, child.exitcode)
            assert peer.buf[4094:4098] == b'live'
        finally:
            peer.close()
        fresh = SharedMemory(name, create=True, size=8192)
        try:
            assert fresh.buf[4094:4098] == bytes(4)
        finally:
            fresh.close()
    finally:
        if child.is_alive():
            child.kill()
            child.join(5)
        child.close()


def churn(ctx, iteration):
    # Reuse the same mapping name across both exit paths, with a full
    # generation of pool and executor workers between them.
    mappings(ctx, iteration)
    pools(ctx, iteration)
    mappings(ctx, iteration + 1)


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
        if not manager:
            workload = {'pools': pools, 'shm': mappings, 'churn': churn}[scenario]
        for i in range(int(count)):
            if manager:
                clients(ctx, values)
            else:
                workload(ctx, i)
            checkpoint(i, manager)
    if manager:
        assert manager._process.exitcode == 0
        manager._process.close()
    assert not mp.active_children()
