"""Windows workloads. The host samples only at acknowledged idle boundaries."""
from concurrent.futures import ProcessPoolExecutor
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


def checkpoint(i):
    gc.collect()
    assert not mp.active_children(), mp.active_children()
    assert threading.active_count() == 1, threading.enumerate()
    print('IDLE', i, flush=True)
    assert sys.stdin.readline().strip() == 'next'


if __name__ == '__main__':
    ctx = mp.get_context('spawn')
    scenario, count = sys.argv[1:]
    workload = {'pools': pools}[scenario]
    for i in range(int(count)):
        workload(ctx, i)
        checkpoint(i)
