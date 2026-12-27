from concurrent.futures import ProcessPoolExecutor
import multiprocessing as mp
import os


def initialize(ready, release):
    global started, gate
    started, gate = ready, release


def blocked(n):
    started.put(os.getpid())
    if not gate.acquire(timeout=8):
        raise TimeoutError('worker did not get released')
    return n * n


def inverse(n):
    return 1 / n


if __name__ == '__main__':
    ctx = mp.get_context('spawn')
    ready = ctx.Queue()
    release = ctx.Semaphore(0)
    with ProcessPoolExecutor(2, mp_context=ctx, initializer=initialize, initargs=(ready, release)) as pool:
        tasks = [pool.submit(blocked, n) for n in (5, 7)]
        try:
            workers = {ready.get(timeout=6) for _ in tasks}
            assert len(workers) == 2 and os.getpid() not in workers
            # Both workers are gated; the bounded call queue cannot dispatch
            # all these futures. Cancelling the tail must not poison the pool.
            queued = [pool.submit(abs, -i) for i in range(10)]
            assert queued[-1].cancel()
        finally:
            for _ in tasks:
                release.release()
        assert [task.result(timeout=5) for task in queued[:-1]] == list(range(9))
        assert queued[-1].cancelled()
        assert [task.result(timeout=5) for task in tasks] == [25, 49]
        print('PASS ProcessPoolExecutor workers')
        error = pool.submit(inverse, 0).exception(timeout=5)
        assert isinstance(error, ZeroDivisionError), error
        values = list(range(-20, 0))
        assert list(pool.map(abs, values, chunksize=3, timeout=5)) == [abs(i) for i in values]
    ready.close()
    ready.join_thread()
    assert not mp.active_children()
    print('PASS ProcessPoolExecutor shutdown')
