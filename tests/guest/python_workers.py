import multiprocessing as mp
import os


def initialize(ready, release):
    global started, gate
    started, gate = ready, release


def square(n):
    if n == 0:
        started.release()
        if not gate.acquire(timeout=10):
            raise TimeoutError('worker not released')
    return n * n


def identify(n):
    if n < 0:
        raise ValueError(os.getpid())
    return os.getpid()


if __name__ == '__main__':
    ctx = mp.get_context('spawn')
    ready = ctx.Semaphore(0)
    release = ctx.Semaphore(0)
    pool = ctx.Pool(2, initializer=initialize, initargs=(ready, release))
    try:
        ordered = pool.imap(square, range(4))
        assert ready.acquire(timeout=6)
        # A later task has returned while the first result is still blocked.
        pid = pool.apply_async(os.getpid).get(timeout=5)
        assert pid != os.getpid()
        try:
            ordered.next(timeout=0.1)
        except mp.TimeoutError:
            pass
        else:
            raise AssertionError('imap returned a later result first')
        release.release()
        assert list(ordered) == [0, 1, 4, 9]
    finally:
        pool.close()
        pool.join()
    assert not mp.active_children()
    print('PASS Pool spawn and ordering')

    pool = ctx.Pool(1, maxtasksperchild=2)
    try:
        pool.apply_async(identify, (-1,)).get(timeout=6)
    except ValueError as exc:
        failed_pid, = exc.args
    else:
        raise AssertionError('missing worker exception')
    assert pool.apply_async(identify, (0,)).get(timeout=5) == failed_pid
    print('PASS Pool exception recovery')
    pending = pool.map_async(identify, range(3), chunksize=1)
    pool.close()
    pool.join()
    first, second, third = pending.get(timeout=1)
    assert first == second and len({failed_pid, first, third}) == 3
    assert not mp.active_children()
    print('PASS Pool recycling and close/join')

    pool = ctx.Pool(1, initializer=initialize, initargs=(ready, release))
    pending = pool.apply_async(square, (0,))
    assert ready.acquire(timeout=6)
    pool.terminate()
    pool.join()
    assert not pending.ready() and not mp.active_children()
    print('PASS Pool terminate')
