import multiprocessing as mp
import os
from queue import Empty, Full


def consume(inbox, outbox):
    for value in iter(inbox.get, None):
        outbox.put((os.getpid(), value[::-1]))
    outbox.close()
    outbox.join_thread()


if __name__ == '__main__':
    ctx = mp.get_context('spawn')
    inbox = ctx.Queue(maxsize=2)
    outbox = ctx.Queue(maxsize=2)
    try:
        inbox.get(timeout=0.02)
    except Empty:
        pass
    else:
        raise AssertionError('read from empty queue')
    items = [b'first', b'second', bytes(range(256)) * 512, b'', b'last']
    for item in items[:2]:
        inbox.put_nowait(item)
    assert inbox.full() and inbox.qsize() == 2
    try:
        inbox.put_nowait(b'overflow')
    except Full:
        pass
    else:
        raise AssertionError('bounded queue overflow')
    print('PASS bounded Queue')

    child = ctx.Process(target=consume, args=(inbox, outbox))
    child.start()
    for i, item in enumerate(items):
        assert outbox.get(timeout=5) == (child.pid, item[::-1])
        if i + 2 < len(items):
            inbox.put(items[i + 2], timeout=5)
    inbox.put(None, timeout=5)
    child.join(5)
    assert child.exitcode == 0 and child.pid != os.getpid()
    child.close()
    for q in (inbox, outbox):
        assert q.empty() and q.qsize() == 0
        q.close()
        q.join_thread()
    print('PASS Queue spawn')
