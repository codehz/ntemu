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


def abandon_io(endpoint, name, ready, stop, depth):
    import _overlapped as ov

    block = SharedMemory(name, create=True, size=4096)
    block.buf[0] = 73
    handle = endpoint.fileno()
    port = ov.CreateIoCompletionPort(handle, 0, 17, 0)
    # No input is sent. Verify the association with one cancelled read,
    # then leave both queued completions and outstanding reads behind.
    reads = [ov.Overlapped(0) for _ in range(depth + 1)]
    for request in reads:
        request.ReadFile(handle, 4096)
    reads[0].cancel()
    packet = ov.GetQueuedCompletionStatus(port, 5000)
    assert packet == (995, 0, 17, reads[0].address), packet
    for i in range(8):
        ov.PostQueuedCompletionStatus(port, i, 23, i + 1)
    assert all(request.pending for request in reads[1:])
    ready.release()
    assert stop.acquire(timeout=15)
    os._exit(73)


def io_exit(ctx, iteration, depth):
    from multiprocessing.connection import wait

    ready = ctx.Semaphore(0)
    workers = []
    try:
        for index in range(2):
            name = f'io_exit_{os.getpid()}_{index}'
            peer, endpoint = ctx.Pipe()
            stop = ctx.Semaphore(0)
            child = ctx.Process(target=abandon_io, args=(endpoint, name, ready, stop, depth))
            with endpoint:
                child.start()
            workers.append((child, peer, stop, name))
        for _ in workers:
            assert ready.acquire(timeout=8), 'pending reads not established'
        forced = iteration % 2
        workers[1 - forced][2].release()
        workers[forced][0].terminate()
        for index, (child, peer, _, name) in enumerate(workers):
            child.join(8)
            expected = -15 if index == forced else 73
            assert child.exitcode == expected, (expected, child.exitcode)
            assert wait([peer], 5) == [peer], 'pipe still held after child exit'
            try:
                peer.recv_bytes()
            except EOFError:
                pass
            else:
                raise AssertionError('expected EOF after owner exit')
            fresh = SharedMemory(name, create=True, size=4096)
            try:
                assert fresh.buf[0] == 0
            finally:
                fresh.close()
    finally:
        for child, peer, _, _ in workers:
            if child.is_alive():
                child.kill()
                child.join(5)
            child.close()
            peer.close()


def share_port(control, creator, depth):
    import _overlapped as ov

    reader, writer = mp.Pipe()
    if creator:
        port = ov.CreateIoCompletionPort(reader.fileno(), 0, 41, 0)
        control.send(port)
    else:
        port = control.recv()
        assert ov.CreateIoCompletionPort(reader.fileno(), port, 41, 0) == port
    pending = [ov.Overlapped(0) for _ in range(depth)]
    for request in pending:
        request.ReadFile(reader.fileno(), 64)
    assert all(request.pending for request in pending)
    control.send('ready')
    assert control.recv() == 'post'
    ov.PostQueuedCompletionStatus(port, 7, 42, 99)
    control.send('posted')
    assert control.recv() == 'exit'
    os._exit(73)


def shared_io(ctx, iteration, depth):
    import _overlapped as ov
    import _winapi as win

    creator = bool(iteration & 1)
    forced = bool(iteration & 2)
    control, remote = ctx.Pipe()
    child = ctx.Process(target=share_port, args=(remote, creator, depth))
    with remote:
        child.start()
    reader, writer = ctx.Pipe()
    port = None
    try:
        current = win.GetCurrentProcess()
        if creator:
            port = win.DuplicateHandle(child.sentinel, control.recv(), current, 0, False, win.DUPLICATE_SAME_ACCESS)
            assert ov.CreateIoCompletionPort(reader.fileno(), port, 43, 0) == port
        else:
            port = ov.CreateIoCompletionPort(reader.fileno(), 0, 43, 0)
            control.send(win.DuplicateHandle(current, port, child.sentinel, 0, False, win.DUPLICATE_SAME_ACCESS))
        assert control.recv() == 'ready'
        reads = [ov.Overlapped(0) for _ in range(depth)]
        for request in reads:
            request.ReadFile(reader.fileno(), 64)
        control.send('post')
        assert control.recv() == 'posted'
        if forced:
            child.terminate()
        else:
            control.send('exit')
        child.join(8)
        assert child.exitcode == (-15 if forced else 73), child.exitcode
        # A packet queued before exit survives, and the parent's requests
        # must still be pending on the same port, including its wait event.
        assert ov.GetQueuedCompletionStatus(port, 5000) == (0, 7, 42, 99)
        assert all(request.pending for request in reads)
        expected = {request.address: request for request in reads}
        for _ in reads:
            writer.send_bytes(b'alive')
            packet = ov.GetQueuedCompletionStatus(port, 5000)
            assert packet and packet[:3] == (0, 5, 43), packet
            assert expected.pop(packet[3]).getresult() == b'alive'
        assert not expected
        again = ov.Overlapped(0)
        again.ReadFile(reader.fileno(), 64)
        again.cancel()
        assert ov.GetQueuedCompletionStatus(port, 5000) == (995, 0, 43, again.address)
        assert ov.GetQueuedCompletionStatus(port, 0) is None
    finally:
        if child.is_alive():
            child.kill()
            child.join(5)
        child.close()
        control.close()
        reader.close()
        writer.close()
        if port is not None:
            win.CloseHandle(port)


def consume_packets(control, depth):
    import _overlapped as ov

    port = control.recv()
    assert ov.GetQueuedCompletionStatus(port, 0) is None
    control.send('ready')
    packets = []
    for _ in range(depth):
        packet = ov.GetQueuedCompletionStatus(port, 5000)
        assert packet is not None, 'missing completion'
        packets.append(packet)
    control.send(packets)


def consume_batches(control, depth):
    import ctypes as ct

    class Entry(ct.Structure):
        _fields_ = [('key', ct.c_size_t), ('address', ct.c_size_t),
                    ('status', ct.c_size_t), ('size', ct.c_uint32)]

    take = ct.WinDLL('kernel32', use_last_error=True).GetQueuedCompletionStatusEx
    take.argtypes = (ct.c_void_p, ct.POINTER(Entry), ct.c_uint32,
                     ct.POINTER(ct.c_uint32), ct.c_uint32, ct.c_int)
    port = control.recv()
    entries = (Entry * 17)()

    def dequeue(limit, timeout):
        count = ct.c_uint32(0)
        if not take(port, entries, limit, ct.byref(count), timeout, False):
            error = ct.get_last_error()
            assert error == 258 and not count.value, (error, count.value)
            return []
        assert 0 < count.value <= limit
        return [(e.status, e.size, e.key, e.address) for e in entries[:count.value]]

    assert not dequeue(1, 0)
    control.send('ready')
    assert control.recv() == 'drain'
    packets = []
    while len(packets) < depth:
        limit = min(len(entries), depth - len(packets))
        batch = dequeue(limit, 5000)
        # The full burst is queued before release; every consumer has a
        # fixed quota. Verify contiguous FIFO slices, including a short tail.
        assert len(batch) == limit
        assert all(b[1] == a[1] + 1 for a, b in zip(batch, batch[1:]))
        packets.extend(batch)
    control.send(packets)
    assert control.recv() == 'wait'
    control.send('waiting')
    control.send(dequeue(1, 200))


def cancel_among_waiters(ctx, port, active):
    import _overlapped as ov

    reader, writer = ctx.Pipe()
    with reader, writer:
        assert ov.CreateIoCompletionPort(reader.fileno(), port, 71, 0) == port
        request = ov.Overlapped(0)
        request.ReadFile(reader.fileno(), 64)
        assert request.pending
        for _, control in active:
            control.send('wait')
        for _, control in active:
            assert control.recv() == 'waiting'
        # Four one-entry waits share a cancellation and a successful post.
        # The two losing consumers must time out without taking stale entries.
        request.cancel()
        ov.PostQueuedCompletionStatus(port, 9, 72, 1)
        results = [control.recv() for _, control in active]
        assert results.count([]) == 2, results
        assert [(0xc0000120, 0, 71, request.address)] in results, results
        assert [(0, 9, 72, 1)] in results, results
        assert not request.pending


def consumers(ctx, iteration, depth, batched):
    import _overlapped as ov
    import _winapi as win

    port = ov.CreateIoCompletionPort(ov.INVALID_HANDLE_VALUE, 0, 0, 0)
    workers = []
    try:
        for _ in range(4):
            control, remote = ctx.Pipe()
            target = consume_batches if batched else consume_packets
            child = ctx.Process(target=target, args=(remote, depth))
            with remote:
                child.start()
            workers.append((child, control))
            control.send(win.DuplicateHandle(win.GetCurrentProcess(), port, child.sentinel,
                                             0, False, win.DUPLICATE_SAME_ACCESS))
        for _, control in workers:
            assert control.poll(5) and control.recv() == 'ready'
        active = workers.copy()
        if not batched:
            # Terminate an empty-queue waiter, not an owner of a delivered packet.
            victim, _ = active.pop(iteration % len(workers))
            victim.terminate()
            victim.join(5)
            assert victim.exitcode == -15, victim.exitcode
        expected = set()
        for i in range(len(active) * depth):
            key = (iteration + 1) << 32 | i
            ov.PostQueuedCompletionStatus(port, i, key, i + 1)
            expected.add((0, i, key, i + 1))
        if batched:
            for _, control in active:
                control.send('drain')
        for child, control in active:
            assert control.poll(8), 'consumer stalled'
            for packet in control.recv():
                assert packet in expected, ('duplicate or unexpected packet', packet)
                expected.remove(packet)
        if batched:
            cancel_among_waiters(ctx, port, active)
        for child, _ in active:
            child.join(5)
            assert child.exitcode == 0, child.exitcode
        assert not expected and ov.GetQueuedCompletionStatus(port, 0) is None
    finally:
        for child, control in workers:
            if child.is_alive():
                child.kill()
                child.join(5)
            child.close()
            control.close()
        win.CloseHandle(port)


def checkpoint(i, manager):
    gc.collect()
    assert mp.active_children() == ([manager._process] if manager else [])
    assert threading.active_count() == 1, threading.enumerate()
    print('IDLE', i, flush=True)
    assert sys.stdin.readline().strip() == 'next'


if __name__ == '__main__':
    ctx = mp.get_context('spawn')
    scenario, count, *options = sys.argv[1:]
    with ctx.Manager() if scenario == 'manager' else nullcontext() as manager:
        values = manager.dict() if manager else None
        if not manager and not options:
            workload = {'pools': pools, 'shm': mappings, 'churn': churn}[scenario]
        for i in range(int(count)):
            if manager:
                clients(ctx, values)
            elif scenario == 'io-exit':
                io_exit(ctx, i, int(options[0]))
            elif scenario == 'shared-io':
                shared_io(ctx, i, int(options[0]))
            elif scenario in ('consumers', 'batches'):
                consumers(ctx, i, int(options[0]), scenario == 'batches')
            else:
                workload(ctx, i)
            checkpoint(i, manager)
    if manager:
        assert manager._process.exitcode == 0
        manager._process.close()
    assert not mp.active_children()
