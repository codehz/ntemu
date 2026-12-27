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


def consumers(ctx, iteration, depth):
    import _overlapped as ov
    import _winapi as win

    port = ov.CreateIoCompletionPort(ov.INVALID_HANDLE_VALUE, 0, 0, 0)
    workers = []
    try:
        for _ in range(4):
            control, remote = ctx.Pipe()
            child = ctx.Process(target=consume_packets, args=(remote, depth))
            with remote:
                child.start()
            workers.append((child, control))
            control.send(win.DuplicateHandle(win.GetCurrentProcess(), port, child.sentinel,
                                             0, False, win.DUPLICATE_SAME_ACCESS))
        for _, control in workers:
            assert control.poll(5) and control.recv() == 'ready'
        # No packets have been posted. Kill one waiting consumer before
        # releasing the burst so a successful dequeue cannot be lost to exit.
        victim, _ = workers[iteration % len(workers)]
        victim.terminate()
        victim.join(5)
        assert victim.exitcode == -15, victim.exitcode
        expected = set()
        for i in range((len(workers) - 1) * depth):
            key = (iteration + 1) << 32 | i
            ov.PostQueuedCompletionStatus(port, i, key, i + 1)
            expected.add((0, i, key, i + 1))
        for child, control in workers:
            if child is victim:
                continue
            assert control.poll(8), 'consumer stalled'
            for packet in control.recv():
                assert packet in expected, ('duplicate or unexpected packet', packet)
                expected.remove(packet)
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
            elif scenario == 'consumers':
                consumers(ctx, i, int(options[0]))
            else:
                workload(ctx, i)
            checkpoint(i, manager)
    if manager:
        assert manager._process.exitcode == 0
        manager._process.close()
    assert not mp.active_children()
