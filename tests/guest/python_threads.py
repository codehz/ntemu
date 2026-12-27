import asyncio
from concurrent.futures import ThreadPoolExecutor
import contextvars
import sys
import threading

assert sys.platform == 'win32'
print('PASS Windows Python')

main = threading.get_native_id()
local = threading.local()
local.value = 'main'
ready = threading.Event()
release = threading.Event()
results = []


def worker():
    assert not hasattr(local, 'value')
    local.value = 'worker'
    ready.set()
    assert release.wait(5)
    results.append((threading.get_native_id(), local.value))


thread = threading.Thread(target=worker)
thread.start()
assert ready.wait(5)
thread.join(0.01)
assert thread.is_alive()
release.set()
thread.join(5)
assert not thread.is_alive()
assert thread.native_id != main and results == [(thread.native_id, 'worker')]
assert local.value == 'main'
print('PASS threading')

barrier = threading.Barrier(3, timeout=5)


def synchronize(_):
    barrier.wait()
    return threading.get_native_id()


with ThreadPoolExecutor(max_workers=3) as pool:
    ids = set(pool.map(synchronize, range(3)))
    assert len(ids) == 3 and main not in ids
    failed = pool.submit(int, 'invalid')
    assert isinstance(failed.exception(timeout=5), ValueError)
    assert list(pool.map(abs, range(-10, 0))) == list(range(10, 0, -1))
print('PASS ThreadPoolExecutor')

context = contextvars.ContextVar('context')


def transform():
    value = context.get()
    context.set('worker')
    return threading.get_native_id(), value.upper()


async def check_async():
    context.set('caller')
    tid, result = await asyncio.wait_for(asyncio.to_thread(transform), 5)
    assert tid != main and result == 'CALLER'
    assert threading.get_native_id() == main and context.get() == 'caller'


asyncio.run(check_async())
print('PASS asyncio.to_thread')
