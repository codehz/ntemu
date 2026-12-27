import asyncio
import os
import subprocess
import sys
from subprocess import DEVNULL, PIPE, STDOUT

assert sys.platform == 'win32'
python = [sys.executable, '-u', '-c']
child = '''import sys
payload = sys.stdin.buffer.read()
sys.stdout.buffer.write(payload[::-1])
sys.stderr.buffer.write(str(len(payload)).encode())
sys.exit(7)
'''
data = bytes(range(256)) * 2048
with subprocess.Popen([*python, child], stdin=PIPE, stdout=PIPE, stderr=PIPE) as p:
    assert p.communicate(data, timeout=8) == (data[::-1], b'524288')
    assert p.returncode == 7
with subprocess.Popen([*python, child], stdin=DEVNULL, stdout=PIPE, stderr=STDOUT) as p:
    assert p.stdin is None
    assert p.communicate(timeout=5) == (b'0', None) and p.returncode == 7
# A redirected child gets only the STARTUPINFOEX handle list, even if
# another thread has an inheritable writer open during CreateProcess.
import msvcrt
reader, writer = os.pipe()
try:
    handle = msvcrt.get_osfhandle(writer)
    os.set_handle_inheritable(handle, True)
    probe = f'''import os
try:
    inherited = os.get_handle_inheritable({handle})
except OSError:
    inherited = False
assert not inherited
'''
    subprocess.run([*python, probe], stdin=DEVNULL, stdout=DEVNULL, stderr=PIPE, check=True, timeout=5)
finally:
    os.close(writer)
    os.close(reader)
print('PASS Popen')


async def exchange(payload):
    p = await asyncio.create_subprocess_exec(*python, child, stdin=PIPE, stdout=PIPE, stderr=PIPE)
    out, err = await p.communicate(payload)
    assert out == payload[::-1] and err == str(len(payload)).encode()
    assert p.returncode == 7


async def cancel():
    # The child cannot exit until the parent closes stdin or terminates it.
    p = await asyncio.create_subprocess_exec(*python, 'print(42); input()', stdin=PIPE, stdout=PIPE, stderr=PIPE)
    assert (await p.stdout.readline()).strip() == b'42'
    read = asyncio.create_task(p.stdout.read())
    wait = asyncio.create_task(p.wait())
    await asyncio.sleep(0)
    for task in (read, wait):
        assert task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
        else:
            raise AssertionError('operation not cancelled')
    assert p.returncode is None
    p.kill()
    assert await p.wait() == 1
    assert await p.stdout.read() == await p.stderr.read() == b''
    p.stdin.close()


async def main():
    loop = asyncio.get_running_loop()
    errors = []
    loop.set_exception_handler(lambda loop, context: errors.append(context))
    await asyncio.gather(exchange(data), exchange(data[:3001]), cancel())
    assert not errors, errors


asyncio.run(asyncio.wait_for(main(), 12))
print('PASS asyncio.create_subprocess_exec')
