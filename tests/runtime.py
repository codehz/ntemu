"""Own foreground runtimes for scenarios with multiple clients per boot."""
from contextlib import contextmanager, ExitStack
import os
from pathlib import Path
import subprocess
import tempfile
import time

from paths import NTEMU


def disable_themes(instance):
    """Prepare an isolated classic desktop before its next cold login."""
    env = dict(os.environ, NTEMU_DISPLAY='headless')
    subprocess.run([NTEMU, 'run', '--instance', instance, '--log', '0', 'sc.exe',
                    'config', 'Themes', 'start=', 'disabled'], env=env, check=True,
                   stdout=subprocess.PIPE, timeout=20)


def ps(instance, ntemu=NTEMU) -> dict[int, tuple[int, int, str]]:
    """Map each live NT PID to (parent NT PID, Linux host PID, image)."""
    result = subprocess.run([ntemu, 'ps', '--instance', instance], check=True,
                            stdout=subprocess.PIPE, timeout=10)
    processes = {}
    for row in result.stdout.splitlines()[1:]:
        pid, parent, host, image = row.split(b'\t', 3)
        processes[int(pid)] = int(parent), int(host), os.fsdecode(image)
    return processes


def _stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            raise


@contextmanager
def runtime(instance, *, root=None, env=None, ntemu=NTEMU, stderr=None, contenders=1,
            expected_exit=0):
    """Yield the ready Popen with a seekable .log; reap only our processes.

    Supply a fresh w+b file as stderr to keep diagnostics after exit. Read with
    os.pread while the runtime owns the write offset. Contenders race first use.
    For a nonzero expected_exit, the caller causes the exit and stale sockets
    are allowed. The child is still reaped and its exact status checked.
    """
    instance = Path(instance)
    if root is None:
        root = (os.environ if env is None else env).get('NTEMU_ROOT') or 'rootfs'
    args = [Path(ntemu).with_name('ntemu-runtime'), '--instance', instance, '--root', root]
    if stderr is not None and contenders != 1:
        raise ValueError('each contender needs its own log')
    with ExitStack() as stack:
        pending = {}
        for _ in range(contenders):
            log = stderr if stderr is not None else stack.enter_context(tempfile.TemporaryFile())
            proc = subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL, stderr=log)
            stack.callback(_stop, proc)
            proc.log = log
            pending[proc] = 0
        deadline = time.monotonic() + 90
        owner = None
        marker = b'Runtime ready:'
        while pending:
            for proc, offset in list(pending.items()):
                status = proc.poll()
                fd = proc.log.fileno()
                end = os.fstat(fd).st_size
                data = os.pread(fd, end - offset, offset)
                if status is not None or time.monotonic() >= deadline:
                    tail = os.pread(fd, 8192, max(0, end - 8192))
                    if status != 1 or b'cannot acquire instance' not in tail:
                        raise RuntimeError(f'boot failed or timed out ({status}): {instance}: {tail!r}')
                elif marker in data:
                    if owner is not None:
                        raise RuntimeError(f'multiple owners for {instance}')
                    owner = proc
                else:
                    pending[proc] = max(0, end - len(marker) + 1)
                    continue
                del pending[proc]
            if pending:
                time.sleep(.05)
        if owner is None:
            raise RuntimeError(f'failed to acquire {instance}')
        yield owner
        if expected_exit == 0:
            owner.terminate()
        if owner.wait(timeout=30) != expected_exit:
            raise RuntimeError(f'runtime exited {owner.returncode}, expected {expected_exit}: {instance}')
        if expected_exit != 0:
            return
        for name in ('control.sock', 'kernel.sock'):
            if (instance / name).exists():
                raise RuntimeError(f'runtime left {instance / name}')
