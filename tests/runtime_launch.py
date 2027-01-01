"""Exercise real CLI clients against a private foreground runtime."""
import os
from pathlib import Path
import select
import subprocess as sp
import tempfile
import time

from paths import BUILD, NTEMU, fixture


ROOT = Path(os.environ.get('NTEMU_ROOT') or 'rootfs').resolve()
CMD = r'C:\Windows\System32\cmd.exe'


def read_until(stream, marker, timeout):
    deadline = time.monotonic() + timeout
    data = bytearray()
    while marker not in data:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([stream], [], [], remaining)[0]:
            raise TimeoutError(f'Waiting for {marker!r}: {data!r}')
        chunk = os.read(stream.fileno(), 4096)
        if not chunk:
            raise RuntimeError(f'EOF before {marker!r}: {data!r}')
        data.extend(chunk)
    return bytes(data)


def exercise(instance, env):
    caller = dict(env, LINUX_CALLER_ONLY='not-a-guest-variable')

    def command(op, *args):
        return [NTEMU, op, '--instance', instance, *args]

    def cli(op, *args, want=0):
        result = sp.run(command(op, *args), env=caller, stdin=sp.DEVNULL,
                        capture_output=True, timeout=30)
        if result.returncode != want:
            raise RuntimeError(result)
        return result.stdout.strip()

    cli('status', want=70)
    assert not instance.exists(), 'status initialized a missing instance'
    cli('instance', '--root', ROOT, want=70)  # missing subcommand
    sp.run([NTEMU, 'instance', 'create', '--instance', instance, '--root', ROOT],
           env=env, check=True, timeout=60)
    assert (instance / 'installation').is_file() and not (instance / 'control.sock').exists()
    trace = instance.parent / 'hello.trace'
    assert cli('run', '--log', '2', '--trace', trace, fixture('hello')) == b'hello world'
    assert b'[sys]' in trace.read_bytes()
    cli('run', '--detach', fixture('sleep'), want=70)
    cli('run', '--trace', instance, fixture('sleep'), want=70)
    assert not (instance / 'kernel.sock').exists(), 'failed launch leaked private runtime'

    # Drain runtime diagnostics throughout the test, even during shutdown.
    log = instance.parent / 'runtime.log'
    with log.open('wb') as errors:
        runtime = sp.Popen([BUILD / 'ntemu-runtime', '--instance', instance, '--root', ROOT],
                           env=env, stdin=sp.DEVNULL, stderr=errors, start_new_session=True)
    try:
        deadline = time.monotonic() + 90
        with log.open('rb') as stream:
            while not any(b'Runtime ready:' in line for line in stream):
                if runtime.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError('Runtime did not become ready')
                time.sleep(0.05)
                stream.seek(0)
        cli('status')
        assert not cli('run', fixture('hello'), want=70), 'run joined shared runtime'
        cli('exec', fixture('hello_exit'), want=42)
        hello = cli('exec', fixture('hello'))
        assert hello == b'hello world', hello

        # Keep one client blocked on its own pipe while another starts a child.
        # SET in the inner cmd checks inheritance without outer %FOO% expansion.
        first = sp.Popen(command('exec', '--env', 'FOO=first', CMD, '/d', '/q', '/k', 'set', 'FOO'),
                         env=caller, stdin=sp.PIPE, stdout=sp.PIPE)
        try:
            read_until(first.stdout, b'FOO=first', 30)
            nested = cli('exec', '--env', 'FOO=second', CMD, '/d', '/c',
                         'cmd.exe', '/d', '/c', 'set', 'FOO')
            assert b'FOO=second' in nested.splitlines(), nested
            assert first.poll() is None, 'first client stopped before receiving input'
            out, _ = first.communicate(b'set PIPE_VALUE=from-stdin\r\nset PIPE_VALUE\r\nset FOO\r\nexit 17\r\n',
                                       timeout=30)
            assert first.returncode == 17, (first.returncode, out)
            assert b'PIPE_VALUE=from-stdin' in out and b'FOO=first' in out, out
        finally:
            if first.poll() is None:
                first.kill()
                first.wait()

        variables = cli('exec', CMD, '/d', '/c', 'set').upper().splitlines()
        assert any(line.startswith(b'SYSTEMROOT=') for line in variables)
        assert not any(line.startswith((b'LINUX_CALLER_ONLY=', b'FOO=', b'PIPE_VALUE='))
                       for line in variables), 'host or previous guest environment leaked'

        # A successful detach must return while the guest is still listed.
        cli('exec', '--detach', fixture('sleep'))
        listing = cli('ps')
        assert b'sleep.exe' in listing.lower(), listing
        cli('shutdown')
        assert not (instance / 'kernel.sock').exists() and not (instance / 'control.sock').exists()
        code = runtime.wait(timeout=30)
        assert code == 0, code
        cli('status', want=70)
    except BaseException:
        print(log.read_text(errors='replace'), flush=True)
        raise
    finally:
        if runtime.poll() is None:
            runtime.terminate()
            try:
                runtime.wait(timeout=10)
            except sp.TimeoutExpired:
                runtime.kill()
                runtime.wait()


with tempfile.TemporaryDirectory(prefix='ntemu-launch-', dir='/tmp') as tmp:
    env = dict(os.environ, XDG_RUNTIME_DIR=tmp, XDG_STATE_HOME=str(Path(tmp) / 'state'))
    for key in ('NTEMU_INSTANCE', 'NTEMU_SERVER', 'NTEMU_ROOT', 'LINUX_CALLER_ONLY', 'FOO', 'PIPE_VALUE'):
        env.pop(key, None)
    exercise(Path(tmp) / 'instance', env)
    ephemeral = Path(tmp) / 'temporary'
    ephemeral.mkdir()
    result = sp.run([NTEMU, 'run', '--ephemeral', '--root', ROOT, '--log', '0', fixture('hello')],
                    env=dict(env, TMPDIR=str(ephemeral)), capture_output=True, timeout=60)
    assert (result.returncode, result.stdout.strip(), result.stderr) == (0, b'hello world', b''), result
    assert not list(ephemeral.iterdir()), 'ephemeral instance left files behind'
    print('PASS foreground runtime, independent launches, detach and shutdown')
