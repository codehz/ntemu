import os
import subprocess
from contextlib import ExitStack
from runtime import runtime
from with_session import private_instance
from paths import NTEMU, fixture

with ExitStack() as stack:
    guests = []
    for port, other in ((8181, 8282), (8282, 8181)):
        instance = stack.enter_context(private_instance())
        proxy = f'127.0.0.1:{port}'
        env = dict(os.environ, NTEMU_INSTANCE=instance, http_proxy='http://' + proxy, no_proxy='localhost')
        stack.enter_context(runtime(instance, env=env))
        # The exec caller's conflicting settings must not replace boot policy.
        env['http_proxy'] = f'http://127.0.0.1:{other}'
        child = subprocess.Popen([NTEMU, 'exec', '--instance', instance, '--log', '0', fixture('proxy_isolation')],
                                 env=env, stdout=subprocess.PIPE, text=True)
        stack.enter_context(child)
        stack.callback(child.kill)
        guests.append((proxy, child))
    for expected, child in guests:
        out, _ = child.communicate(timeout=15)
        assert child.returncode == 0 and out.strip() == expected, (child.returncode, out, expected)
        print('proxy isolation:', expected)
