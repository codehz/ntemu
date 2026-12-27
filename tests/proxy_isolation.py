import os
import subprocess
import tempfile

with tempfile.TemporaryDirectory() as tmp:
    guests = []
    for port in (8181, 8282):
        proxy = f'127.0.0.1:{port}'
        env = dict(os.environ, NTEMU_SERVER=tmp + '/server', http_proxy='http://' + proxy, no_proxy='localhost')
        child = subprocess.Popen(['./build/ntemu', '--log', '0', 'build/tests/proxy_isolation.exe'],
                                 env=env, stdout=subprocess.PIPE, text=True)
        guests.append((proxy, child))
    for expected, child in guests:
        out, _ = child.communicate(timeout=15)
        assert child.returncode == 0 and out.strip() == expected, (child.returncode, out, expected)
        print('proxy isolation:', expected)
