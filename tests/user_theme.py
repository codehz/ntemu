"""Exercise the original v6 controls and UxTheme in one isolated server."""
import os
import select
import subprocess as sp
import uuid
from pathlib import Path


env = dict(os.environ, NTEMU_SERVER=str(Path('build').resolve() / f'theme-{uuid.uuid4().hex}.sock'),
           NTEMU_X11_DPI='96')
env['NTEMU_COLOR_MODE'] = 'light'
env.setdefault('NTEMU_DISPLAY', 'headless')
base = ['build/ntemu', '--log', '0']
publisher = base + ['build/nttheme.exe']
consumer = base + ['build/tests/user_theme.exe']


def run(cmd):
    result = sp.run(cmd, env=env, text=True, stdout=sp.PIPE, timeout=40)
    if result.returncode:
        raise RuntimeError(f'{cmd}: exit {result.returncode}: {result.stdout}')
    return result.stdout


def expect(proc, line):
    if not select.select([proc.stdout], [], [], 10)[0]:
        raise TimeoutError(f'waiting for {line}')
    actual = proc.stdout.readline().strip()
    if isinstance(actual, bytes):
        actual = actual.decode()
    if actual != line:
        raise RuntimeError(f'expected {line!r}, got {actual!r}')


# Windows 26300.10251 GdiDrawStream replay of the original Aero 13x66 atlas,
# margins 6/6/5/5, flags 5, 96 DPI. Includes alpha and all background pixels.
reference = ('f2b02d1334062792', '6eeb8c7d5a460269', 'c27d4a0a9b891470',
             '4f5d993016142ba6', '446d1f9054dcd901')
expected = ''.join(f'state={i} fnv1a64={h}\n' for i, h in enumerate(reference, 1)) + 'user_theme ok\n'

if run(consumer + ['--classic']) != 'user_theme classic ok\n':
    raise RuntimeError('expected classic initial state')
with sp.Popen(publisher, env=env, text=True, stdout=sp.PIPE) as process:
    try:
        if not select.select([process.stdout], [], [], 30)[0]:
            raise TimeoutError('theme publisher')
        line = process.stdout.readline()
        if line != 'Aero ready\n':
            raise RuntimeError(f'theme publisher failed: {line}')
        print(run(consumer + ['--immersive']), end='')
        with sp.Popen(consumer + ['--first'], env=env, text=True, stdout=sp.PIPE) as first:
            try:
                second = run(consumer + ['--second'])
                output = first.communicate(timeout=40)[0]
                if first.returncode or output != expected or second != expected:
                    raise RuntimeError(f'Windows replay mismatch: {output!r} vs {second!r}')
                print(output, end='')
            finally:
                if first.poll() is None:
                    first.kill()
        if run(base + ['build/tests/user_common6.exe', '--aero']) != 'user_common ok\n':
            raise RuntimeError('themed common controls failed')
        print('user_common6 Aero ok')
        print(run(base + ['build/tests/user_menu.exe']), end='')
        with sp.Popen(consumer + ['--watch'], env=env, stdout=sp.PIPE, bufsize=0) as watcher:
            try:
                expect(watcher, 'watching')
                run(publisher + ['--classic'])
                expect(process, 'Classic ready')
                expect(watcher, 'classic')
                run(consumer + ['--classic'])
                run(publisher + ['--aero'])
                expect(process, 'Aero ready')
                for line in expected.splitlines()[:-1]:
                    expect(watcher, line)
                expect(watcher, 'restored')
                run(publisher + ['--stop'])
                if process.wait(timeout=10):
                    raise RuntimeError('publisher shutdown failed')
                expect(watcher, 'classic')
                if watcher.wait(timeout=10):
                    raise RuntimeError('watcher shutdown failed')
                print('live Aero -> classic -> Aero -> stopped ok')
            finally:
                if watcher.poll() is None:
                    watcher.kill()
    finally:
        if process.poll() is None:
            process.kill()

classic = run(consumer + ['--classic'])
if classic != 'user_theme classic ok\n':
    raise RuntimeError(f'classic fallback failed: {classic!r}')
print(classic, end='')
for control in ('user_common', 'user_common6'):
    print(run(base + [f'build/tests/{control}.exe']), end='')

for mode in ('dark', 'high-contrast'):
    env.update(NTEMU_COLOR_MODE=mode, NTEMU_SERVER=str(Path('build').resolve() / f'{uuid.uuid4().hex}.sock'))
    if run(consumer + ['--' + mode]) != 'palette ok\n':
        raise RuntimeError(f'{mode} system colors failed')
    print(mode, 'palette ok')
    if mode == 'dark':
        with sp.Popen(publisher, env=env, stdout=sp.PIPE) as process:
            try:
                expect(process, 'Aero ready')
                print(run(consumer + ['--native-dark']), end='')
                if run(base + ['build/tests/user_common6.exe', '--aero']) != 'user_common ok\n':
                    raise RuntimeError('immersive controls failed')
                print('immersive Explorer and application override ok')
                with sp.Popen(consumer + ['--watch-colors'], env=env, stdout=sp.PIPE, bufsize=0) as watcher:
                    try:
                        expect(watcher, 'watching colors')
                        for cmd, label in [('light', 'Light'), ('high-contrast', 'High contrast'), ('dark', 'Dark')]:
                            run(publisher + ['--' + cmd])
                            expect(process, label + ' ready')
                            expect(watcher, 'colors ok')
                        if watcher.wait(timeout=10):
                            raise RuntimeError('palette watcher failed')
                        print('live dark -> light -> high contrast -> dark ok')
                    finally:
                        if watcher.poll() is None:
                            watcher.kill()
                run(publisher + ['--stop'])
                if process.wait(timeout=10):
                    raise RuntimeError('dark publisher shutdown failed')
            finally:
                if process.poll() is None:
                    process.kill()
