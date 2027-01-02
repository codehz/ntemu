"""Exercise classic controls and automatic UxTheme startup in isolated sessions."""
import os
import select
import subprocess as sp
import uuid
import tempfile
from contextlib import contextmanager
from pathlib import Path
from paths import NTEMU, fixture
from runtime import runtime


instances = tempfile.TemporaryDirectory(dir='/tmp')


def session(mode='light', themed=False, persistent=False):
    env = dict(os.environ, NTEMU_X11_DPI='96', NTEMU_HEADLESS_DPI='96', NTEMU_COLOR_MODE=mode)
    # Keep writable installation copies only for cross-boot scenarios.
    env.pop('NTEMU_INSTANCE', None)
    if persistent:
        env['NTEMU_INSTANCE'] = str(Path(instances.name) / f'theme-{uuid.uuid4().hex}')
    env.setdefault('NTEMU_DISPLAY', 'headless')
    env.pop('NTEMU_THEME', None)
    env.pop('NTEMU_FRAME', None)
    if themed:
        env['NTEMU_THEME'] = '1'
    return env


base = [NTEMU, 'run', '--ephemeral', '--log', '0']
consumer = base + [fixture('user_theme')]


def run(env, cmd):
    result = sp.run(cmd, env=env, text=True, stdout=sp.PIPE, timeout=40)
    if result.returncode:
        raise RuntimeError(f'{cmd}: exit {result.returncode}: {result.stdout}')
    return result.stdout


def expect(proc, line, timeout=10):
    if not select.select([proc.stdout], [], [], timeout)[0]:
        raise TimeoutError(f'waiting for {line}')
    actual = proc.stdout.readline().strip().decode()
    if actual != line:
        raise RuntimeError(f'expected {line!r}, got {actual!r}')


@contextmanager
def watch(env, option, ready):
    instance = env['NTEMU_INSTANCE']
    command = [NTEMU, 'exec', '--instance', instance, '--log', '0']
    probe = command + [fixture('user_theme')]
    with runtime(instance, env=env), sp.Popen(probe + [option], env=env, stdout=sp.PIPE, bufsize=0) as proc:
        try:
            expect(proc, ready, timeout=40)
            yield proc, command, probe
            if proc.wait(timeout=10):
                raise RuntimeError(f'{option} failed: exit {proc.returncode}')
        finally:
            if proc.poll() is None:
                proc.kill()


# Windows 26300.10251 GdiDrawStream replay of the original Aero 13x66 atlas,
# margins 6/6/5/5, flags 5, 96 DPI. Includes alpha and all background pixels.
reference = ('f2b02d1334062792', '6eeb8c7d5a460269', 'c27d4a0a9b891470',
             '4f5d993016142ba6', '446d1f9054dcd901')
expected = ''.join(f'state={i} fnv1a64={h}\n' for i, h in enumerate(reference, 1)) + 'user_theme ok\n'

if run(session(), consumer + ['--classic']) != 'user_theme classic ok\n':
    raise RuntimeError('expected classic initial state')

seamless = base + [fixture('user_seamless')]
for themed, frame, arg in [(False, 'composited', []), (True, 'basic', ['--aero']),
                            (True, 'unknown', ['--aero']), (True, 'composited', ['--composited'])]:
    env = dict(session(themed=themed), NTEMU_DISPLAY='headless', NTEMU_FRAME=frame)
    print(frame, run(env, seamless + arg), end='')

for dpi in (96, 120, 144, 168, 192, 240, 288, 384):
    arrows = dict(session(themed=True), NTEMU_DISPLAY='headless', NTEMU_HEADLESS_DPI=str(dpi))
    if run(arrows, consumer + ['--arrows']) != f'arrow pixels ok ({dpi} DPI)\n':
        raise RuntimeError(f'offscreen scrollbar arrow pixels failed at {dpi} DPI')
    print(f'light/dark scrollbar arrow pixels ok ({dpi} DPI)')
    if dpi in (120, 144, 192):
        if run(arrows, consumer + ['--glyphs']) != 'glyphs ok\n':
            raise RuntimeError(f'native glyph pixels failed at {dpi} DPI')
        print(f'native glyph pixels ok ({dpi} DPI)')
    for mode, arg in [('light', '--caption'), ('dark', '--caption-dark')]:
        env = dict(session(mode, themed=True), NTEMU_DISPLAY='headless', NTEMU_HEADLESS_DPI=str(dpi),
                   NTEMU_FRAME='composited')
        if run(env, consumer + [arg]) != 'caption pixels ok\n':
            raise RuntimeError(f'{mode} caption pixels failed at {dpi} DPI')
    print(f'light/dark caption pixels ok ({dpi} DPI)')
    if dpi in (96, 144, 192):
        for mode in ('light', 'dark'):
            env = dict(session(mode, themed=True), NTEMU_DISPLAY='headless', NTEMU_HEADLESS_DPI=str(dpi))
            output = run(env, base + [fixture('user_common6'), '--edit'])
            if output != f'Edit {dpi} DPI ok\n':
                raise RuntimeError(f'{mode} Edit {dpi} geometry and borders: {output!r}')
        print(f'light/dark Edit borders ok ({dpi} DPI)')
    if dpi in (96, 192):
        for mode in ('light', 'dark'):
            env = dict(session(mode, themed=True), NTEMU_DISPLAY='headless', NTEMU_HEADLESS_DPI=str(dpi))
            for exe in ('user_scroll', 'user_scroll6'):
                output = run(env, base + [fixture(exe), '--arrow-size'])
                if output != f'arrow-size {dpi} DPI\nuser_scroll ok\n':
                    raise RuntimeError(f'{exe} {mode} {dpi} arrow bounds: {output!r}')
        print(f'light/dark window arrows ok ({dpi} DPI, default and v6 manifests)')

light = session(themed=True, persistent=True)
with watch(light, '--watch', 'watching') as (watcher, base, consumer):
    print(run(light, consumer + ['--immersive']), end='')
    with sp.Popen(consumer + ['--first'], env=light, text=True, stdout=sp.PIPE) as first:
        try:
            second = run(light, consumer + ['--second'])
            output = first.communicate(timeout=40)[0]
            if first.returncode or output != expected or second != expected:
                raise RuntimeError(f'Windows replay mismatch: {output!r} vs {second!r}')
            print(output, end='')
        finally:
            if first.poll() is None:
                first.kill()
    if run(light, base + [fixture('user_common6'), '--aero']) != 'user_common ok\n':
        raise RuntimeError('themed common controls failed')
    print('user_common6 Aero ok')
    print(run(light, base + [fixture('user_scroll'), '--aero']), end='')
    print(run(light, base + [fixture('user_scroll6'), '--aero']), end='')
    print(run(light, base + [fixture('user_menu'), '--aero']), end='')
    print(run(light, base + [fixture('user_seamless'), '--aero']), end='')

    run(light, consumer + ['--contrast-on'])
    expect(watcher, 'high contrast')
    run(light, consumer + ['--high-contrast'])
    run(light, consumer + ['--contrast-off'])
    for line in expected.splitlines()[:-1]:
        expect(watcher, line)
    expect(watcher, 'restored')
    run(light, consumer + ['--contrast-on'])
    expect(watcher, 'high contrast')
    print('live Aero -> high contrast -> Aero -> high contrast ok')

    print(run(light, consumer + ['--high-contrast']), end='')
    run(light, consumer + ['--registered'])
    run(light, consumer + ['--finish'])

# A classic restart no longer has a session registration or a visual style.
classic = dict(light, NTEMU_THEME='0')
with runtime(classic['NTEMU_INSTANCE'], env=classic):
    if run(classic, consumer + ['--classic']) != 'user_theme classic ok\n':
        raise RuntimeError('classic restart failed')
    for control in ('user_common', 'user_common6'):
        print(run(classic, base + [fixture(control)]), end='')

base = [NTEMU, 'run', '--ephemeral', '--log', '0']
consumer = base + [fixture('user_theme')]
preference = session(themed=True)
print(run(preference, consumer + ['--app-preference']), end='')

for mode in ('dark', 'high-contrast'):
    if run(session(mode), consumer + ['--' + mode]) != 'palette ok\n':
        raise RuntimeError(f'{mode} system colors failed')
    print(mode, 'palette ok')

for mode, arg in [('light', '--pixels'), ('dark', '--pixels'), ('dark', '--pixels-dark')]:
    for frame in ('basic', 'composited'):
        env = dict(session(mode, themed=True), NTEMU_DISPLAY='headless', NTEMU_HEADLESS_DPI='192', NTEMU_FRAME=frame)
        if run(env, base + [fixture('user_menu'), arg]) != 'menu pixels ok\n':
            raise RuntimeError(f'{mode} {frame} {arg} popup pixels failed')
        print(mode, frame, arg, 'menu pixels ok')

dark = dict(session('dark', themed=True, persistent=True), NTEMU_DISPLAY='headless', NTEMU_FRAME='composited')
socket = Path(dark['NTEMU_INSTANCE']) / 'control.sock'
# Start with a real dark preference, so writing light is an actual change.
run(dark, [NTEMU, 'run', '--log', '0', fixture('user_theme'), '--set-dark'])
with watch(dark, '--watch-colors', 'watching colors') as (watcher, base, consumer):
    seamless = base + [fixture('user_seamless')]
    if not socket.is_socket():
        raise RuntimeError(f'missing active server socket: {socket}')
    # A later client cannot override the session's frame preference.
    print(run(dict(dark, NTEMU_FRAME='basic'), seamless + ['--composited']), end='')
    print(run(dark, consumer + ['--native-dark']), end='')
    if run(dark, base + [fixture('user_common6'), '--aero']) != 'user_common ok\n':
        raise RuntimeError('application control theme policy failed')
    print('default and explicit application theme policies ok')
    for mode in ('light', 'high-contrast', 'dark'):
        run(dark, consumer + ['--contrast-on' if mode == 'high-contrast' else '--set-' + mode])
        expect(watcher, 'colors ok')
        if mode != 'dark':
            print(run(dark, seamless + ([] if mode == 'high-contrast' else ['--composited'])), end='')
print('live dark -> light -> high contrast -> dark and pre-dispatch control state ok')

if socket.exists():
    raise RuntimeError(f'themed runtime left control socket: {socket}')
print('themed runtime shutdown ok')
