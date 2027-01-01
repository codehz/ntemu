"""Exercise Windows CMake GUI on a fresh Ninja cache. No compiler required."""
import os
from pathlib import Path
import subprocess
import tempfile
from paths import BUILD, NTEMU
from runtime import runtime


def windows(path):
    return 'Z:' + path.resolve().as_posix()


def main():
    tools = Path('.work/cmake-3.31.8-windows-x86_64/bin')
    ninja = Path('.work/ninja/ninja.exe')
    for exe in (tools / 'cmake.exe', tools / 'cmake-gui.exe', ninja):
        if not exe.is_file():
            raise SystemExit(f'Missing {exe}')
    work = Path(tempfile.mkdtemp(prefix='gui-', dir=BUILD))
    out = work / 'out'
    source = work / 'CMakeLists.txt'
    project = '''cmake_minimum_required(VERSION 3.20)
project(Desktop NONE)
option(SHOW_DETAILS "Include detailed output" OFF)
'''
    source.write_text(project)
    instance = work / 'instance'
    command = [NTEMU, 'exec', '--instance', instance, '--log', '0']
    with runtime(instance, env=dict(os.environ, NTEMU_DISPLAY='x11')):
        subprocess.run([*command, tools / 'cmake.exe', '-S', windows(work), '-B', windows(out),
                        '-G', 'Ninja', '-DCMAKE_MAKE_PROGRAM:FILEPATH=' + windows(ninja)], check=True)
        # The CLI seeds only the generator/cache. The GUI must process the new rules.
        source.write_text(project + '''file(WRITE "${CMAKE_BINARY_DIR}/configured.txt" "${SHOW_DETAILS}")
file(GENERATE OUTPUT "${CMAKE_BINARY_DIR}/generated.txt" CONTENT "${SHOW_DETAILS}")
add_custom_target(desktop_result)
''')
        print(f'{out}: search for show, check SHOW_DETAILS, Configure, Generate, close.', flush=True)
        subprocess.run([*command, tools / 'cmake-gui.exe', windows(out)], check=True)
    for marker in ('configured.txt', 'generated.txt'):
        if not (out / marker).is_file() or (out / marker).read_text().strip() != 'ON':
            raise SystemExit(f'Expected {marker} with SHOW_DETAILS enabled')
    if 'desktop_result' not in (out / 'build.ninja').read_text():
        raise SystemExit('Missing generated Ninja target')
    print('cmake-gui ok')


if __name__ == '__main__':
    main()
