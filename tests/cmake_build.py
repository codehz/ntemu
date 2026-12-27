"""Build an upstream project with Windows CMake, Ninja and LLVM-MinGW."""
from pathlib import Path

from llvm_compat import llvm, run


def windows(path):
    # CMake interpolates these paths into quoted scripts, including RC detection.
    return 'Z:' + path.resolve().as_posix()


cmake = Path('.work/cmake-3.31.8-windows-x86_64/bin/cmake.exe')
ninja = Path('.work/ninja/ninja.exe')
tools = {'C_COMPILER': 'clang', 'CXX_COMPILER': 'clang++', 'RC_COMPILER': 'windres',
         'AR': 'llvm-ar', 'RANLIB': 'llvm-ranlib'}
flags = [f'-DCMAKE_{key}={windows(llvm / "bin" / (name + ".exe"))}' for key, name in tools.items()]


def build(source, directory, *options, target=None):
    print('Building', source.name, flush=True)
    run(cmake, '-S', windows(source), '-B', windows(directory), '-G', 'Ninja',
        '-DCMAKE_MAKE_PROGRAM=' + windows(ninja), *flags, *options)
    targets = ['--target', target] if target else []
    run(cmake, '--build', windows(directory), '--parallel', '4', *targets, timeout=240)
