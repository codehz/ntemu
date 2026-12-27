"""Configure and build the C++ project with Windows CMake and Ninja."""
from pathlib import Path
import tempfile

from cxx_toolchain import check, cxx, source
from llvm_compat import run, windows

cmake = Path('.work/cmake-3.31.8-windows-x86_64/bin/cmake.exe')
ninja = Path('.work/ninja/ninja.exe')
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    run(cmake, '-S', windows(source), '-B', windows(root), '-G', 'Ninja',
        '-DCMAKE_MAKE_PROGRAM=' + windows(ninja), '-DCMAKE_CXX_COMPILER=' + windows(cxx))
    build = ('--build', windows(root), '--parallel', '2')
    run(cmake, *build)
    check(root)
    if b'no work to do' not in run(cmake, *build):
        raise SystemExit('Unexpected rebuild of unchanged CMake project')
    print('PASS Windows CMake compiler detection, Ninja build, libc++ execution and no-op rebuild')
