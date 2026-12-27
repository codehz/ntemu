"""Build a libc++ DLL and consumer with the Windows clang++ driver."""
from pathlib import Path
import shutil
import tempfile

from llvm_compat import llvm, run, windows

source = Path('tests/toolchain')
cxx = llvm / 'bin/clang++.exe'


def check(root):
    for dll in ('libc++.dll', 'libunwind.dll'):
        shutil.copyfile(llvm / 'bin' / dll, root / dll)
    output = run(root / 'app.exe', windows(root))
    if output.splitlines() != [b'42'] or (root / 'result.txt').read_bytes() != b'42':
        raise SystemExit(f'Incorrect libc++ result: {output!r}')


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        lib = windows(root / 'worker.lib')
        run(cxx, '-std=c++17', '-shared', windows(source / 'worker.cpp'),
            '-o', windows(root / 'worker.dll'), '-Wl,--out-implib,' + lib)
        run(cxx, '-std=c++17', windows(source / 'main.cpp'), lib, '-o', windows(root / 'app.exe'))
        check(root)
        print('PASS Windows libc++ DLL exceptions, threads, futures and filesystem')
