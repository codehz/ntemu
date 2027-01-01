"""Compile, link and run a CRT-free PE using only Windows tools."""
from pathlib import Path
import subprocess
import tempfile
from paths import NTEMU

llvm = Path('.work/llvm-mingw-20250613-ucrt-x86_64')
clang = llvm / 'bin/clang-20.exe'
lld = llvm / 'bin/ld.lld.exe'
kernel32 = llvm / 'x86_64-w64-mingw32/lib/libkernel32.a'


def windows(path):
    return 'Z:' + str(path.resolve()).replace('/', '\\')


def run(exe, *args, code=0, timeout=60):
    if not exe.is_file():
        raise SystemExit(f'Missing {exe}; install tools with scripts/fetch_toolchain.sh')
    result = subprocess.run([NTEMU, 'run', '--log', '0', exe, *args],
                            capture_output=True, timeout=timeout)
    if result.returncode != code:
        raise SystemExit(f'{exe} exit {result.returncode}, expected {code}: '
                         f'{result.stdout!r} {result.stderr!r}')
    return result.stdout


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as tmp:
        obj = windows(Path(tmp) / 'hello.obj')
        exe = Path(tmp) / 'hello.exe'
        run(clang, '--target=x86_64-w64-mingw32', '-c', windows(Path('tools/hello.c')), '-o', obj)
        run(lld, '-flavor', 'link', '/entry:mainCRTStartup', '/subsystem:console',
            '/nodefaultlib', obj, windows(kernel32), '/out:' + windows(exe))
        if run(exe) != b'hello world\n':
            raise SystemExit('Incorrect output from compiled hello.exe')
        print('PASS Windows Clang, LLD and generated hello.exe')
