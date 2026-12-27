"""Native Windows upstream builds, installation, downstream tests and discovery."""
from pathlib import Path
import shutil
import subprocess
import tempfile

from llvm_compat import llvm, run


def windows(path):
    # CMake interpolates these paths into quoted scripts, including RC detection.
    return 'Z:' + path.resolve().as_posix()


cmake = Path('.work/cmake-3.31.8-windows-x86_64/bin/cmake.exe')
ninja = Path('.work/ninja/ninja.exe')
projects = {
    'zlib': ['-DZLIB_BUILD_EXAMPLES=OFF'],
    'fmt': ['-DFMT_TEST=OFF', '-DFMT_DOC=OFF'],
    'pugixml': [],
    'libuv': ['-DLIBUV_BUILD_TESTS=OFF', '-DLIBUV_BUILD_SHARED=OFF'],
    'Catch2': ['-DCATCH_INSTALL_DOCS=OFF'],
}
tools = {'C_COMPILER': 'clang', 'CXX_COMPILER': 'clang++', 'RC_COMPILER': 'windres',
         'AR': 'llvm-ar', 'RANLIB': 'llvm-ranlib'}
flags = [f'-DCMAKE_{key}={windows(llvm / "bin" / (name + ".exe"))}' for key, name in tools.items()]


def build(source, directory, *options):
    print('Building', source.name, flush=True)
    run(cmake, '-S', windows(source), '-B', windows(directory), '-G', 'Ninja',
        '-DCMAKE_MAKE_PROGRAM=' + windows(ninja), *flags, *options)
    run(cmake, '--build', windows(directory), '--parallel', '4', timeout=240)


with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    prefix = root / 'install'
    sources = root / 'src'
    subprocess.run(['scripts/fetch_projects.sh', str(sources)], check=True)
    for name, options in projects.items():
        directory = root / name
        build(next(sources.glob(name + '-*')), directory,
              '-DCMAKE_INSTALL_PREFIX=' + windows(prefix), *options)
        run(cmake, '--install', windows(directory))

    consumer = root / 'consumer'
    consumer.mkdir()
    for dll in ('libc++.dll', 'libunwind.dll'):
        shutil.copyfile(llvm / 'bin' / dll, consumer / dll)
    for dll in (prefix / 'bin').glob('*.dll'):
        shutil.copyfile(dll, consumer / dll.name)
    build(Path('tests/projects'), consumer, '-DCMAKE_PREFIX_PATH=' + windows(prefix))
    output = run(cmake.with_name('ctest.exe'), '--test-dir', windows(consumer),
                 '--output-on-failure', '--no-tests=error')
    print(output.decode(errors='replace'))
    for name in ('static_zlib', 'shared_zlib', 'format', 'xml_roundtrip', 'async_uv'):
        if name.encode() not in output:
            raise SystemExit('Missing CTest case: ' + name)
