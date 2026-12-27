"""Native Windows upstream builds, installation, downstream tests and discovery."""
from pathlib import Path
import shutil
import subprocess
import tempfile

from cmake_build import build, cmake, windows
from llvm_compat import llvm, run

projects = {
    'zlib': ['-DZLIB_BUILD_EXAMPLES=OFF'],
    'fmt': ['-DFMT_TEST=OFF', '-DFMT_DOC=OFF'],
    'pugixml': [],
    'libuv': ['-DLIBUV_BUILD_TESTS=OFF', '-DLIBUV_BUILD_SHARED=OFF'],
    'Catch2': ['-DCATCH_INSTALL_DOCS=OFF'],
}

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
