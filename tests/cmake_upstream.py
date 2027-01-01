"""Run upstream tests under Windows ntemu, without modifying upstream sources."""
import argparse
import csv
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

from cmake_build import build, cmake, windows
from llvm_compat import llvm, run
from paths import BUILD, NTEMU
from with_session import private_instance

projects = {
    'libuv': (['-DBUILD_TESTING=ON', '-DLIBUV_BUILD_TESTS=ON', '-DLIBUV_BUILD_BENCH=OFF'], 'uv_run_tests_a'),
    'zlib': (['-DZLIB_BUILD_EXAMPLES=ON'], None),
    'pugixml': (['-DPUGIXML_BUILD_TESTS=ON'], None),
    # fmt 11's format-impl-test specializes is_floating_point for two test types.
    # Clang 20 diagnoses this as an error by default with the bundled libc++.
    # Use MinGW's formatter for %Le: UCRT expects a 64-bit double, not x87 long double.
    'fmt': (['-DFMT_TEST=ON', '-DFMT_DOC=OFF',
             '-DCMAKE_CXX_FLAGS=-Wno-error=invalid-specialization -D__USE_MINGW_ANSI_STDIO=1'], None),
    # Catch 3.8's variadic std::tuple product test needs pre-P0522 matching.
    'Catch2': (['-DCATCH_DEVELOPMENT_BUILD=ON', '-DCATCH_ENABLE_WERROR=OFF',
                '-DCMAKE_CXX_FLAGS=-fno-relaxed-template-template-args'], 'SelfTest'),
}


def libuv(directory):
    # The two-name form runs the actual test part without the subprocess harness.
    # These cases require no helpers; isolate relative file operations and fixed ports.
    cases = ('async', 'timer_order', 'thread_create', 'threadpool_queue_work_simple',
             'fs_file_sync', 'fs_file_async', 'fs_event_watch_file', 'pipe_getsockname',
             'spawn_exit_code', 'tcp_bind_localhost_ok', 'udp_send_and_recv')
    failed = []
    for name in cases:
        cwd = directory / name
        cwd.mkdir()
        cmd = [NTEMU, 'run', '--log', '0', '--cwd', windows(cwd),
               directory / 'uv_run_tests_a.exe', name, name]
        try:
            result = subprocess.run(cmd, capture_output=True, timeout=15)
        except subprocess.TimeoutExpired:
            print('TIMEOUT', name)
            failed.append(name)
            continue
        if result.returncode:
            print(f'FAIL {name} ({result.returncode}): {result.stdout!r} {result.stderr!r}')
            failed.append(name)
        else:
            print('PASS', name)
    if failed:
        raise SystemExit(f'{len(failed)}/{len(cases)} failed')


def rebuild(directory, jobs):
    # Server statistics are created exclusively. Use a fresh instance and file per build.
    stats = directory / f'j{jobs}.tsv'
    with private_instance() as instance:
        env = dict(os.environ, NTEMU_INSTANCE=instance, NTEMU_SERVER_STATS=str(stats))
        start = time.monotonic()
        subprocess.run([NTEMU, 'run', '--log', '0', cmake, '--build', windows(directory),
                        '--clean-first', '--parallel', str(jobs)], env=env, check=True,
                       stdout=subprocess.DEVNULL, timeout=120)
        elapsed = time.monotonic() - start
    report = BUILD / f'zlib-j{jobs}.server.tsv'
    shutil.copyfile(stats, report)
    with report.open() as stream:
        rows = list(csv.DictReader(stream, delimiter='\t'))
    last = rows[-1]
    print(f'zlib -j{jobs}: {elapsed:.2f}s, {len(rows)} exits, {report}')
    if any(int(last[k]) for k in ('owners', 'procs', 'surviving_ports')):
        raise SystemExit(f'Retained guest resources: {last}')


def test(name, root):
    directory = root / name
    options, target = projects[name]
    if name == 'Catch2':
        python = Path(os.environ.get('NTEMU_PYTHON', '.work/python312/python.exe'))
        if not python.is_file():
            raise SystemExit('Set NTEMU_PYTHON to Windows python.exe for Catch2 configuration')
        options = [*options, '-DPYTHON_EXECUTABLE=' + windows(python)]
    build(next((root / 'src').glob(name + '-*')), directory, *options, target=target)
    if name == 'libuv':
        return libuv(directory)
    if name == 'zlib':
        for jobs in (1, 4):
            rebuild(directory, jobs)
    if name in ('fmt', 'pugixml', 'Catch2'):
        parent = directory / {'fmt': 'test', 'pugixml': '.', 'Catch2': 'tests'}[name]
        for dll in ('libc++.dll', 'libunwind.dll'):
            shutil.copyfile(llvm / 'bin' / dll, parent / dll)
    args = ['-R', '^RunTests$'] if name == 'Catch2' else []
    output = run(cmake.with_name('ctest.exe'), '--test-dir', windows(directory),
                 '--timeout', '30', '--output-on-failure', '--no-tests=error', *args, timeout=180)
    print(output.decode(errors='replace'))


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('projects', nargs='*', metavar='PROJECT')
selected = dict.fromkeys(parser.parse_args().projects) or projects
if not set(selected) <= projects.keys():
    parser.error('expected projects from: ' + ', '.join(projects))
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    subprocess.run(['scripts/fetch_projects.sh', str(root / 'src')], check=True)
    failed = []
    for name in selected:
        try:
            test(name, root)
        except (SystemExit, subprocess.SubprocessError) as error:
            print(f'{name}: {error}', flush=True)
            failed.append(name)
    if failed:
        raise SystemExit('Failed upstream projects: ' + ', '.join(failed))
