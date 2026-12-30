"""Run real guest workloads in private instances; verify observable results and rundown."""
import csv
import os
from pathlib import Path
import subprocess
import tempfile
import time
from paths import NTEMU, fixture


cases = {
    'sync_edge': 'sync edge ok', 'thread': 'thread ok', 'process_shutdown': 'process shutdown ok',
    'job_limits': 'job limits ok', 'ob_remote': 'ob_remote ok', 'transfer': 'transfer ok',
    'overlapped': 'overlapped ok', 'io_remote': 'io remote ok',
    'user_position': 'user_position ok', 'user_destroy': 'user_destroy ok',
}


def run(name, expected, directory):
    sock = directory / f'{name}.sock'
    stats = directory / f'{name}.tsv'
    env = dict(os.environ, NTEMU_SERVER=str(sock),
               NTEMU_DISPLAY='headless', NTEMU_THEME='0',
               NTEMU_SERVER_STATS=str(stats))
    result = subprocess.run([NTEMU, '--log', '0', fixture(name)], env=env,
                            capture_output=True, text=True, timeout=30)
    if result.returncode or result.stdout.rstrip('\n') != expected:
        raise RuntimeError(f'{name}: exit {result.returncode}, {result.stdout!r}, {result.stderr!r}')
    return stats, sock


with tempfile.TemporaryDirectory() as tmp:
    directory = Path(tmp)
    # A peer may retain this installation's registry owner beyond local process exit.
    samples = [run(name, expected, directory) for name, expected in cases.items()]
    deadline = time.monotonic() + 10
    for stats, sock in samples:
        while True:
            with stats.open() as stream:
                rows = list(csv.DictReader(stream, delimiter='\t'))
            if rows and rows[-1].get('procs') == '0' and rows[-1].get('font_generation'):
                break
            if time.monotonic() >= deadline:
                raise RuntimeError(f'{sock.stem}: missing final exit sample: {rows}')
            time.sleep(0.02)
        if any(int(row['ref_mismatches']) for row in rows):
            raise RuntimeError(f'{sock.stem}: missing or inconsistent exit samples: {rows}')
        final = rows[-1]
        for field in ('procs', 'threads', 'owners', 'process_refs', 'kernel_pins', 'staged',
                      'surviving_ports', 'files', 'pipes', 'expired'):
            if int(final[field]):
                raise RuntimeError(f'{sock.stem}: retained {field}: {final}')
        print(f'PASS {sock.stem}: {len(rows)} exits, references balanced')
