"""Run real guest workloads in private instances; verify observable results and rundown."""
import csv
import os
from pathlib import Path
import subprocess
import tempfile
from with_session import private_instance
from paths import NTEMU, fixture


cases = {
    'sync_edge': 'sync edge ok', 'thread': 'thread ok', 'process_shutdown': 'process shutdown ok',
    'job_limits': 'job limits ok', 'ob_remote': 'ob_remote ok', 'transfer': 'transfer ok',
    'overlapped': 'overlapped ok', 'io_remote': 'io remote ok',
    'user_position': 'user_position ok', 'user_destroy': 'user_destroy ok',
}


def run(name, expected, directory):
    stats = directory / f'{name}.tsv'
    with private_instance() as instance:
        env = dict(os.environ, NTEMU_INSTANCE=instance, NTEMU_DISPLAY='headless',
                   NTEMU_THEME='0', NTEMU_SERVER_STATS=str(stats))
        result = subprocess.run([NTEMU, 'run', '--log', '0', fixture(name)], env=env,
                                capture_output=True, text=True, timeout=30)
    if result.returncode or result.stdout.rstrip('\n') != expected:
        raise RuntimeError(f'{name}: exit {result.returncode}, {result.stdout!r}, {result.stderr!r}')
    return stats


with tempfile.TemporaryDirectory() as tmp:
    directory = Path(tmp)
    for name, expected in cases.items():
        with run(name, expected, directory).open() as stream:
            rows = list(csv.DictReader(stream, delimiter='\t'))
        if not rows or rows[-1].get('procs') != '0' or not rows[-1].get('font_generation'):
            raise RuntimeError(f'{name}: missing final exit sample: {rows}')
        if any(int(row['ref_mismatches']) for row in rows):
            raise RuntimeError(f'{name}: missing or inconsistent exit samples: {rows}')
        final = rows[-1]
        for field in ('procs', 'threads', 'owners', 'process_refs', 'kernel_pins', 'staged',
                      'surviving_ports', 'files', 'pipes', 'expired'):
            if int(final[field]):
                raise RuntimeError(f'{name}: retained {field}: {final}')
        print(f'PASS {name}: {len(rows)} exits, references balanced')
