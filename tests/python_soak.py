"""Sample the same Windows process and private server between workload rounds."""
import os
from pathlib import Path
import re
import select
import socket
import struct
import subprocess
import tempfile

from python_guest import guest_path


def sample(pid):
    root = Path('/proc') / str(pid)
    status = dict(line.split(':', 1) for line in (root / 'status').read_text().splitlines())
    return (len(os.listdir(root / 'fd')), int(status['Threads']),
            int(status['VmSize'].split()[0]), int(status['VmRSS'].split()[0]))


def server_pid(path):
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as sock:
        sock.connect(path)
        return struct.unpack('3i', sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[0]


def check_growth(scenario, role, samples, report):
    # Ignore startup. Compare low-water marks so a finishing RPC or a
    # handler still shutting down at one checkpoint isn't counted as a leak.
    width = min(4, (len(samples) - 1) // 2)
    first = map(min, zip(*samples[1:1 + width]))
    last = map(min, zip(*samples[-width:]))
    growth = [end - start for start, end in zip(first, last)]
    # Allow some cached pthread stacks and allocator high-water variation.
    limits = (3, 1, 24 * 1024, 8 * 1024)
    metrics = ('FDs', 'threads', 'VM_KiB', 'RSS_KiB')
    print(scenario, role, 'idle deltas:', *(f'{m}={n:+d}' for m, n in zip(metrics, growth)))
    for metric, delta, limit in zip(metrics, growth, limits):
        if delta > limit:
            raise SystemExit(f'{scenario} {role}: {metric} grew by {delta} (limit {limit}); see {report}')


def run(scenario, rounds, path):
    log = Path(f'build/soak-{scenario}.log')
    report = log.with_suffix('.tsv')
    env = dict(os.environ, NTEMU_SERVER=path, MALLOC_ARENA_MAX='2')
    level = '1' if scenario == 'manager' else '0'
    args = ['./build/ntemu', '--log', level, exe, '-u', guest_path('tests/guest/python_soak.py'),
            scenario, str(rounds)]
    with log.open('wb') as errors, report.open('w') as out, subprocess.Popen(
            args, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors) as proc:
        try:
            print('round\trole\tFDs\tthreads\tVM_KiB\tRSS_KiB', file=out)
            for i in range(rounds):
                if not select.select([proc.stdout], [], [], 30)[0]:
                    raise SystemExit(f'{scenario} round {i}: stalled; see {log}')
                line = proc.stdout.readline().strip()
                if line != f'IDLE {i}'.encode():
                    raise SystemExit(f'{scenario} round {i}: unexpected {line!r}; see {log}')
                if i == 0:
                    roles = {'parent': proc.pid, 'server': server_pid(path)}
                    if scenario == 'manager':
                        # The first child is the persistent SyncManager. Guest PIDs
                        # are server IDs, not valid /proc indices.
                        match = re.search(rb'\[process\] created pid \d+ tid \d+ host (\d+)', log.read_bytes())
                        if not match:
                            raise SystemExit(f'Missing Manager host PID; see {log}')
                        roles['manager'] = int(match[1])
                    samples = {role: [] for role in roles}
                for role, pid in roles.items():
                    values = sample(pid)
                    samples[role].append(values)
                    print(i, role, *values, sep='\t', file=out, flush=True)
                proc.stdin.write(b'next\n')
                proc.stdin.flush()
            if proc.wait(timeout=10):
                raise SystemExit(f'{scenario} shutdown failed; see {log}')
        finally:
            if proc.poll() is None:
                proc.kill()
    for role, history in samples.items():
        check_growth(scenario, role, history, report)
    print(f'PASS {scenario}: {rounds} rounds; {report}')


exe = os.getenv('NTEMU_PYTHON', '.work/python312/python.exe')
rounds = int(os.getenv('NTEMU_SOAK_ROUNDS', '12'))
if rounds < 4:
    raise SystemExit('NTEMU_SOAK_ROUNDS must be at least 4')
for scenario in ['pools', 'manager', 'shm']:
    with tempfile.TemporaryDirectory() as directory:
        run(scenario, rounds, directory + '/nt.sock')
