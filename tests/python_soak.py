"""Sample the same Windows process and private server between workload rounds."""
import argparse
from collections import deque
import csv
import os
from pathlib import Path
import re
import select
import shutil
import socket
import struct
import subprocess
import tempfile

from python_guest import guest_path
from paths import BUILD, NTEMU
from with_session import private_instance


def sample(pid):
    root = Path('/proc') / str(pid)
    status = dict(line.split(':', 1) for line in (root / 'status').read_text().splitlines())
    return (len(os.listdir(root / 'fd')), int(status['Threads']),
            int(status['VmSize'].split()[0]), int(status['VmRSS'].split()[0]))


def server_pid(instance):
    # Like ntemu, avoid the Unix socket path limit even under a long TMPDIR.
    fd = os.open(instance, os.O_DIRECTORY)
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as sock:
            sock.connect(f'/proc/self/fd/{fd}/server.sock')
            return struct.unpack('3i', sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[0]
    finally:
        os.close(fd)


def minima(rows):
    return tuple(map(min, zip(*rows)))


class History:
    def __init__(self, rounds):
        self.width = min(4, (rounds - 1) // 2)
        self.first = []
        self.last = deque(maxlen=self.width)
        # Eight equal-time buckets after warmup, with at least four samples
        # each. Keep just their minima; the TSV retains every observation.
        self.warmup = max(4, rounds // 8)
        self.span = rounds - self.warmup
        self.windows = []

    def record(self, i, values):
        if i == 0:
            return
        if i <= self.width:
            self.first.append(values)
        self.last.append(values)
        if self.span >= 32 and i >= self.warmup:
            index = (i - self.warmup) * 8 // self.span
            if index == len(self.windows):
                self.windows.append(values)
            else:
                self.windows[index] = minima((self.windows[index], values))


def check_growth(scenario, role, samples, report):
    first = minima(samples.first)
    last = minima(samples.last)
    growth = [end - start for start, end in zip(first, last)]
    # Allow some cached pthread stacks and allocator high-water variation.
    limits = (3, 1, 24 * 1024, 8 * 1024)
    metrics = ('FDs', 'threads', 'VM_KiB', 'RSS_KiB')
    print(scenario, role, 'idle deltas:', *(f'{m}={n:+d}' for m, n in zip(metrics, growth)))
    for metric, delta, limit in zip(metrics, growth, limits):
        if delta > limit:
            raise SystemExit(f'{scenario} {role}: {metric} grew by {delta} (limit {limit}); see {report}')

    # Require progress in both halves, not a single cache expansion.
    # Allow occasional dips but reject repeated rises below the hard caps.
    for metric, series, floor in zip(metrics, zip(*samples.windows), (2, 1, 4096, 1024)):
        steps = [b - a for a, b in zip(series, series[1:])]
        if (series[-1] - series[0] >= floor and series[0] < series[3] < series[-1]
                and sum(step > 0 for step in steps) >= 3
                and sum(step < 0 for step in steps) <= 1):
            raise SystemExit(f'{scenario} {role}: rising {metric} idle minima {series}; see {report}')


def run(scenario, rounds, stats, depth):
    log = BUILD / f'soak-{scenario}.log'
    report = log.with_suffix('.tsv')
    level = '1' if scenario == 'manager' else '0'
    args = [NTEMU, '--log', level, exe, '-u', guest_path('tests/guest/python_soak.py'),
            scenario, str(rounds)]
    if scenario in ('io-exit', 'shared-io', 'consumers', 'batches'):
        args.append(str(depth))
    with private_instance() as instance, log.open('wb') as errors, report.open('w') as out, subprocess.Popen(
            args, env=dict(os.environ, NTEMU_INSTANCE=instance, MALLOC_ARENA_MAX='2', NTEMU_SERVER_STATS=str(stats)),
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors) as proc:
        try:
            print('round\trole\tFDs\tthreads\tVM_KiB\tRSS_KiB', file=out)
            for i in range(rounds):
                if not select.select([proc.stdout], [], [], 30)[0]:
                    raise SystemExit(f'{scenario} round {i}: stalled; see {log}')
                line = proc.stdout.readline().strip()
                if line != f'IDLE {i}'.encode():
                    raise SystemExit(f'{scenario} round {i}: unexpected {line!r}; see {log}')
                if i == 0:
                    roles = {'parent': proc.pid, 'server': server_pid(instance)}
                    if scenario == 'manager':
                        # The first child is the persistent SyncManager. Guest PIDs
                        # are server IDs, not valid /proc indices.
                        match = re.search(rb'\[process\] created pid \d+ tid \d+ host (\d+)', log.read_bytes())
                        if not match:
                            raise SystemExit(f'Missing Manager host PID; see {log}')
                        roles['manager'] = int(match[1])
                    samples = {role: History(rounds) for role in roles}
                for role, pid in roles.items():
                    values = sample(pid)
                    samples[role].record(i, values)
                    print(i, role, *values, sep='\t', file=out, flush=True)
                proc.stdin.write(b'next\n')
                proc.stdin.flush()
            if proc.wait(timeout=10):
                raise SystemExit(f'{scenario} shutdown failed; see {log}')
        finally:
            if proc.poll() is None:
                proc.kill()
    # Each process releases its references before waking the parent. Count
    # stale names directly, even when allocator caching masks the RSS change.
    retention = report.with_suffix('.server.tsv')
    if not stats.is_file():
        raise SystemExit(f'{scenario}: missing server retention samples')
    shutil.copyfile(stats, retention)
    with retention.open() as stream:
        rows = 0
        exits = ports = packets = 0
        final = False
        for row in csv.DictReader(stream, delimiter='\t'):
            rows += 1
            # In this isolated session only the parent remains after the
            # second worker exits; the parent itself leaves zero owners.
            if scenario == 'io-exit' and int(row['owners']):
                exits += 1
                if not int(row['exit_ports']) or int(row['exit_packets']) < 8:
                    raise SystemExit(f"PID {row['pid']} did not release its IOCP backlog; see {retention}")
                ports += int(row['exit_ports'])
                packets += int(row['exit_packets'])
            if scenario in ('consumers', 'batches'):
                final = not int(row['owners'])
                if int(row['surviving_ports']) != int(not final):
                    raise SystemExit(f'Unexpected surviving port count after consumer exit; see {retention}')
                exits += not final
            if scenario == 'shared-io':
                # Each round retires the previous port before spawning the
                # next child. No shared queue may outlive the final parent.
                final = not int(row['owners'])
                counts = tuple(int(row[k]) for k in ('shared_ports', 'preserved_packets', 'surviving_ports'))
                if counts != ((0, 0, 0) if final else (1, 1, 1)):
                    raise SystemExit(f"PID {row['pid']} unexpected shared IOCP counts {counts}; see {retention}")
                exits += not final
            if int(row['expired']):
                raise SystemExit(f"{scenario}: expired namespace entries after PID {row['pid']}; see {retention}")
        if scenario == 'io-exit':
            if exits != 2 * rounds:
                raise SystemExit(f'Expected {2 * rounds} worker exits, saw {exits}; see {retention}')
            print(f'io-exit: {exits} workers, {depth * exits} pending reads, '
                  f'{ports} ports and {packets} queued packets released')
        if scenario in ('consumers', 'batches'):
            if exits != 4 * rounds or not final:
                raise SystemExit(f'Incomplete consumer teardown; see {retention}')
            if scenario == 'consumers':
                print(f'consumers: {rounds} terminated waiters, {3 * depth * rounds} unique completions')
            else:
                print(f'batches: {4 * depth * rounds} unique completions')
        if scenario == 'shared-io':
            if exits != rounds or not final:
                raise SystemExit(f'Incomplete shared IOCP teardown; see {retention}')
            print(f'shared-io: {exits} ports retained then released, {depth * exits} survivor reads completed')
        if rows < rounds:
            raise SystemExit(f'{scenario}: incomplete server retention samples; see {retention}')
    for role, history in samples.items():
        check_growth(scenario, role, history, report)
    print(f'PASS {scenario}: {rounds} rounds; {report}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--io-defaults', action='store_true', help='default to 128 rounds and depth 256')
    if parser.parse_args().io_defaults:
        for key, default in [('NTEMU_SOAK_ROUNDS', '128'), ('NTEMU_SOAK_DEPTH', '256')]:
            if not os.getenv(key):
                os.environ[key] = default
    exe = os.getenv('NTEMU_PYTHON', '.work/python312/python.exe')
    try:
        rounds = int(os.getenv('NTEMU_SOAK_ROUNDS', '12'))
        depth = int(os.getenv('NTEMU_SOAK_DEPTH', '128'))
    except ValueError:
        raise SystemExit('NTEMU_SOAK_ROUNDS and NTEMU_SOAK_DEPTH must be integers')
    if rounds < 4:
        raise SystemExit('NTEMU_SOAK_ROUNDS must be at least 4')
    if not 1 <= depth <= 512:
        raise SystemExit('NTEMU_SOAK_DEPTH must be between 1 and 512')
    available = ('pools', 'manager', 'shm', 'churn', 'io-exit', 'shared-io', 'consumers', 'batches')
    selected = os.getenv('NTEMU_SOAK_SCENARIOS', ','.join(available)).replace(',', ' ').split()
    if not selected or not set(selected).issubset(available):
        raise SystemExit(f'NTEMU_SOAK_SCENARIOS must select from {", ".join(available)}')
    for scenario in dict.fromkeys(selected):
        with tempfile.TemporaryDirectory() as directory:
            run(scenario, rounds, Path(directory) / 'server.tsv', depth)
