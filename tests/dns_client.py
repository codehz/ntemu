"""Exercise native DNSAPI and count actual DNS queries inside a private network."""
from collections import Counter
import os
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
from with_session import private_instance


# Responses change on the second wire request, not on the second API call.
answers = {
    ('v4.test', 1): ['192.0.2.17'],
    ('v6.test', 28): ['2001:db8::17'],
    ('missing.test', 1): [None],
    ('cache.test', 1): ['192.0.2.35'],
    ('flush.test', 1): ['192.0.2.33', '192.0.2.34'],
    ('short.test', 1): ['192.0.2.24', '192.0.2.25'],
}


def reply(packet, counts):
    end = packet.index(0, 12) + 1
    labels = []
    pos = 12
    while pos < end - 1:
        length = packet[pos]
        labels.append(packet[pos + 1:pos + 1 + length].decode('ascii'))
        pos += length + 1
    name = '.'.join(labels).lower()
    qtype, qclass = struct.unpack_from('!HH', packet, end)
    key = name, qtype
    if qclass != 1 or key not in answers:
        raise RuntimeError(f'unexpected DNS question {key!r}, class {qclass}')
    values = answers[key]
    address = values[min(counts[key], len(values) - 1)]
    counts[key] += 1
    # Echo only the question, never an EDNS additional record.
    question = packet[12:end + 4]
    if not address:
        return packet[:2] + struct.pack('!5H', 0x8183, 1, 0, 0, 0) + question
    data = socket.inet_pton(socket.AF_INET if qtype == 1 else socket.AF_INET6, address)
    ttl = 2 if name == 'short.test' else 60
    return (packet[:2] + struct.pack('!5H', 0x8180, 1, 1, 0, 0) + question +
            struct.pack('!HHHIH', 0xc00c, qtype, 1, ttl, len(data)) + data)


def setup_network(work):
    # Only called inside unshare -Urnm. Give the resolver a non-loopback
    # interface; it excludes loopback from its global server list.
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    subprocess.run(['ip', 'link', 'add', 'test0', 'type', 'dummy'], check=True)
    subprocess.run(['ip', 'address', 'add', '192.0.2.53/24', 'dev', 'test0'], check=True)
    subprocess.run(['ip', 'link', 'set', 'test0', 'up'], check=True)
    resolv = Path(work) / 'resolv.conf'
    resolv.write_text('nameserver 192.0.2.53\n')
    subprocess.run(['mount', '--bind', resolv, '/etc/resolv.conf'], check=True)


def run():
    build = Path(os.environ.get('NTEMU_BUILD_DIR', 'build')).resolve()
    with (tempfile.TemporaryDirectory() as work, private_instance() as instance,
          socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock):
        setup_network(work)
        sock.bind(('192.0.2.53', 53))
        sock.settimeout(0.1)
        counts = Counter()
        env = dict(os.environ, NTEMU_INSTANCE=instance)
        cmd = [build / 'ntemu', 'run', '--log', '0', build / 'tests/dns_client.exe']
        with subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, text=True) as app:
            deadline = time.monotonic() + 25
            try:
                while app.poll() is None:
                    if time.monotonic() >= deadline:
                        raise RuntimeError(f'DNS timeout: {counts}')
                    try:
                        packet, peer = sock.recvfrom(4096)
                    except socket.timeout:
                        continue
                    sock.sendto(reply(packet, counts), peer)
            finally:
                if app.poll() is None:
                    app.kill()
            output = app.stdout.read().strip()
            if app.returncode or output != 'dns_client ok':
                raise RuntimeError(f'guest exit {app.returncode}, {output!r}, packets: {counts}')
        expected = {key: len(values) for key, values in answers.items()}
        if counts != expected:
            raise RuntimeError(f'wire counts {counts!r} != expected {expected!r}')
        print('DNS responses and cache verified:', counts)


def run_private_network(module):
    if not all(shutil.which(tool) for tool in ('ip', 'unshare', 'mount')):
        sys.exit(77)
    if subprocess.run(['unshare', '-Urnm', 'true']).returncode:
        sys.exit(77)
    script = 'import sys; sys.path.insert(0, sys.argv[1]); from importlib import import_module; import_module(sys.argv[2]).run()'
    os.execvp('unshare', ['unshare', '-Urnm', sys.executable, '-c', script,
                          str(Path(__file__).resolve().parent), module])


if __name__ == '__main__':
    run_private_network('dns_client')
