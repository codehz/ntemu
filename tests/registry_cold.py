"""Exercise concurrent instance startup, live registry sharing and cold recovery."""
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import select
import shutil
import subprocess
import tempfile

from paths import NTEMU, fixture
from runtime import runtime

source = Path(os.environ.get('NTEMU_ROOT') or 'rootfs').resolve() / 'Windows/System32'
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    template = root / 'template'
    instance = root / 'shared'
    system = template / 'Windows/System32'
    # Login requires the image's LSASS, policy resources and private hives.
    shutil.copytree(source, system, copy_function=os.symlink)
    baseline = system / 'config/SYSTEM'
    assert baseline.is_symlink()
    legacy = template / '.ntemu/registry/registry.log'
    legacy.parent.mkdir(parents=True)
    legacy.write_bytes(b'legacy journal')

    def template_state():
        return {path: path.stat().st_ctime_ns for path in template.rglob('*')}

    original = template_state()

    def reader(index):
        result = subprocess.run(
            [NTEMU, 'exec', '--instance', instance, '--log', '0', fixture('registry_read')],
            capture_output=True, timeout=20,
        )
        if result.returncode:
            raise RuntimeError(f'reader {index}: {result}')

    # Race first-use provisioning and ownership, then launch all readers
    # against the winning boot. A rejected contender must not unlink it.
    with runtime(instance, root=template, contenders=4):
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(reader, range(4)))

    def guest(role):
        return subprocess.Popen(
            [NTEMU, 'exec', '--instance', instance, '--log', '0', fixture('registry_cold'), role],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        )

    def expect(proc, marker):
        if not select.select([proc.stdout], [], [], 20)[0]:
            proc.kill()
            raise RuntimeError(f'timeout waiting for {marker!r}')
        line = proc.stdout.readline().strip()
        if line != marker:
            raise RuntimeError(f'expected {marker!r}, got {line!r}')

    def finish(proc, marker):
        expect(proc, marker)
        if proc.wait(timeout=20):
            raise RuntimeError(f'guest failed after {marker!r}')

    with runtime(instance, root=template), guest('A') as owner:
        expect(owner, b'seeded')
        socket = instance / 'control.sock'
        identity = socket.stat().st_ino
        with guest('B') as peer:
            finish(owner, b'updated')
            if peer.poll() is not None or socket.stat().st_ino != identity:
                raise RuntimeError('live peer lost the original owner')
            with guest('C') as observer:
                finish(observer, b'shared')
            finish(peer, b'released')

    def cold(target, role, marker):
        result = subprocess.run([NTEMU, 'run', '--instance', target, '--root', template,
                                 '--log', '0', fixture('registry_cold'), role],
                                capture_output=True, timeout=45)
        if result.returncode or result.stdout.strip() != marker:
            raise RuntimeError(result)

    # Re-extracting the same WIM replaces the file, preserving its timestamp.
    hive = instance / 'rootfs/Windows/System32/config/SYSTEM'
    if hive.is_symlink() or hive.samefile(baseline):
        raise RuntimeError('instance hive is not an independent file')
    replacement = hive.with_suffix('.new')
    shutil.copy2(baseline, replacement)
    replacement.replace(hive)
    cold(instance, 'D', b'recovered')
    # A changed baseline must still be rejected without rewriting the journal.
    journal = instance / 'registry/registry.log'
    before = journal.read_bytes()
    os.utime(hive, ns=(0, 0))
    attempt = subprocess.run([Path(NTEMU).with_name('ntemu-runtime'), '--instance', instance,
                              '--root', template], capture_output=True, timeout=20)
    if attempt.returncode != 70 or b'Runtime boot failed:' not in attempt.stderr or b'Runtime ready:' in attempt.stderr:
        raise RuntimeError(f'expected registry startup failure: {attempt}')
    if journal.read_bytes() != before:
        raise RuntimeError('modified journal after baseline mismatch')
    if not before or (instance / 'rootfs/registry.db').exists():
        raise RuntimeError('expected durable instance state without a legacy database')

    # Only the writer instance may recover Stage from its journal.
    written, other = root / 'writer', root / 'other'
    cold(written, 'W', b'written')
    cold(other, 'I', b'isolated')
    cold(written, 'D', b'recovered')
    if template_state() != original:
        raise RuntimeError('modified installation template or legacy registry state')
    print('PASS concurrent registry ownership, cold recovery and instance isolation')
