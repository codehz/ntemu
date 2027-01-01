"""Exercise concurrent instance startup, live registry sharing and cold recovery."""
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import select
from paths import NTEMU, fixture

source = Path(os.environ.get("NTEMU_ROOT", "rootfs")).resolve() / "Windows/System32"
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

    def environment(target):
        return dict(os.environ, NTEMU_INSTANCE=str(target))

    def reader(index):
        result = subprocess.run(
            [NTEMU, '--root', template, '--log', '0', fixture('registry_read')],
            capture_output=True,
            env=environment(instance),
            timeout=20,
        )
        if result.returncode:
            raise RuntimeError(
                f"reader {index}: exit {result.returncode}: {result.stdout!r} {result.stderr!r}"
            )

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(reader, range(4)))

    def wait_for_shutdown(target):
        deadline = time.monotonic() + 10
        while (target / 'server.sock').exists():
            if time.monotonic() >= deadline:
                raise RuntimeError(f'instance server did not shut down: {target}')
            time.sleep(0.05)

    def guest(role, target=instance):
        return subprocess.Popen(
            [NTEMU, '--root', template, '--log', '0', fixture('registry_cold'), role],
            env=environment(target),
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        )

    def expect(proc, marker):
        if not select.select([proc.stdout], [], [], 20)[0]:
            proc.kill()
            raise RuntimeError(f"timeout waiting for {marker!r}")
        line = proc.stdout.readline().strip()
        if line != marker:
            raise RuntimeError(f"expected {marker!r}, got {line!r}")

    def finish(proc, marker):
        expect(proc, marker)
        if proc.wait(timeout=20):
            raise RuntimeError(f"guest failed after {marker!r}")

    wait_for_shutdown(instance)
    with guest("A") as owner:
        expect(owner, b"seeded")
        socket = instance / 'server.sock'
        identity = socket.stat().st_ino
        with guest("B") as peer:
            finish(owner, b"updated")
            # Only the peer is active beyond the server's 300 ms idle timeout.
            time.sleep(0.7)
            if peer.poll() is not None or socket.stat().st_ino != identity:
                raise RuntimeError("live peer did not retain the original owner")
            with guest("C") as observer:
                finish(observer, b"shared")
            finish(peer, b"released")

    wait_for_shutdown(instance)
    # Re-extracting the same WIM replaces the file, preserving its timestamp.
    hive = instance / 'rootfs/Windows/System32/config/SYSTEM'
    if hive.is_symlink() or hive.samefile(baseline):
        raise RuntimeError('instance hive is not an independent file')
    replacement = hive.with_suffix('.new')
    shutil.copy2(baseline, replacement)
    replacement.replace(hive)
    with guest("D") as restarted:
        finish(restarted, b"recovered")
    wait_for_shutdown(instance)
    # A changed baseline must still be rejected without rewriting the journal.
    journal = instance / 'registry/registry.log'
    before = journal.read_bytes()
    os.utime(hive, ns=(0, 0))
    try:
        reader('changed')
    except RuntimeError:
        wait_for_shutdown(instance)
    else:
        raise RuntimeError('accepted a different hive baseline')
    if journal.read_bytes() != before:
        raise RuntimeError('modified journal after baseline mismatch')

    if not before or (instance / 'rootfs/registry.db').exists():
        raise RuntimeError('expected durable instance state without a legacy database')

    # Only the writer instance may recover Stage from its journal.
    written, other = root / 'writer', root / 'other'
    with guest('W', written) as writer:
        finish(writer, b'written')
    wait_for_shutdown(written)
    with guest('I', other) as isolated:
        finish(isolated, b'isolated')
    with guest('D', written) as restarted:
        finish(restarted, b'recovered')
    wait_for_shutdown(written)
    wait_for_shutdown(other)
    if template_state() != original:
        raise RuntimeError('modified installation template or legacy registry state')
    print('PASS concurrent registry ownership, cold recovery and instance isolation')
