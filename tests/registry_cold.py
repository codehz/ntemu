"""Exercise live registry sharing and cold recovery across independent servers."""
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
    (system / "config").mkdir(parents=True)
    for path in source.iterdir():
        if path.suffix.lower() == ".nls" or path.name.lower() in {
            "ntdll.dll", "kernel32.dll", "kernelbase.dll", "apisetschema.dll",
            "kernel.appcore.dll", "ucrtbase.dll", "msvcrt.dll",
        }:
            shutil.copyfile(path, system / path.name)
    baseline = system / 'config/SYSTEM'
    baseline.symlink_to(source / 'config/SYSTEM')
    legacy = template / '.ntemu/registry/registry.log'
    legacy.parent.mkdir(parents=True)
    legacy.write_bytes(b'legacy journal')

    def template_state():
        return {path: path.stat().st_ctime_ns for path in template.rglob('*')}

    original = template_state()

    def environment(socket, shared=True):
        env = dict(os.environ, NTEMU_SERVER=str(root / f'{socket}.sock'))
        if shared:
            env['NTEMU_INSTANCE'] = str(instance)
        else:
            env.pop('NTEMU_INSTANCE', None)
        return env

    def reader(index):
        result = subprocess.run(
            [NTEMU, '--root', template, '--log', '0', fixture('registry_read')],
            capture_output=True,
            env=environment(index),
            timeout=20,
        )
        if result.returncode:
            raise RuntimeError(
                f"reader {index}: exit {result.returncode}: {result.stdout!r} {result.stderr!r}"
            )

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(reader, range(4)))

    def wait_for_shutdown(*names):
        deadline = time.monotonic() + 10
        while any((root / f"{name}.sock").exists() for name in names):
            if time.monotonic() >= deadline:
                raise RuntimeError(f"servers did not shut down: {names}")
            time.sleep(0.05)

    def guest(role, *, default_socket=None):
        return subprocess.Popen(
            [NTEMU, '--root', template, '--log', '0', fixture('registry_cold'), role],
            env=environment(default_socket or role, shared=default_socket is None),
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

    wait_for_shutdown(*range(4))
    with guest("A") as owner:
        expect(owner, b"seeded")
        socket = root / "A.sock"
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

    wait_for_shutdown("A", "B", "C")
    # Re-extracting the same WIM replaces the file, preserving its timestamp.
    hive = instance / 'rootfs/Windows/System32/config/SYSTEM'
    if hive.is_symlink() or hive.samefile(baseline):
        raise RuntimeError('instance hive is not an independent file')
    replacement = hive.with_suffix('.new')
    shutil.copy2(baseline, replacement)
    replacement.replace(hive)
    with guest("D") as restarted:
        finish(restarted, b"recovered")
    wait_for_shutdown("D")
    # A changed baseline must still be rejected without rewriting the journal.
    journal = instance / 'registry/registry.log'
    before = journal.read_bytes()
    os.utime(hive, ns=(0, 0))
    try:
        reader('changed')
    except RuntimeError:
        wait_for_shutdown('changed')
    else:
        raise RuntimeError('accepted a different hive baseline')
    if journal.read_bytes() != before:
        raise RuntimeError('modified journal after baseline mismatch')

    if not before or (instance / 'rootfs/registry.db').exists():
        raise RuntimeError('expected durable instance state without a legacy database')

    # Neither socket has an explicit instance. Only the writer may recover Stage.
    with guest('W', default_socket='writer') as writer:
        finish(writer, b'written')
    wait_for_shutdown('writer')
    with guest('I', default_socket='other') as isolated:
        finish(isolated, b'isolated')
    with guest('D', default_socket='writer') as restarted:
        finish(restarted, b'recovered')
    wait_for_shutdown('writer', 'other')
    if template_state() != original:
        raise RuntimeError('modified installation template or legacy registry state')
    print('PASS concurrent instance registry ownership and default socket isolation')
