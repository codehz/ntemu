"""Concurrent read-only registry clients share one root-scoped CM owner."""
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

source = Path(os.environ.get("NTEMU_ROOT", "rootfs")).resolve() / "Windows/System32"
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    system = root / "Windows/System32"
    (system / "config").mkdir(parents=True)
    for path in source.iterdir():
        if path.suffix.lower() == ".nls" or path.name.lower() in {
            "ntdll.dll", "kernel32.dll", "kernelbase.dll", "apisetschema.dll",
            "kernel.appcore.dll", "ucrtbase.dll", "msvcrt.dll",
        }:
            shutil.copyfile(path, system / path.name)
    (system / "config/SYSTEM").symlink_to(source / "config/SYSTEM")

    def reader(index):
        result = subprocess.run(
            ["./build/ntemu", "--root", tmp, "--log", "0", "build/tests/registry_read.exe"],
            capture_output=True,
            env=dict(os.environ, NTEMU_SERVER=str(root / f"{index}.sock")),
            timeout=20,
        )
        if result.returncode:
            raise RuntimeError(
                f"reader {index}: exit {result.returncode}: {result.stdout!r} {result.stderr!r}"
            )

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(reader, range(4)))

    if (root / "registry.db").exists():
        raise RuntimeError("the CM test unexpectedly created a legacy registry database")
    state = root / ".ntemu/registry/registry.log"
    if not state.is_file() or state.stat().st_size == 0:
        raise RuntimeError("the shared root-scoped registry owner did not create durable state")
    print("PASS concurrent root-scoped registry owner")
