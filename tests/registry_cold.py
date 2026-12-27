"""Concurrent SYSTEM imports must expose one complete copy to every reader."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import tempfile


source = Path(os.environ.get('NTEMU_ROOT', 'rootfs')).resolve() / 'Windows/System32'
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    system = root / 'Windows/System32'
    (system / 'config').mkdir(parents=True)
    for p in source.iterdir():
        if p.suffix.lower() == '.nls' or p.name.lower() in {
            'ntdll.dll', 'kernel32.dll', 'kernelbase.dll', 'apisetschema.dll',
            'kernel.appcore.dll', 'ucrtbase.dll', 'msvcrt.dll',
        }:
            shutil.copyfile(p, system / p.name)
    (system / 'config/SYSTEM').symlink_to(source / 'config/SYSTEM')

    def reader(i):
        # Share only the database, not server startup or the process namespace.
        result = subprocess.run(['./build/ntemu', '--root', tmp, '--log', '1',
                                 'build/tests/registry_read.exe'], capture_output=True,
                                env=dict(os.environ, NTEMU_SERVER=str(root / f'{i}.sock')), timeout=20)
        if result.returncode or b'sqlite error' in result.stderr:
            raise RuntimeError(f'reader {i}: exit {result.returncode}: {result.stdout!r} {result.stderr!r}')

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(reader, range(4)))
    with closing(sqlite3.connect(root / 'registry.db')) as db:
        if db.execute('SELECT name, imported FROM hives').fetchall() != [('SYSTEM', 1)]:
            raise RuntimeError('SYSTEM import was not committed')
        rows = db.execute("SELECT count(*) FROM keys child JOIN keys parent ON child.parent=parent.id "
                          "WHERE child.name_norm='controlset001' AND parent.name_norm='system'").fetchone()
        if rows != (1,):
            raise RuntimeError(f'expected one ControlSet001, got {rows[0]}')
        shadow = db.execute("SELECT 1 FROM keys child JOIN keys parent ON child.parent=parent.id "
                            "WHERE child.name_norm='currentcontrolset' AND parent.name_norm='system'").fetchone()
        if shadow:
            raise RuntimeError('creating a network identity shadowed the CurrentControlSet alias')
    print('PASS concurrent SYSTEM import')
