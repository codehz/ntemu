"""Exercise the Windows 7-Zip File Manager and its 7zG child on a fresh ZIP."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile
import zipfile
from paths import BUILD, NTEMU


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('manager', type=Path, help='7zFM.exe alongside 7z.dll and 7zG.exe')
    args = parser.parse_args()
    work = Path(tempfile.mkdtemp(dir=BUILD, prefix='sevenzip-')).resolve()
    source = work / 'sample.zip'
    payload = os.urandom(65537)
    with zipfile.ZipFile(source, 'w', zipfile.ZIP_DEFLATED) as archive:
        archive.writestr('nested/payload.bin', payload)
    print(f'{source}: enter nested, select payload.bin, F5, extract to {work}.\n'
          'Backspace twice, select payload.bin, click Add, create payload.7z, close.', flush=True)
    env = dict(os.environ, NTEMU_DISPLAY='x11', NTEMU_INSTANCE=str(work / 'instance'))
    subprocess.run([NTEMU, 'run', '--log', os.environ.get('NTEMU_LOG', '0'),
                    args.manager.resolve(), 'Z:' + str(source).replace('/', '\\')],
                   env=env, check=True)
    if (work / 'payload.bin').read_bytes() != payload:
        raise SystemExit('Extracted data differs from the ZIP member')
    member = subprocess.check_output(['7z', 'x', '-so', work / 'payload.7z', 'payload.bin'])
    if member != payload:
        raise SystemExit('New archive does not contain the extracted payload')
    print('7-Zip ok')


if __name__ == '__main__':
    main()
