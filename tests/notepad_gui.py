"""Check edit, Save and reopen with the Windows Notepad executable."""
import os
from pathlib import Path
import subprocess
import tempfile
from paths import BUILD, NTEMU


def main():
    work = Path(tempfile.mkdtemp(dir=BUILD, prefix='notepad-')).resolve()
    document = work / 'sample.txt'
    document.write_bytes(b'original')
    guest = 'Z:' + str(document).replace('/', '\\')
    command = [NTEMU, 'run', '--log', os.environ.get('NTEMU_LOG', '0'),
               r'C:\Windows\System32\notepad.exe', guest]
    print(f'{document}: Ctrl+A, type desktop, Ctrl+S, close.', flush=True)
    for attempt in range(2):
        env = dict(os.environ, NTEMU_DISPLAY='x11', NTEMU_INSTANCE=str(work / f'instance-{attempt}'))
        subprocess.run(command, env=env, check=True)
        if document.read_text(encoding='utf-8-sig') != 'desktop':
            raise SystemExit('Expected the saved text desktop')
        if not attempt:
            print('Reopened: verify desktop and close without editing.', flush=True)
    print('notepad ok')


if __name__ == '__main__':
    main()
