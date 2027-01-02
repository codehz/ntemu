"""Run one guest and compare its status and optional byte output."""
import argparse
import os
from pathlib import Path
import shlex
import subprocess
import sys

from paths import FIXTURES, NTEMU, fixture
from runtime import disable_themes


def cleanup():
    for pattern in ('nt-file-*.tmp', 'nt-dir-*.tmp'):
        for path in FIXTURES.glob(pattern):
            if path.is_symlink() or path.is_file():
                path.unlink(missing_ok=True)


def main(argv):
    parser = argparse.ArgumentParser()
    parser.add_argument('name')
    parser.add_argument('--expect')
    parser.add_argument('--exit', type=int, default=0)
    parser.add_argument('--stdout-only', action='store_true')
    parser.add_argument('--cmd', action='store_true')
    parser.add_argument('--classic', action='store_true')
    extra = []
    if '--' in argv:
        index = argv.index('--')
        extra = argv[index + 1:]
        argv = argv[:index]
    args = parser.parse_args(argv)
    if args.classic:
        disable_themes(os.environ['NTEMU_INSTANCE'])
    command = ['timeout', '-k', '2', '20', str(NTEMU), 'run', '--log', '0']
    if args.cmd:
        if not Path('rootfs/Windows/System32/cmd.exe').is_file():
            print('Skipping cmd: no rootfs/Windows/System32/cmd.exe')
            return 77
        command.extend([r'C:\Windows\System32\cmd.exe', '/c', 'echo', 'hello', 'world'])
    else:
        command.append(str(fixture(args.name)))
    command.extend(extra)
    expected = None if args.expect is None else args.expect.encode()
    try:
        cleanup()
        if not args.cmd and not Path(fixture(args.name)).is_file():
            raise FileNotFoundError(fixture(args.name))
        result = subprocess.run(command, stdout=subprocess.PIPE,
                                stderr=None if args.stdout_only else subprocess.STDOUT)
    except OSError as error:
        print(f'{args.name}: {shlex.join(command)}: {error}', file=sys.stderr)
        return 1
    finally:
        cleanup()
    output = result.stdout
    if expected is None:
        sys.stdout.buffer.write(output)
    if args.cmd:
        output = output.replace(b'\r', b'')
    output = output.rstrip(b'\n')
    if (result.returncode != args.exit or not 0 <= result.returncode < 124
            or (expected is not None and output != expected)):
        print(f'{args.name}: {shlex.join(command)}\n'
              f'exit {result.returncode}, expected {args.exit}; '
              f'output {output!r}, expected {expected!r}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
