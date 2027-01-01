"""Run a scenario with a read-only installation plus a sparse fixture layer."""
import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def run_template(command, *, files=(), system32=(), hosts=None):
    source = Path(os.getenv('NTEMU_ROOT') or 'rootfs').resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix='ntemu-template-') as tmp:
        work = Path(tmp).resolve()
        layer = work / 'fixtures'
        layer.mkdir()
        system = layer / 'Windows/System32'
        if system32:
            system.mkdir(parents=True)
        for dest, images in ((layer, files), (system, system32)):
            for image in images:
                # Instance initialization materializes regular-file symlinks.
                (dest / image.name).symlink_to(image.resolve(strict=True))
        if hosts is not None:
            etc = system / 'drivers/etc'
            etc.mkdir(parents=True)
            (etc / 'hosts').write_text(hosts)
        # Relative layer names keep punctuation in source/build paths out of
        # mount options. Only the child sees mounts; cleanup runs outside it.
        script = '''
            here=$PWD
            cd "$1"
            mkdir base merged
            mount --bind "$2" base
            mount -t overlay -o ro,userxattr,lowerdir=fixtures:base overlay merged
            export NTEMU_ROOT="$PWD/merged"
            cd "$here"
            shift 2
            exec "$@"
        '''
        status = subprocess.run(['unshare', '-rm', 'sh', '-ec', script, 'with_template',
                                 work, source, *command]).returncode
    sys.exit(status if status >= 0 else 128 - status)


def with_hosts(contents):
    if sys.argv[1:] != ['--private-hosts']:
        run_template([sys.executable, sys.argv[0], '--private-hosts'], hosts=contents)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--file', action='append', type=Path, default=[])
    parser.add_argument('--system32', action='append', type=Path, default=[])
    parser.add_argument('command', nargs='+')
    args = parser.parse_args()
    run_template(args.command, files=args.file, system32=args.system32)
