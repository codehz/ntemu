"""Check transitive layer boundaries using each production target's compiler flags."""
import json
from pathlib import Path
import shlex
import subprocess
import sys

from paths import BUILD

SRC = Path(__file__).resolve().parents[1] / 'src'
PUBLIC = ('common', 'abi', 'wire')


def core_commands():
    database = BUILD / 'compile_commands.json'
    production = BUILD / 'src'
    missing = {'common', 'client', 'server'}
    for entry in json.loads(database.read_text()):
        directory = Path(entry['directory'])
        source = (directory / entry['file']).resolve()
        layer = source.parent.name
        if source.parent.parent != SRC or source.suffix != '.cpp' or layer not in ('common', 'client', 'server'):
            continue
        argv = entry.get('arguments') or shlex.split(entry['command'])
        output = entry.get('output')
        flags = []
        args = iter(argv)
        for arg in args:
            if arg == '-o':
                output = next(args)
            elif arg in ('-MF', '-MT', '-MQ', '-MJ'):
                next(args)
            elif arg in ('-c', '-MD', '-MMD', '-MP', '-MG', '-M', '-MM') or arg.startswith(('-MF', '-MT', '-MQ', '-MJ')):
                continue
            elif arg != entry['file']:
                flags.append(arg)
        # src/CMakeLists.txt splits these layers across several targets.
        # Exclude test targets that compile the same sources with other flags.
        if not output or not (directory / output).resolve().is_relative_to(production):
            continue
        missing.discard(layer)
        yield directory, source, flags
    if missing:
        raise SystemExit(f'{database}: missing production compile commands for {sorted(missing)}')


def check(directory, source, flags, inputs):
    command = [*flags, '-MM', '-MT', 'layer', *inputs]
    result = subprocess.run(command, cwd=directory, stdout=subprocess.PIPE, text=True)
    target, _, deps = result.stdout.replace('\\\n', ' ').partition(':')
    if result.returncode or target != 'layer' or not deps.strip():
        raise SystemExit(f'{source}: dependency generation failed: {shlex.join(command)}')
    layer = source.parent.name
    for name in shlex.split(deps.replace('$$', '$'), posix=True):
        path = (directory / name).resolve()
        if not path.is_relative_to(SRC):
            continue
        other = path.relative_to(SRC).parts[0]
        if ((layer == 'common' and other not in PUBLIC)
                or (layer == 'client' and other == 'server')
                or (layer == 'server' and other in ('boot', 'client', 'runtime'))):
            raise SystemExit(f'{source}: forbidden dependency: {path}')


def main():
    public_checked = False
    for directory, source, flags in core_commands():
        check(directory, source, flags, [str(source)])
        if not public_checked and source.parent.name == 'common':
            inputs = []
            for layer in PUBLIC:
                for header in sorted((SRC / layer).glob('*.hpp')):
                    inputs.extend(['-include', str(header)])
            check(directory, source.parent / 'public headers', flags, [*inputs, '-x', 'c++', '/dev/null'])
            public_checked = True


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError) as error:
        sys.exit(str(error))
