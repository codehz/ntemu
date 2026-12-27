"""Windows Ninja drives Windows LLVM, including depfiles and failed builds."""
from pathlib import Path
import tempfile

from llvm_compat import llvm, run, windows

ninja = Path('.work/ninja/ninja.exe')
clang = llvm / 'bin/clang.exe'

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    (root / 'build.ninja').write_text(f'''rule cc
  command = "{windows(clang)}" -MMD -MF $out.d -c $in -o $out
  depfile = $out.d
  deps = gcc
rule link
  command = "{windows(clang)}" $in -o $out
build main.obj: cc main.c
build value.obj: cc value.c
build app.exe: link main.obj value.obj
''')
    (root / 'main.c').write_text('''#include <stdio.h>
#include <stdlib.h>
unsigned value(void);
int main(int argc, char **argv) {
    if (argc != 2) return 1;
    unsigned result = value() + atoi(argv[1]);
    printf("result=%u\\n", result);
    return result;
}
''')
    (root / 'value.c').write_text('#include "value.h"\nunsigned value(void) { return VALUE; }\n')
    header = root / 'value.h'

    def build(code=0):
        return run(ninja, '-C', windows(root), '-j2', '-v', 'app.exe', code=code)

    def check(value):
        output = run(root / 'app.exe', '3', code=value + 3)
        if output.splitlines() != [f'result={value + 3}'.encode()]:
            raise SystemExit(f'Incorrect CRT output: {output!r}')
        if b'no work to do' not in build():
            raise SystemExit('Unexpected rebuild without source changes')

    header.write_text('#define VALUE 42\n')
    build()
    check(42)
    header.write_text('#define VALUE 17\n')
    output = build()
    if b'main.c' in output or b'value.c' not in output:
        raise SystemExit(f'Incorrect header dependency rebuild: {output!r}')
    check(17)
    header.write_text('#error broken_header\n')
    if b'broken_header' not in build(1):
        raise SystemExit('Missing compiler diagnostic')
    header.write_text('#define VALUE 23\n')
    build()
    check(23)
    print('PASS Ninja -j2, Clang UCRT linking, depfiles, selective rebuild, diagnostics and recovery')
