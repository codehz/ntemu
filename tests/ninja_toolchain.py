"""Windows Ninja drives Windows LLVM, including depfiles and failed builds."""
from pathlib import Path
import tempfile

from llvm_compat import clang, kernel32, lld, run, windows

ninja = Path('.work/ninja/ninja.exe')

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    (root / 'build.ninja').write_text(f'''rule cc
  command = "{windows(clang)}" --target=x86_64-w64-mingw32 -MMD -MF $out.d -c $in -o $out
  depfile = $out.d
  deps = gcc
rule link
  command = "{windows(lld)}" -flavor link /entry:mainCRTStartup /subsystem:console /nodefaultlib $in "{windows(kernel32)}" /out:$out
build main.obj: cc main.c
build value.obj: cc value.c
build app.exe: link main.obj value.obj
''')
    (root / 'main.c').write_text('''__declspec(dllimport) void ExitProcess(unsigned);
unsigned value(void);
void mainCRTStartup(void) { ExitProcess(value()); }
''')
    (root / 'value.c').write_text('#include "value.h"\nunsigned value(void) { return VALUE; }\n')
    header = root / 'value.h'

    def build(code=0):
        return run(ninja, '-C', windows(root), '-j2', '-v', 'app.exe', code=code)

    def check(value):
        run(root / 'app.exe', code=value)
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
    print('PASS Ninja -j2, Clang depfiles, selective rebuild, diagnostics and recovery')
