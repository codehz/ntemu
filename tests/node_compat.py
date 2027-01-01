"""Run Windows Node with normal V8 settings, including libuv's child job."""
import os
from pathlib import Path
import subprocess
from paths import NTEMU

node = Path(os.environ.get('NTEMU_NODE', '.work/node/node.exe'))
if not node.is_file():
    raise SystemExit(f'Missing {node}; set NTEMU_NODE to Windows x64 node.exe')

script = r'''
const {spawn} = require('node:child_process');
const assert = require('node:assert/strict');
setTimeout(() => {
    const child = spawn('cmd.exe', ['/d', '/c', 'echo stdout&echo stderr 1>&2&exit /b 7']);
    child.stdout.pipe(process.stdout);
    child.stderr.pipe(process.stderr);
    child.on('close', (code, signal) => {
        assert.equal(signal, null);
        assert(child.stdout.readableEnded && child.stderr.readableEnded);
        setImmediate(() => { process.exitCode = code; });
    });
}, 5);
'''
result = subprocess.run([NTEMU, 'run', '--log', '0', str(node), '-e', script],
                        capture_output=True, timeout=20)
if (result.returncode != 7 or result.stdout.splitlines() != [b'stdout'] or
        result.stderr.splitlines() != [b'stderr ']):
    raise SystemExit(f'Node exit {result.returncode}: stdout={result.stdout!r} stderr={result.stderr!r}')
print('PASS Node timers, child pipes, EOF and exit code')
