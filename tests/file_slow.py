#!/usr/bin/env python3
"""Hold an actual server open(2) on a Linux lease while another guest runs."""
import fcntl
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
from paths import FIXTURES, NTEMU
from runtime import runtime
from with_session import private_instance


def main(ntemu=NTEMU, fixtures=FIXTURES):
    with tempfile.TemporaryDirectory(prefix="ntemu-file-") as tmp, private_instance() as instance:
        env = dict(os.environ, NTEMU_INSTANCE=instance, NTEMU_DISPLAY="headless")
        exe = shutil.copy(Path(fixtures) / "file.exe", tmp)
        guest = [ntemu, "exec", "--instance", instance, "--log", "0"]
        with (runtime(instance, env=env, ntemu=ntemu),
              open(Path(tmp) / "nt-file-a.tmp", "wb") as leased):
            # The kernel requests a lease break when the server opens the file.
            # No sleep, artificial server delay, or scheduler timing assumption.
            signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGIO})
            fcntl.fcntl(leased, fcntl.F_SETLEASE, fcntl.F_WRLCK)
            with subprocess.Popen(guest + [exe], env=env, stdout=subprocess.PIPE) as slow:
                try:
                    if not signal.sigtimedwait({signal.SIGIO}, 5):
                        raise RuntimeError("file.exe failed to reach the leased open")
                    out = subprocess.check_output(guest + [Path(fixtures) / "pipes.exe"], env=env, timeout=5)
                    if out.strip() != b"pipes ok" or slow.poll() is not None:
                        raise RuntimeError("second guest did not finish during the blocked open")
                    fcntl.fcntl(leased, fcntl.F_SETLEASE, fcntl.F_UNLCK)
                    out, _ = slow.communicate(timeout=5)
                    if slow.returncode or out.strip() != b"file ok":
                        raise RuntimeError(f"file.exe failed after lease release: {out!r}")
                finally:
                    if slow.poll() is None:
                        slow.kill()
    print("slow file ok")


if __name__ == "__main__":
    main(*sys.argv[1:])
