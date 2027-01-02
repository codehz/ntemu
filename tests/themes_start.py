"""Exercise stock Themes startup policy across cold logins of one private instance."""
import os
import re
import subprocess
from time import monotonic

from paths import NTEMU, fixture
from runtime import runtime

instance = os.environ['NTEMU_INSTANCE']


def run(*args):
    return subprocess.check_output([NTEMU, 'exec', '--instance', instance, '--log', '0', *args], timeout=15)


for start, change in [(2, 'demand'), (3, 'disabled'), (4, 'auto'), (2, None)]:
    before = monotonic()
    with runtime(instance):
        elapsed = monotonic() - before
        config = run('sc.exe', 'qc', 'Themes')
        assert re.search(rb'START_TYPE\s*:\s*%d\b' % start, config), config
        state = run('sc.exe', 'queryex', 'Themes')
        expected = 4 if start == 2 else 1
        assert re.search(rb'STATE\s*:\s*%d\b' % expected, state), state
        probe = fixture('user_theme')
        if start == 2:
            run(probe, '--registered')
            run(probe)
            result = 'registered, Aero'
        else:
            result = run(probe, '--offline').decode().strip()
            if start == 4:
                assert result == 'style inactive', result
                run(probe, '--classic')
            else:
                # Manual start: UXInit can load Aero without the service.
                assert result == 'style active', result
                run(probe)
        # A working UxTheme hook alone doesn't prove that the nonclient
        # hit tests and maximized/restored frames use the same style.
        if start != 4:
            run(fixture('user_seamless'), '--aero')
        if change:
            run('sc.exe', 'config', 'Themes', 'start=', change)
        # Private runs also wait for SCM rundown. Measure that separately
        # from the cold login so a shutdown delay isn't charged to UXInit.
        stopping = monotonic()
    print(f'Start={start} state={expected} {result} ready={elapsed:.3f}s '
          f'shutdown={monotonic() - stopping:.3f}s', flush=True)
