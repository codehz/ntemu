"""Locations in the selected ntemu build tree."""
import os
from pathlib import Path

BUILD = Path(os.environ.get('NTEMU_BUILD_DIR') or Path(__file__).resolve().parents[1] / 'build').resolve()
NTEMU = str(BUILD / 'ntemu')
FIXTURES = BUILD / 'tests'


def fixture(name: str) -> str:
    return str(FIXTURES / (name + '.exe'))
