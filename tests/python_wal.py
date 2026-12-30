import tempfile

from python_guest import check_guest, guest_path
from paths import BUILD

with tempfile.TemporaryDirectory(dir=BUILD) as folder:
    check_guest('wal', ['snapshot', 'competing writer', 'checkpoint'], guest_path(folder))
