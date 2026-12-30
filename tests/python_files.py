import tempfile

from python_guest import check_guest, guest_path
from paths import BUILD

with tempfile.TemporaryDirectory(dir=BUILD) as folder:
    check_guest('files', ['locks', 'sharing', 'sqlite3'], guest_path(folder))
