import tempfile

from python_guest import check_guest, guest_path

with tempfile.TemporaryDirectory(dir='build') as folder:
    check_guest('files', ['locks', 'sharing', 'sqlite3'], guest_path(folder))
