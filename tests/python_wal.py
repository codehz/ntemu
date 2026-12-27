import tempfile

from python_guest import check_guest, guest_path

with tempfile.TemporaryDirectory(dir='build') as folder:
    check_guest('wal', ['snapshot', 'competing writer', 'checkpoint'], guest_path(folder))
