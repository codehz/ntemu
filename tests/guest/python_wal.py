import os
import sqlite3
import subprocess
import sys

path = os.path.join(sys.argv[1], 'shared.db')


def connect():
    db = sqlite3.connect(path, isolation_level=None, timeout=0)
    db.execute('pragma wal_autocheckpoint=0')
    return db


def rows(db):
    return db.execute('select value from data order by rowid').fetchall()


def child(action):
    subprocess.run([sys.executable, __file__, sys.argv[1], action], check=True, timeout=8)


db = connect()
if len(sys.argv) == 3:
    assert db.execute('pragma journal_mode').fetchone() == ('wal',)
    assert rows(db) == ([(1,)] if sys.argv[2] == 'write' else [(1,), (2,)])
    if sys.argv[2] == 'write':
        db.execute('insert into data values (2)')
        # The parent pins a read snapshot while the child tries to truncate the WAL.
        busy, log, copied = db.execute('pragma wal_checkpoint(truncate)').fetchone()
        assert busy == 1 and 0 <= copied < log, (busy, log, copied)
    else:
        try:
            db.execute('begin immediate')
        except sqlite3.OperationalError as error:
            assert error.sqlite_errorcode == sqlite3.SQLITE_BUSY, error
        else:
            raise AssertionError('second writer acquired the write lock')
    db.close()
    sys.exit()

assert db.execute('pragma journal_mode=wal').fetchone() == ('wal',)
db.execute('create table data(value integer)')
db.execute('insert into data values (1)')
db.execute('begin')
assert rows(db) == [(1,)]
child('write')
assert rows(db) == [(1,)]
db.commit()
assert rows(db) == [(1,), (2,)]
print('PASS snapshot')

db.execute('begin immediate')
db.execute('insert into data values (3)')
child('contend')
db.commit()
print('PASS competing writer')

assert os.path.getsize(path + '-wal') > 0
assert db.execute('pragma wal_checkpoint(truncate)').fetchone() == (0, 0, 0)
assert os.path.getsize(path + '-wal') == 0
db.close()
db = connect()
assert rows(db) == [(1,), (2,), (3,)]
assert db.execute('pragma integrity_check').fetchall() == [('ok',)]
db.close()
print('PASS checkpoint')
