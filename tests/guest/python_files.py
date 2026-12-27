import _winapi as k
import msvcrt
import os
import sqlite3
import subprocess
import sys

folder = sys.argv[1]
path = os.path.join(folder, 'data')
db = os.path.join(folder, 'test.db')


def child(mode):
    subprocess.run([sys.executable, __file__, folder, mode], check=True, timeout=8)


def lock(f, mode=msvcrt.LK_NBLCK, denied=False, length=4):
    f.seek(2)
    try:
        msvcrt.locking(f.fileno(), mode, length)
    except OSError:
        if not denied:
            raise
    else:
        assert not denied, 'unexpected lock success'


def busy(conn):
    try:
        conn.execute('begin immediate')
    except sqlite3.OperationalError as e:
        assert e.sqlite_errorcode == sqlite3.SQLITE_BUSY, e
    else:
        raise AssertionError('second writer admitted')


if len(sys.argv) > 2:
    if sys.argv[2] == 'locks':
        with open(path, 'r+b', buffering=0) as f:
            lock(f, denied=True)
            f.seek(0)
            assert f.read(2) == b'ab'
            try:
                f.read(1)
            except OSError:
                pass
            else:
                raise AssertionError('locked read succeeded')
    elif sys.argv[2] == 'share':
        try:
            k.CreateFile(path, 0x40000000, 7, 0, 3, 0, 0)
        except OSError as e:
            assert e.winerror == 32, e
        else:
            raise AssertionError('unexpected write access')
        with open(path, 'rb') as f:
            assert f.read() == b'abcdef'
    else:
        conn = sqlite3.connect(db, timeout=0)
        assert conn.execute('select * from t').fetchall() == [(1,)]
        busy(conn)
        conn.close()
    sys.exit(0)

with open(path, 'w+b', buffering=0) as a, open(path, 'r+b', buffering=0) as b:
    a.write(b'abcdef')
    lock(a)
    lock(b, denied=True)
    lock(a, msvcrt.LK_UNLCK, denied=True, length=2)
    child('locks')
with open(path, 'r+b') as f:
    lock(f)
    lock(f, msvcrt.LK_UNLCK)
print('PASS locks')

h = k.CreateFile(path, 0x80000000, 1, 0, 3, 0, 0)
try:
    child('share')
finally:
    k.CloseHandle(h)
os.unlink(path)
print('PASS sharing')

conn = sqlite3.connect(db, timeout=0)
conn.execute('create table t(x)')
conn.execute('insert into t values (1)')
conn.commit()
conn.execute('insert into t values (2)')
other = sqlite3.connect(db, timeout=0)
busy(other)
child('sqlite')
conn.rollback()
other.execute('insert into t values (3)')
other.commit()
other.close()
conn.close()
conn = sqlite3.connect(db)
assert conn.execute('select * from t order by x').fetchall() == [(1,), (3,)]
assert conn.execute('pragma integrity_check').fetchone() == ('ok',)
conn.close()
print('PASS sqlite3')
