import multiprocessing as mp
import os
import sys


def worker(writer, values):
    with writer:
        writer.send((os.getpid(), mp.get_start_method(), sum(n*n for n in values)))


if __name__ == '__main__':
    assert sys.platform == 'win32'
    ctx = mp.get_context('spawn')
    reader, writer = ctx.Pipe(duplex=False)
    child = ctx.Process(target=worker, args=(writer, [2, 5, 9]))
    child.start()
    writer.close()
    with reader:
        result = reader.recv()
    child.join(5)
    assert child.exitcode == 0, child.exitcode
    assert child.pid != os.getpid() and result == (child.pid, 'spawn', 110), result
    child.close()
    print('PASS Windows spawn result')
