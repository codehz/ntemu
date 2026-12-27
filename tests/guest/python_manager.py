import multiprocessing as mp
from multiprocessing.connection import address_type
import os


def update(values, events):
    values['child'] = values['parent'] + 1
    events.append(os.getpid())


if __name__ == '__main__':
    with mp.Manager() as manager:
        assert address_type(manager.address) == 'AF_PIPE'
        values = manager.dict(parent=41)
        events = manager.list()
        events.append(os.getpid())
        assert values['parent'] == 41 and events[:] == [os.getpid()]
        print('PASS Manager AF_PIPE proxies')
        child = mp.get_context('spawn').Process(target=update, args=(values, events))
        child.start()
        child.join(8)
        assert child.exitcode == 0, child.exitcode
        assert values.copy() == {'parent': 41, 'child': 42}
        assert events[:] == [os.getpid(), child.pid]
        child.close()
        print('PASS Manager child writes')
    assert manager._process.exitcode == 0 and not mp.active_children()
    print('PASS Manager shutdown')
