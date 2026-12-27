"""Run inside the unmodified Windows embeddable interpreter."""
import os
import sys

assert sys.platform == 'win32' and sys.maxsize > 2**32 and __debug__
assert os.urandom(32) != os.urandom(32)
print('PASS Windows Python', flush=True)

import socket


def sockets():
    for family, host in ((socket.AF_INET, '127.0.0.1'), (socket.AF_INET6, '::1')):
        results = socket.getaddrinfo('localhost', 0, family, socket.SOCK_STREAM)
        assert any(entry[4][0] == host for entry in results)
        with socket.socket(family) as server:
            server.bind((host, 0))
            server.listen()
            with socket.create_connection((host, server.getsockname()[1])) as client:
                peer, address = server.accept()
                with peer:
                    assert address[0] == host
                    client.sendall(b'hello')
                    client.shutdown(socket.SHUT_WR)
                    with peer.makefile('rb') as stream:
                        assert stream.read() == b'hello'
        with socket.socket(family, socket.SOCK_DGRAM) as udp:
            udp.bind((host, 0))
            udp.sendto(b'data', udp.getsockname())
            assert udp.recvfrom(64) == (b'data', udp.getsockname())


sockets()
print('PASS socket', flush=True)

import selectors


def readiness():
    left, right = socket.socketpair()
    with left, right, selectors.DefaultSelector() as selector:
        assert isinstance(selector, selectors.SelectSelector)
        left.setblocking(False)
        key = selector.register(left, selectors.EVENT_READ)
        assert selector.select(0.01) == []
        right.sendall(b'x')
        assert selector.select(1) == [(key, selectors.EVENT_READ)]
        assert left.recv(1) == b'x'
        key = selector.modify(left, selectors.EVENT_WRITE)
        assert selector.select(1) == [(key, selectors.EVENT_WRITE)]
        selector.unregister(left)


readiness()
print('PASS selectors', flush=True)

import asyncio


async def proactor():
    loop = asyncio.get_running_loop()
    assert isinstance(loop, asyncio.ProactorEventLoop)
    with socket.socket() as server, socket.socket() as client:
        server.bind(('127.0.0.1', 0))
        server.listen()
        server.setblocking(False)
        client.setblocking(False)
        (peer, _), _ = await asyncio.gather(loop.sock_accept(server), loop.sock_connect(client, server.getsockname()))
        with peer:
            peer.setblocking(False)
            waiting = asyncio.create_task(loop.sock_recv(peer, 1))
            await asyncio.sleep(0.01)
            assert waiting.cancel()
            try:
                await waiting
            except asyncio.CancelledError:
                pass
            else:
                raise AssertionError('read was not cancelled')
            incoming = loop.sock_recv(peer, 1)
            data, _ = await asyncio.gather(incoming, loop.sock_sendall(client, b'y'))
            assert data == b'y'
            await loop.sock_sendall(peer, b'z')
            assert await loop.sock_recv(client, 1) == b'z'


asyncio.run(proactor())
print('PASS asyncio.ProactorEventLoop', flush=True)
