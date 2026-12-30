"""How every small server of ours closes: whoever sends more than it wants still gets to read the answer."""

import contextlib
import socket
import threading
import time
import unittest
from unittest import mock

from authority import app, browser, server, waits, web, webcam
from authority.recognizer import Recognizer
from inbox import app as mail
from inbox import server as inbox


def handler(of, **more):
    return type('Handler', (of,), more)


def servers() -> dict:
    """Each with a request that it refuses by its first lines alone."""
    def ours(of, **more):
        return browser.OwnServer(('127.0.0.1', 0), handler(of, **more))
    return {'recognizer, too long': (server.make_server(Recognizer('shop.example')), '/authority/v0/signin'),
            'recognizer, unknown': (server.make_server(Recognizer('shop.example')), '/x'),
            'site, a form': (web.make_site_server()[0], '/authority/v0/return/signin'),
            'site, an owner': (web.make_site_server()[0], '/authority/v0/replace'),
            'app': (app.make_app_server(None, 0), '/approve'),
            'webcam': (ours(webcam._Handler, key='x', exchange=None), '/look'),
            'mail': (ours(mail._Handler, key='x', app=None), '/api/list'),
            'inbox': (inbox.http_server(None), '/authority/v0/signin')}


class Closing(unittest.TestCase):
    def start(self, srv) -> tuple:
        threading.Thread(target=srv.serve_forever, kwargs={'poll_interval': 0.02}, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return srv.server_address[:2]

    def ask(self, at: tuple, path: str, size: int, sent: int):
        """A request of `size` bytes, `sent` of them already, and the answer, read as far as it is there."""
        c = socket.create_connection(at, 10)
        self.addCleanup(c.close)
        c.sendall(f'POST {path} HTTP/1.1\r\nHost: x\r\nContent-Length: {size}\r\n\r\n'.encode() + bytes(sent))
        return c, c.recv(12)

    def test_the_rest_may_still_come(self):
        """The answer is there after the first lines, and the sender goes on all the same, as a browser does."""
        size = server.BODY_MAX + 1      # the largest of the three
        for name, (srv, path) in servers().items():
            with self.subTest(name):
                c, answer = self.ask(self.start(srv), path, size, 100000)
                self.assertIn(answer[9:12], (b'400', b'403', b'404'))
                time.sleep(0.05)        # enough for it to have closed
                for _ in range(9):
                    c.sendall(bytes(100000))
                    time.sleep(0.005)
                c.sendall(bytes(size - 1000000))
                whole = b''
                while part := c.recv(65536):
                    whole += part
                self.assertIn(b'\r\n\r\n', whole)

    def until(self, true):
        end = time.monotonic() + 20
        while not true():
            self.assertLess(time.monotonic(), end)
            time.sleep(0.01)

    def closed_after(self, c) -> float:
        start = time.monotonic()
        with contextlib.suppress(OSError):
            while c.recv(65536):
                pass
            while time.monotonic() - start < 60:         # its half is closed at once, and the rest when it gives up
                c.send(b'x')
                time.sleep(0.01)
        return time.monotonic() - start

    def test_not_for_ever(self):
        """Neither for one that sends a little now and then, nor for one that sends without an end."""
        for name, (srv, path) in servers().items():
            with self.subTest(name), mock.patch.object(browser, 'REST_TIME', 0.3):
                c, _ = self.ask(self.start(srv), path, 1 << 30, 10)
                self.assertTrue(0.2 < self.closed_after(c) < 30)
        at = self.start(server.make_server(Recognizer('shop.example')))
        with mock.patch.object(browser, 'REST_TIME', 60), mock.patch.object(browser, 'REST_MAX', 1 << 18):
            c, _ = self.ask(at, '/x', 1 << 30, 10)
            start = time.monotonic()
            with self.assertRaises(OSError):
                for _ in range(1000):
                    c.sendall(bytes(1 << 16))
            self.assertLess(time.monotonic() - start, 30)

    def test_nothing_is_waited_for_without_a_reason(self):
        """A request that said it has no more than its first lines."""
        with mock.patch.object(browser.Server, 'linger', side_effect=AssertionError) as linger:
            c = socket.create_connection(self.start(server.make_server(Recognizer('shop.example'))), 10)
            self.addCleanup(c.close)
            c.sendall(b'GET /authority/v0/info HTTP/1.1\r\n\r\n')
            while c.recv(65536):
                pass
        linger.assert_not_called()

    def test_an_inbox_that_is_full(self):
        """No place is held by a request that was read to its end, and one of the others makes room for the next."""
        box = mock.Mock()
        box.handle.return_value = {'ok': True}
        with mock.patch.object(inbox, 'HTTP_THREADS', 3), mock.patch.object(browser, 'REST_TIME', 60), mock.patch.object(waits, 'WAKE', 0.1):
            srv = inbox.http_server(box)
            at = self.start(srv)
            for size in (2, 1 << 30):
                for _ in range(8):
                    self.until(lambda: srv.count <= 3)      # who was ended is gone soon
                    c, answer = self.ask(at, '/authority/v0/find', size, 2)     # and stays connected
                    self.assertEqual(answer[9:12], b'200' if size == 2 else b'400')
                    if size == 2:
                        while c.recv(65536):
                            pass
            c, answer = self.ask(at, '/authority/v0/find', 2, 2)
            self.assertEqual(answer[9:12], b'200')


class Deaf:
    """A socket as Windows has it: who waits there isn't woken when another thread shuts it down, and hears of it only when they ask
    without waiting."""

    def __init__(self, sock):
        self.sock, self.shut = sock, False

    def recv(self, n):
        if not self.shut:
            return self.sock.recv(n)
        if self.sock.gettimeout() == 0:
            raise OSError(10058, 'shut down')
        time.sleep(self.sock.gettimeout())
        raise TimeoutError

    def settimeout(self, seconds):
        self.sock.settimeout(seconds)


class Waits(unittest.TestCase):
    def setUp(self):
        self.here, self.there = socket.socketpair()
        self.addCleanup(self.here.close)
        self.addCleanup(self.there.close)

    def took(self, do, error) -> float:
        start = time.monotonic()
        with self.assertRaises(error):
            do()
        return time.monotonic() - start

    def test_nothing_comes(self):
        for wake in (None, 0.05):
            with mock.patch.object(waits, 'WAKE', wake):
                self.assertTrue(0.25 < self.took(lambda: waits.wait(self.here, lambda: self.here.recv(9), 0.3), TimeoutError) < 20)

    def test_late(self):
        with mock.patch.object(waits, 'WAKE', 0.05):
            threading.Timer(0.3, self.there.sendall, [b'late']).start()
            self.assertEqual(waits.wait(self.here, lambda: self.here.recv(9), 30), b'late')
            self.assertEqual(self.here.gettimeout(), 30)

    def test_shut_down_by_another_thread(self):
        threading.Timer(0.2, self.here.shutdown, [socket.SHUT_RDWR]).start()
        start = time.monotonic()
        with contextlib.suppress(OSError):      # Windows says it this way
            self.assertEqual(waits.wait(self.here, lambda: self.here.recv(9), 60), b'')
        self.assertLess(time.monotonic() - start, 20)

    def test_shut_down_where_nobody_is_woken(self):
        deaf = Deaf(self.here)
        with mock.patch.object(waits, 'WAKE', 0.1):
            threading.Timer(0.3, lambda: setattr(deaf, 'shut', True)).start()
            self.assertLess(self.took(lambda: waits.wait(deaf, lambda: deaf.recv(9), 60), OSError), 20)

    def test_to_one_that_reads_slowly(self):
        data, got = bytes(range(256)) * 20000, []

        def read():
            while part := self.there.recv(100000):
                got.append(part)
                time.sleep(0.005)
        t = threading.Thread(target=read)
        with mock.patch.object(waits, 'WAKE', 0.001):
            t.start()
            waits.send(self.here, data, 30)
        self.here.shutdown(socket.SHUT_WR)
        t.join(30)
        self.assertEqual(b''.join(got), data)

    def test_to_one_that_does_not_read(self):
        with mock.patch.object(waits, 'WAKE', 0.05):
            def more():
                while True:
                    waits.send(self.here, bytes(1 << 20), 0.3)
            self.took(more, TimeoutError)
