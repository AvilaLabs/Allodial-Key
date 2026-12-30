"""How every small server of ours closes: whoever sends more than it wants still gets to read the answer."""

import contextlib
import socket
import threading
import time
import unittest
from unittest import mock

from authority import app, browser, server, web, webcam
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
        size = (1 << 20) + 1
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

    def closed_after(self, c) -> float:
        start = time.monotonic()
        with contextlib.suppress(ConnectionError):
            while c.recv(65536):
                pass
            while True:         # its half is closed at once, and the rest when it gives up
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
            with self.assertRaises(ConnectionError):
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
        with mock.patch.object(inbox, 'HTTP_THREADS', 3), mock.patch.object(browser, 'REST_TIME', 60):
            srv = inbox.http_server(box)
            at = self.start(srv)
            for size in (2, 1 << 30):
                for _ in range(8):
                    c, answer = self.ask(at, '/authority/v0/find', size, 2)     # and stays connected
                    self.assertEqual(answer[9:12], b'200' if size == 2 else b'400')
                    if size == 2:
                        while c.recv(65536):
                            pass
            c, answer = self.ask(at, '/authority/v0/find', 2, 2)
            self.assertEqual(answer[9:12], b'200')
            self.assertLessEqual(srv.count, 6)
