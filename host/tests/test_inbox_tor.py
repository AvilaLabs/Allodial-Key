"""The inbox over a slow way, and over the real Tor.

  python3 -m unittest tests.test_inbox_tor
  TOR=/usr/sbin/tor python3 -m unittest tests.test_inbox_tor      starts that Tor for itself, with an onion service

The second needs the internet and takes some minutes.  The server is on this machine and holds test keys only.
"""

import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest

from inbox import client, mail, server
from tests.test_inbox import DOMAIN, Running


class SlowWay(Running):
    """What a long way does to a big message: it takes longer than any one step may."""

    def between(self, pause: float, stop_after: int = None) -> str:
        """The address of something that passes the server's answers on slowly, and may break off"""
        front = socket.create_server(('127.0.0.1', 0))
        self.addCleanup(front.close)

        def one(c):
            with c, socket.create_connection(('127.0.0.1', self.http.server_address[1])) as up:
                threading.Thread(target=pump, args=(c, up, 0, None), daemon=True).start()
                pump(up, c, pause, stop_after)
                for s in (c, up):
                    try:
                        s.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass            # the other side has gone already

        def pump(a, b, pause, left):
            try:
                while (left is None or left > 0) and (data := a.recv(20000)):
                    b.sendall(data)
                    left = left and left - len(data)
                    time.sleep(pause if len(data) > 5000 else 0)
            except OSError:
                pass

        def run():
            while True:
                try:
                    c, _ = front.accept()
                except OSError:
                    return
                threading.Thread(target=one, args=(c,), daemon=True).start()
        threading.Thread(target=run, daemon=True).start()
        return f'http://127.0.0.1:{front.getsockname()[1]}'

    def test_a_big_answer_may_take_longer_than_a_step(self):
        self.claimed(me='open')
        self.send()
        real, server._Handler.timeout = server._Handler.timeout, 1
        self.addCleanup(setattr, server._Handler, 'timeout', real)
        self.inbox.store.read = lambda mid: bytes(12 << 20)        # more than the buffers on the way hold
        conn, t = client.Connection(self.holder, DOMAIN, self.between(0.005)), time.monotonic()
        got = conn.call('get', id=conn.call('list')['messages'][0]['id'])
        self.assertEqual(len(got), 12 << 20)
        self.assertGreater(time.monotonic() - t, 2)

    def test_an_answer_that_breaks_off(self):
        self.claimed(me='open')
        self.send('me', 'words ' * 100000)
        self.conn.sign_in()
        conn = client.Connection(self.holder, DOMAIN, self.between(0, 200000))
        conn.session = self.conn.session
        with self.assertRaisesRegex(OSError, 'broke off'):
            client.fetch(conn, self.local)
        self.assertEqual(self.local.ids(), [])
        self.assertEqual(len(client.fetch(self.conn, self.local)[0]), 1)


@unittest.skipUnless(os.environ.get('TOR'), 'no TOR')
class RealTor(Running):
    def setUp(self):
        super().setUp()
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        with socket.create_server(('127.0.0.1', 0)) as s:
            self.socks = s.getsockname()[1]
        self.log = os.path.join(d, 'log')
        with open(os.path.join(d, 'torrc'), 'w') as f:
            f.write(f'DataDirectory {d}/data\nSocksPort 127.0.0.1:{self.socks}\nHiddenServiceDir {d}/service\n'
                    f'HiddenServicePort 80 127.0.0.1:{self.http.server_address[1]}\nLog notice file {self.log}\n')
        self.tor = subprocess.Popen([os.environ['TOR'], '-f', os.path.join(d, 'torrc')], stdout=subprocess.DEVNULL)
        self.addCleanup(self.tor.wait)
        self.addCleanup(self.tor.kill)
        self.until(lambda: 'Bootstrapped 100%' in self.said(), 180)
        with open(os.path.join(d, 'service', 'hostname')) as f:
            self.onion = 'http://' + f.read().strip()
        self.conn = client.Connection(self.holder, DOMAIN, self.onion, f'socks5://127.0.0.1:{self.socks}')
        self.until(self.reached, 180)

    def said(self) -> str:
        try:
            with open(self.log) as f:
                return f.read()
        except FileNotFoundError:
            return ''

    def until(self, ready, seconds):
        end = time.monotonic() + seconds
        while not ready():
            self.assertLess(time.monotonic(), end, self.said()[-2000:])
            self.assertIsNone(self.tor.poll(), 'Tor stopped')
            time.sleep(1)

    def reached(self) -> bool:
        try:
            return self.conn.info()['context'] == DOMAIN
        except OSError:         # the service is not known to the network yet
            return False

    def test_a_day_with_it(self):
        self.assertRegex(self.onion, r'\Ahttp://[a-z2-7]{56}\.onion\Z')
        self.claimed(me='open', keys='held')
        self.send('me', 'words ' * 100000)
        self.send('keys', 'the reset link', 'noreply@github.com')
        new, held = client.fetch(self.conn, self.local)
        self.assertEqual((len(new), len(held)), (1, 1))
        self.conn.release([held[0]['id']])
        new = client.fetch(self.conn, self.local)[0]
        self.assertIn('the reset link', mail.text(self.local.read(new[0])))
        self.assertEqual(len(self.local.copies()), 1)
        self.tor.kill()                 # it is not gone around
        self.tor.wait()
        with self.assertRaises(OSError):
            self.conn.call('list')


if __name__ == '__main__':
    unittest.main()
