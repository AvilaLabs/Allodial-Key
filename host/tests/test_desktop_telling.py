"""Telling places of a new key: signed once, sent later, directly or through Tor.  The device is played by software.

  TOR=path python3 -m unittest tests.test_desktop_telling.RealTor     through the real network, to onion services here
PICTURES=dir saves the pages."""

import http.server
import json
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from unittest import mock

from authority import cli, secp, transport
from authority.device import USER_CANCELLED, DeviceError
from authority.recognizer import Recognizer
from authority.secret_store import FileStore
from authority.server import Client, make_server
from desktop import replace, setup, telling
from tests import test_desktop_inbox as N
from tests import test_desktop_key as D
from tests import test_desktop_replace as R
from tests import test_desktop_window as V
from desktop import words as telling_words
from tests.test_inbox import REAL_LOOKUP, Socks

DAY = 86400


class Device(N.SoftDevice):
    def swap(self, context, slot, curve, hash_pk, sequence, wallet, expect_pubkey=None, **kw):
        h = self._signs(('swap', context))
        if h._slot_keys(context, 1)[0] != expect_pubkey[0]:
            h = N.SoftwareHolder([R.SEEDS[self.seed - 1]])
        return self._out(h._swap_signed(context, slot, curve, hash_pk, sequence, [1]))


class Sites:
    """Some places with an account each, and what reached them: [(place, request)]"""

    def sign_ups(self, home, store, dev, *names):
        self.home, self.store, self.dev, self.sites, self.came, self.deaf = home, store, dev, {}, [], set()
        for name in names:
            rec = Recognizer(name)
            rec.handle = self.heard(rec, rec.handle)
            srv = make_server(rec, 0)
            srv.handle_error = lambda *a: None
            self.addCleanup(srv.server_close)
            self.addCleanup(srv.shutdown)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            self.sites[name] = rec
            holder, save = replace._holder(dev, home, store)
            url = f'http://127.0.0.1:{srv.server_address[1]}'
            c = Client(url)
            self.assertTrue(c.post('signup', holder.signup(c.info(), name))['ok'])
            holder.known[name]['url'] = url
            save()
        self.came.clear()
        dev.approved.clear()

    def heard(self, rec, handle):
        def one(name, body):
            self.came.append((rec.context, name))
            reply = handle(name, body)
            if (rec.context, name) in self.deaf:        # it took it, and the line broke before the answer
                raise ConnectionError
            return reply
        return one

    def generation(self, name) -> int:
        (a,) = self.sites[name].accounts.values()
        return a['generation']

    def signs_in(self, name) -> bool:
        holder, _ = replace._holder(None, self.home, self.store)
        c = Client(holder.known[name]['url'])
        return c.post('signin', holder.signin(c.info(), name))['ok']


@unittest.skipUnless(secp.native(), 'the signing library is not built')
class Telling(unittest.TestCase, Sites):
    NAMES = 'a.example', 'b.example', 'c.example', 'd.example', 'e.example'

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        store, dev = FileStore(tmp.name), Device([D.A])
        replace.move(dev, tmp.name, store)
        self.sign_ups(tmp.name, store, dev, *self.NAMES)
        replace.move(dev, tmp.name, store)

    def sign(self, *names):
        for name in names:
            telling.sign(self.dev, self.home, self.store, name)

    def file(self) -> str:
        with open(os.path.join(self.home, telling.NAME)) as f:
            return f.read()

    def test_signed_now_and_sent_later(self):
        self.sign('a.example', 'b.example')
        self.assertEqual((self.came, telling.waiting(self.home)), ([], {'a.example': '', 'b.example': ''}))
        self.assertTrue(self.signs_in('a.example'))         # with the key the place still has
        self.assertFalse(any(done for _, _, done in replace.told(self.home)))
        for g in (0, 1):
            for c, k in replace.keys(self.store, g)[0]:
                self.assertNotIn(k.hex(), self.file())
                self.assertNotIn(c.hex(), self.file())
        self.assertEqual(os.stat(os.path.join(self.home, telling.NAME)).st_mode & 0o077 if os.name == 'posix' else 0, 0)
        self.came.clear()
        asked = len(self.dev.calls), len(self.dev.approved)
        telling.send(self.home, self.store, 'a.example')
        self.assertEqual((len(self.dev.calls), len(self.dev.approved)), asked)
        self.assertEqual(self.came, [('a.example', 'replace')])     # and nothing else that would show how the app works
        self.assertEqual((self.generation('a.example'), self.generation('b.example')), (1, 0))
        self.assertEqual([c for c, _, done in replace.told(self.home) if done], ['a.example'])
        self.assertTrue(self.signs_in('a.example') and self.signs_in('b.example'))
        self.assertEqual(telling.waiting(self.home), {'b.example': ''})
        telling.send(self.home, self.store, 'a.example')            # twice does nothing
        self.assertEqual(self.generation('a.example'), 1)

    def test_a_new_seed(self):
        self.dev.another_seed()
        replace.move(self.dev, self.home, self.store)
        self.sign('a.example')
        self.assertEqual([x[0] for x in self.dev.approved], ['swap', 'replace'])
        self.assertTrue(self.signs_in('a.example'))
        self.deaf.add(('a.example', 'replace'))
        with self.assertRaises(setup.SetupError):
            telling.send(self.home, self.store, 'a.example')
        self.assertEqual([s[0] for s in telling.load(self.home)['waiting']['a.example']['steps']], ['replace'])
        self.deaf.clear()
        telling.send(self.home, self.store, 'a.example')
        (a,) = self.sites['a.example'].accounts.values()
        self.assertEqual((a['generation'], a['swap_sequence'], telling.waiting(self.home)), (2, 1, {}))
        self.assertTrue(self.signs_in('a.example'))

    def test_an_answer_that_was_lost(self):
        for name in ('swap', 'replace'):
            with self.subTest(name):
                self.dev.another_seed()
                replace.move(self.dev, self.home, self.store)
                self.sign('b.example')
                self.deaf = {('b.example', name)}
                with self.assertRaises(setup.SetupError) as e:
                    telling.send(self.home, self.store, 'b.example')
                self.assertIn('could not be reached', str(e.exception))
                self.deaf = set()
                telling.send(self.home, self.store, 'b.example')
                self.assertEqual(telling.waiting(self.home), {})
                self.assertTrue(self.signs_in('b.example'))

    def test_a_place_that_refuses(self):
        self.sign('a.example', 'b.example')
        real, self.sites['a.example'].handle = self.sites['a.example'].handle, lambda *a: {'ok': False, 'error': 'no\n' + 'x' * 500}
        with self.assertRaises(setup.SetupError) as e:
            telling.send_all(self.home, self.store)
        self.assertNotIn('\n', str(e.exception))
        self.assertLess(len(str(e.exception)), 300)
        self.assertEqual((self.generation('a.example'), self.generation('b.example')), (0, 1))      # the other was told
        self.assertTrue(telling.waiting(self.home)['a.example'].startswith('no x'))
        self.assertFalse(telling.due(self.home, 1e12))      # not asked again by itself
        self.sites['a.example'].handle = real
        self.sign('a.example')
        telling.send(self.home, self.store, 'a.example')
        self.assertEqual(self.generation('a.example'), 1)
        # odd answers are refusals too
        self.sign('c.example')
        for odd in ([], None, 7, {'ok': 1}, {'ok': 'yes', 'accounts': 3}, {'accounts': [None]}):
            self.sites['c.example'].handle = lambda *a, odd=odd: odd
            with self.assertRaises(setup.SetupError):
                telling.send(self.home, self.store, 'c.example')
        self.assertEqual([done for c, _, done in replace.told(self.home) if c == 'c.example'], [False])

    def test_replaced_again_meanwhile(self):
        self.sign('a.example')
        replace.move(self.dev, self.home, self.store)
        self.assertEqual((telling.waiting(self.home), telling.due(self.home, 1e12)), ({}, False))
        telling.send(self.home, self.store, 'a.example')
        self.assertEqual((self.came, self.generation('a.example')), ([], 0))
        self.sign('a.example')
        telling.send(self.home, self.store, 'a.example')
        self.assertEqual(self.generation('a.example'), 2)

    def as_before(self, context):
        """What an earlier version of the app left in the file: signed, without the proof by the new everyday key."""
        d = telling.load(self.home)
        for name, body in d['waiting'][context]['steps']:
            self.assertEqual(body.pop('everyday_sig', None) is None, name == 'swap')
        telling._save(self.home, d)

    def test_signed_by_an_earlier_version(self):
        """The computer adds what is missing itself, as it has the key: nobody has to approve it again."""
        self.sign('a.example')
        self.dev.another_seed()
        replace.move(self.dev, self.home, self.store)
        self.sign('b.example')
        self.assertEqual(telling.waiting(self.home), {'b.example': ''})
        self.as_before('b.example')
        asked = len(self.dev.calls)
        telling.send(self.home, self.store, 'b.example')
        self.assertEqual((len(self.dev.calls), telling.waiting(self.home)), (asked, {}))
        self.assertEqual(self.came, [('b.example', 'swap'), ('b.example', 'replace')])
        self.assertTrue(self.signs_in('b.example'))

    def test_signed_by_an_earlier_version_and_the_key_is_gone(self):
        self.sign('a.example')
        self.as_before('a.example')
        with mock.patch.object(replace, 'keys', lambda *a: []), self.assertRaises(setup.SetupError) as e:
            telling.send(self.home, self.store, 'a.example')
        self.assertIn('earlier version of this app', str(e.exception))
        self.assertEqual((self.came, telling.waiting(self.home)), ([], {'a.example': telling.UNPROVED}))
        self.assertFalse(telling.due(self.home, 1e12))
        self.sign('a.example')                              # and once the device has signed again, it goes
        telling.send(self.home, self.store, 'a.example')
        self.assertEqual(self.generation('a.example'), 1)

    def test_a_damaged_file(self):
        for text in ('', '[]', '{"waiting": 3}', '{"waiting": {"a": {}}}', '{"next": "x"}', '{"gap": null}'):
            with open(os.path.join(self.home, telling.NAME), 'w') as f:
                f.write(text)
            self.assertEqual(telling.waiting(self.home), {}, text)
            telling.opened(self.home)
        self.sign('a.example')
        self.assertEqual(telling.waiting(self.home), {'a.example': ''})

    def run_until_done(self, now, closed=lambda now: False, step=600) -> list:
        """The app's clock: when each place was told.  While it is closed nothing happens, and then it is opened."""
        times, was = [], False
        for _ in range(40 * DAY // step):
            now += step
            shut = closed(now)
            if was and not shut:
                telling.opened(self.home, now)
            was = shut
            if not shut and telling.due(self.home, now):
                before = len(self.came)
                self.assertTrue(telling.send_due(self.home, self.store, now))
                self.assertEqual(len(self.came), before + 1)
                times.append(now)
            if not telling.waiting(self.home):
                break
        return times

    def test_over_a_week(self):
        lasts, orders = [], set()
        for _ in range(6):
            self.came.clear()
            self.sign(*self.NAMES)
            telling.spread(self.home, 1e9)
            times = self.run_until_done(1e9)
            self.assertEqual(sorted(c for c, _ in self.came), sorted(self.NAMES))
            self.assertGreaterEqual(min(b - a for a, b in zip(times, times[1:])), telling.WEEK / 5 / 2 - 600)
            lasts.append((times[-1] - 1e9) / DAY)
            orders.add(tuple(c for c, _ in self.came))
            replace.move(self.dev, self.home, self.store)
        self.assertLess(max(lasts), 10)
        self.assertGreater(len(orders), 1)

    def test_an_app_that_was_closed_does_not_catch_up_at_once(self):
        self.sign(*self.NAMES)
        telling.spread(self.home, 1e9)
        times = self.run_until_done(1e9, closed=lambda now: now < 1e9 + 20 * DAY)
        self.assertEqual(len(times), 5)
        self.assertGreater(min(b - a for a, b in zip(times, times[1:])), DAY / 2)
        # open for an hour in the evening only
        replace.move(self.dev, self.home, self.store)
        self.sign(*self.NAMES)
        telling.spread(self.home, 1e9)
        times = self.run_until_done(1e9, closed=lambda now: now % DAY > 3600)
        self.assertEqual((len(times), len({int(t // DAY) for t in times})), (5, 5))

    def test_a_clock_that_was_wrong(self):
        self.sign('a.example', 'b.example')
        telling.spread(self.home, 4e9)
        telling.opened(self.home, 1e9)
        self.assertLess(telling.load(self.home)['next'], 1e9 + 7 * DAY)

    # -- through Tor

    def no_lookup(self, host, *a, **kw):
        self.assertEqual(host, '127.0.0.1', 'a name was looked up on this machine')
        return REAL_LOOKUP(host, *a, **kw)

    def test_through_tor(self):
        self.sign('a.example', 'b.example')
        d = telling.load(self.home)
        proxies = {}
        with open(os.path.join(self.home, 'protocol-0.json')) as f:
            urls = {c: r['url'] for c, r in json.load(f)['recognizers'].items()}
        for name in ('a.example', 'b.example'):
            d['waiting'][name]['url'] = f'http://{name.split(".")[0]}.onion'
            proxies[name] = Socks(int(urls[name].rsplit(':', 1)[1]), True)
            self.addCleanup(proxies[name].sock.close)
        telling._save(self.home, d)
        telling.set_tor(self.home, True)
        with mock.patch('socket.getaddrinfo', self.no_lookup):
            for name, proxy in proxies.items():
                with mock.patch.object(transport, 'TOR_PORTS', (1, proxy.port)):
                    telling.send(self.home, self.store, name)
                host = name.split('.')[0] + '.onion'
                self.assertEqual((set(proxy.asked), set(proxy.users)), ({(host, 80)}, {host.encode()}))
        self.assertEqual((self.generation('a.example'), self.generation('b.example')), (1, 1))

    def test_an_onion_address_without_tor(self):
        """Nothing is looked up and nothing is sent, whoever asks, and the person reads why."""
        self.sign('a.example', 'b.example')
        d, asked = telling.load(self.home), []

        def lookup(host, *a, **kw):
            asked.append(host)
            if host != '127.0.0.1':
                raise socket.gaierror(-2, 'not known')
            return REAL_LOOKUP(host, *a, **kw)
        for url in ('https://abc.onion', 'http://abc.onion', 'https://ABC.Onion:8443', 'https://www.abc.onion.', 'https://abc%2eonion',
                    'https://abc\u3002onion', 'https://abc.\uff4fnion', 'https://abc.on\xadion'):
            d['waiting']['a.example']['url'] = url
            telling._save(self.home, d)
            with self.subTest(url=url), mock.patch('socket.getaddrinfo', lookup):
                with self.assertRaises(setup.SetupError) as e:
                    telling.send(self.home, self.store, 'a.example')
                self.assertIn('is an onion address, and only Tor gets there', str(e.exception))
                for reach in (lambda: Client(url).info(), lambda: Client(url).post('find', {}), lambda: transport.opener().open(url),
                              lambda: transport.opener(follow=True).open(url), lambda: transport.check_url(url, None),
                              lambda: cli.reach(mock.Mock(proxy=None), url)):
                    with self.assertRaises(transport.NeedsTor):
                        reach()
                self.assertEqual((asked, self.came), ([], []))
        # by itself the app sends the other one, and leaves this one alone
        with mock.patch('socket.getaddrinfo', lookup):
            telling.send_due(self.home, self.store, 1e12)
            self.assertFalse(telling.due(self.home, 1e13) or telling.send_due(self.home, self.store, 1e13))
        self.assertEqual((set(asked), self.came), ({'127.0.0.1'}, [('b.example', 'replace')]))
        self.assertEqual(telling.waiting(self.home), {'a.example': ''})
        # the same names without the end, and one that only looks like it
        for host, onion in (('abc.onion', True), ('onion', False), ('abconion', False), ('abc.onion.example', False), ('', False), (None, False)):
            self.assertEqual(transport.is_onion(host), onion)

    def test_an_answer_that_leads_to_an_onion_address(self):
        """A redirect counts as well."""
        class Away(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(302)
                self.send_header('Location', 'https://abc.onion/')
                self.end_headers()

            def log_message(self, *a):
                pass
        srv = http.server.HTTPServer(('127.0.0.1', 0), Away)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        with mock.patch('socket.getaddrinfo', self.no_lookup), self.assertRaises(transport.NeedsTor):
            transport.opener(follow=True).open(f'http://127.0.0.1:{srv.server_address[1]}/')

    def test_no_tor_no_way(self):
        self.sign('a.example')
        telling.set_tor(self.home, True)
        with socket.create_server(('127.0.0.1', 0)) as s:
            port = s.getsockname()[1]
        with mock.patch.object(transport, 'TOR_PORTS', (port,)):
            for do in (lambda: telling.ready(self.home), lambda: telling.send(self.home, self.store, 'a.example'),
                       lambda: telling.send_all(self.home, self.store)):
                with self.assertRaises(telling.NoTor):
                    do()
            self.assertFalse(telling.send_due(self.home, self.store, 1e12))
        self.assertEqual((self.came, telling.waiting(self.home)), ([], {'a.example': ''}))
        self.assertLessEqual(telling.load(self.home)['next'], 1e12 + telling.SOON[1])       # soon again: it may be starting
        d = telling.load(self.home)
        d['waiting']['a.example']['url'] = 'http://a.example'
        telling._save(self.home, d)
        with socket.create_server(('127.0.0.1', 0)) as s, mock.patch.object(transport, 'TOR_PORTS', (s.getsockname()[1],)):
            with self.assertRaises(setup.SetupError) as e:
                telling.send(self.home, self.store, 'a.example')
        self.assertIn('not safe', str(e.exception))


@unittest.skipUnless(os.environ.get('TOR'), 'no TOR')
class RealTor(Telling):
    locals().update({k: None for k in dir(Telling) if k.startswith('test_')})
    NAMES = 'a.example', 'b.example'

    def until(self, ready, seconds=240):
        end = time.monotonic() + seconds
        while not ready():
            self.assertLess(time.monotonic(), end)
            time.sleep(1)

    def test_two_places(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        with socket.create_server(('127.0.0.1', 0)) as s:
            port = s.getsockname()[1]
        with open(os.path.join(self.home, 'protocol-0.json')) as f:
            urls = {c: r['url'] for c, r in json.load(f)['recognizers'].items()}
        with open(d + '/torrc', 'w') as f:
            f.write(f'DataDirectory {d}/data\nSocksPort 127.0.0.1:{port}\nLog notice file {d}/log\n' + ''.join(
                f'HiddenServiceDir {d}/{c}\nHiddenServicePort 80 127.0.0.1:{urls[c].rsplit(":", 1)[1]}\n' for c in self.NAMES))
        tor = subprocess.Popen([os.environ['TOR'], '-f', d + '/torrc'], stdout=subprocess.DEVNULL)
        self.addCleanup(tor.wait)
        self.addCleanup(tor.kill)
        self.until(lambda: os.path.exists(d + '/log') and 'Bootstrapped 100%' in open(d + '/log').read())
        self.sign(*self.NAMES)
        kept = telling.load(self.home)
        for c in self.NAMES:
            with open(f'{d}/{c}/hostname') as f:
                kept['waiting'][c]['url'] = 'http://' + f.read().strip()
        telling._save(self.home, kept)
        telling.set_tor(self.home, True)
        with mock.patch.object(transport, 'TOR_PORTS', (port,)), mock.patch('socket.getaddrinfo', self.no_lookup):
            def told():
                try:
                    telling.send_all(self.home, self.store)
                except setup.SetupError:
                    pass        # the services take a while to be found
                return not telling.waiting(self.home)
            self.until(told)
            self.assertEqual([self.generation(c) for c in self.NAMES], [1, 1])
            replace.move(self.dev, self.home, self.store)
            self.sign('a.example')
            tor.kill()
            tor.wait()
            with self.assertRaises(telling.NoTor):
                telling.send(self.home, self.store, 'a.example')
        self.assertEqual(self.generation('a.example'), 1)


@unittest.skipUnless(V.window and secp.native(), 'PySide6-Essentials is not installed, or the signing library not built')
class Page(R.Page, Sites):
    locals().update({k: None for k in dir(R.Page) if k.startswith('test_')})
    NAMES = 'a.example', 'b.example', 'c.example'

    def setUp(self):
        super().setUp()
        self.device = Device([D.A])
        self.start(self.device)
        self.sign_ups(self.home, self.store, self.device, *self.NAMES)
        self.click('Device')
        self.key.replaceEveryday()
        self.settle('unlocked')
        self.until(lambda: self.key.everydayNumber == 2)
        self.settle()
        self.came.clear()

    def due(self) -> dict:
        return {p['name']: p['due'] for p in self.key.places}

    def test_all_now(self):
        self.assertEqual(set(self.due().values()), {'here'})
        self.picture('tell-places')
        self.click('Give it to all now')
        self.settle()
        self.assertEqual((self.key.error, self.due()), ('', dict.fromkeys(self.NAMES, '')))
        self.assertEqual(sorted(self.came), [(n, 'replace') for n in self.NAMES])

    def test_spread(self):
        self.click('Spread over a week')
        self.settle()
        self.assertEqual((self.key.error, self.due(), self.came), ('', dict.fromkeys(self.NAMES, 'waiting'), []))
        self.picture('tell-waiting')
        self.dev = None
        self.key.send('b.example')
        self.settle()
        self.assertEqual(self.due(), {'a.example': 'waiting', 'b.example': '', 'c.example': 'waiting'})
        # the app's own clock sends one, and no more
        d = telling.load(self.home)
        telling._save(self.home, d | {'next': 0})
        self.key._send_due()
        self.until(lambda: not self.key._sending)
        self.key._send_due()
        V.wait(200)
        self.assertEqual((len(self.came), list(self.due().values()).count('waiting')), (2, 1))

    def test_stopped_on_the_device(self):
        real, count = self.device._signs, []

        def signs(what):
            count.append(what)
            if len(count) > 2:
                raise DeviceError(USER_CANCELLED, 'no')
            return real(what)
        self.device._signs = signs
        self.key.tellAll(True)
        self.settle()
        self.assertTrue(self.key.error.startswith('Stopped on the device. What was approved'), self.key.error)
        self.assertEqual(sorted(self.due().values()), ['here', 'waiting', 'waiting'])

    def test_an_onion_address_without_tor(self):
        self.click('Spread over a week')
        self.settle()
        for name, field in (('protocol-0.json', 'recognizers'), (telling.NAME, 'waiting')):
            path = os.path.join(self.home, name)
            with open(path) as f:
                d = json.load(f)
            d[field]['a.example']['url'] = 'https://abc.onion'
            with open(path, 'w') as f:
                json.dump(d, f)
        self.key.look()
        self.settle()
        self.assertEqual({p['name']: p['tor'] for p in self.key.places}, {'a.example': 'yes', 'b.example': '', 'c.example': ''})
        self.assertTrue(self.shown('text', 'One of these is an onion address, and only Tor gets there. It waits until you choose Go through Tor.'))
        self.picture('tell-onion')
        self.key.send('a.example')
        self.settle()
        self.assertIn('abc.onion is an onion address', self.key.error)
        self.assertEqual(self.due()['a.example'], 'waiting')

    def test_tor_that_is_not_there(self):
        self.assertFalse(self.key.throughTor)
        (box,) = [b for b in self.shown('checkable', True) if b.isVisible()]
        self.bring(box)
        V.QTest.mouseClick(self.win, V.Qt.LeftButton, V.Qt.NoModifier, self.middle(box))
        self.assertTrue(self.key.throughTor and telling.load(self.home)['tor'])
        telling.set_tor(self.home, False)       # in another window
        self.key.tellAll(False)
        self.assertEqual((self.key.throughTor, self.key.error, self.key.working), (False, telling_words.TELL_OTHER_WAY, False))
        telling.set_tor(self.home, True)
        self.key.look()
        self.settle()
        self.assertTrue(self.key.throughTor)
        with mock.patch.object(transport, 'TOR_PORTS', (9,)):
            self.key.tellAll(False)
            self.settle()
        self.assertEqual((self.key.error, self.came, self.device.approved), (telling.NO_TOR, [], []))
        self.picture('tell-no-tor')


if __name__ == '__main__':
    unittest.main()
