"""Signing in at a site through the desktop app: the browser waits, the question is in the window.

  python3 -m unittest tests.test_desktop_approvals                               an everyday sign-in
  DEVICE=tcp:127.0.0.1:30121 python3 -m unittest tests.test_desktop_approvals    and registering, with a device
PICTURES=dir saves the pages."""

import http.client
import os
import re
import socket
import subprocess
import sys
import threading
import time
import unittest
import urllib.parse

from authority import encryption as N
from authority import keys as K
from authority import protocol as P
from authority import web
from authority.app import another_user
from authority.cli import Home
from authority.holder import SoftwareHolder
from authority.secret_store import FileStore, StoreHolder, everyday_record, put_everyday
from tests import test_desktop_key as D
from tests import test_desktop_telling as G
from tests import test_desktop_window as V
from tests import test_encryption as E
from tests import test_web as T
from tests.test_device import MNEMONIC, connect

try:
    from desktop import approvals as A
    from desktop import replace, setup
    from PySide6.QtCore import QEvent, Qt
    from PySide6.QtGui import QKeyEvent
except ImportError:
    A = None
SEED = K.bip39_seed(MNEMONIC)


@unittest.skipUnless(V.window, 'PySide6-Essentials is not installed')
class Page(D.Page):
    locals().update({k: None for k in dir(D.Page) if k.startswith('test_')})

    def site(self) -> str:
        srv, self.shop = web.make_site_server(self.app_url)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        T.serve(srv)
        return f'http://{self.shop.rec.context}'

    def begin(self, dev=None):
        self.show(dev or D.FakeDevice([D.A]))
        self.app_url = f'http://127.0.0.1:{self.approvals._server.server_address[1]}'
        self.base = self.site()
        self.browser = T.Browser()

    def registered(self):
        """An account made before: this computer knows it, and has the everyday key."""
        holder, rec = SoftwareHolder([SEED]), self.shop.rec
        self.assertTrue(rec.signup(holder.signup(rec.info(), rec.context))['ok'])
        Home(self.home).save('protocol-0.json', {'recognizers': holder.known})
        put_everyday(FileStore(self.home), 0, everyday_record(0, 0, [K.everyday_branch(SEED, 0, 0)]))

    def link(self, page='/') -> str:
        return T.link(self.browser.get(self.base + page).body)

    def ask(self, link=None):
        """Follow the site's link: the page that waits, and where it goes next."""
        r = self.browser.get(link or self.link())
        self.assertEqual(r.status, 200, r.body)
        return r, self.app_url + re.search(r'content="0;url=([^"]+)"', r.body)[1]

    def waits(self, url) -> list:
        """The browser goes on to wait, on a thread of its own as the window needs this one."""
        out = []
        threading.Thread(target=lambda: out.append(self.browser.get(url)), daemon=True).start()
        return out

    def finish(self, r):
        self.assertEqual(r.status, 200, r.body)
        action, body = T.autoform(r.body)
        return self.browser.follow(self.browser.follow(self.browser.post(action, {'body': body}), self.base), self.base)

    def test_sign_in(self):
        self.begin()
        self.registered()
        r, wait = self.ask()
        self.until(lambda: self.approvals.asking)
        self.assertEqual(self.approvals.title, f'Sign in to {self.shop.rec.context}?')
        self.assertIn(f'<b>{self.approvals.code}</b>', r.body)
        out = self.waits(wait)
        V.wait(50)
        self.assertFalse(self.shown('text', 'Approve')[0].isEnabled())      # not under a click meant for something else
        V.wait(900)
        self.picture('approve-signin')
        self.assertEqual(out, [])
        calls = len(self.dev.calls)
        self.click('Approve')
        self.until(lambda: out)
        self.assertEqual(len(self.dev.calls), calls)        # without the device
        self.assertIn('Your account', self.finish(out[0]).body)
        self.until(lambda: not self.approvals.asking)
        self.assertEqual(self.browser.get(wait).status, 404)        # the answer is given out once

    def test_a_site_that_is_not_in_the_list(self):
        self.begin(G.Device([D.A]))
        self.registered()
        store = FileStore(self.home)
        Home(self.home).save('protocol-0.json', {'recognizers': {}})        # the account was made on another computer
        asked, real = [], self.shop.rec.handle
        self.shop.rec.handle = lambda name, body: asked.append(name) or real(name, body)
        self.ask()
        self.until(lambda: self.approvals.asking)
        self.assertFalse(self.approvals.mayLook)            # no key was ever replaced here
        self.click('Deny')
        self.until(lambda: not self.approvals.asking)
        replace.move(self.dev, self.home, store)
        self.ask()
        self.until(lambda: self.approvals.asking)
        self.assertTrue(self.approvals.mayLook and self.shown('text', 'Look'))
        self.assertIn('sees the address of this computer', self.approvals.lookNote)
        V.wait(900)
        self.assertEqual(asked, [])                         # nobody was asked before the click
        self.picture('approve-look')
        self.click('Look')
        self.until(lambda: self.approvals.mayReplace or self.key.error)
        self.assertEqual((self.key.error, self.approvals.mayLook, set(asked)), ('', False, {'find'}))
        self.picture('approve-looked')

    def test_deny(self):
        self.begin()
        self.registered()
        out = self.waits(self.ask()[1])
        self.until(lambda: self.approvals.asking)
        self.click('Deny')
        self.until(lambda: out)
        self.assertIn('Nothing was signed', out[0].body)
        self.assertFalse(self.approvals.asking)

    def test_no_everyday_key(self):
        self.begin()
        self.ask()
        self.until(lambda: self.approvals.asking)
        V.wait(900)
        self.click('Approve')
        self.until(lambda: self.approvals.error)
        self.assertIn('everyday key', self.approvals.error)

    def test_one_at_a_time_and_only_the_one_shown(self):
        self.begin()
        self.registered()
        outs = [self.waits(self.ask()[1]) for _ in range(2)]
        self.until(lambda: self.approvals.asking)
        first = self.approvals.question
        self.approvals.approve('0' * 64)
        self.assertFalse(self.approvals.busy)
        self.approvals.approve(first)
        self.until(lambda: self.approvals.question not in ('', first))
        self.until(lambda: outs[0])
        self.assertEqual(outs[1], [])
        self.approvals.deny(self.approvals.question)
        self.until(lambda: outs[1])

    def test_a_key_held_down_answers_nothing(self):
        """Some systems send a release and a press for each repeat."""
        def key(kind, again):
            V.window.QGuiApplication.sendEvent(self.win, QKeyEvent(kind, Qt.Key_Space, Qt.NoModifier, ' ', again))
        self.begin()
        self.registered()
        outs = [self.waits(self.ask()[1]) for _ in range(2)]
        self.until(lambda: self.approvals.asking)
        first = self.approvals.question
        V.wait(800)
        (button,) = [b for b in self.shown('text', 'Approve') if b.property('plain') is not None]
        button.forceActiveFocus()
        key(QEvent.KeyPress, False)
        for _ in range(20):
            key(QEvent.KeyRelease, True), key(QEvent.KeyPress, True)
            V.wait(20)
        self.assertEqual(self.approvals.question, first)
        key(QEvent.KeyRelease, False)
        self.until(lambda: self.approvals.question not in ('', first))
        V.wait(800)
        self.assertFalse(button.hasActiveFocus())
        V.QTest.keyClick(self.win, Qt.Key_Space)
        V.wait(200)
        self.assertEqual(outs[1], [])
        self.approvals.deny(self.approvals.question)
        self.until(lambda: outs[1])

    def test_a_closed_tab_takes_its_question_along(self):
        self.begin()
        _, wait = self.ask()
        self.until(lambda: self.approvals.asking)
        u = urllib.parse.urlsplit(wait)
        c = http.client.HTTPConnection(u.netloc, timeout=10)
        c.request('GET', f'{u.path}?{u.query}')
        V.wait(600)
        self.assertTrue(self.approvals.asking)
        c.close()
        self.until(lambda: not self.approvals.asking)
        self.ask()                              # one that never comes back to wait
        self.until(lambda: self.approvals.asking)
        self.until(lambda: not self.approvals.asking, 10)

    def test_what_is_refused(self):
        self.begin()
        link = self.link()
        for kw in ({'headers': {'Sec-Fetch-Dest': 'image'}}, {'headers': {'Sec-Fetch-Dest': 'iframe'}},
                   {'headers': {'Host': 'evil.example'}}):
            self.assertEqual(self.browser.get(link, **kw).status, 403)
        self.assertEqual(self.browser.get(link.replace('authority%2Fv0', 'x')).status, 400)
        self.assertEqual(self.browser.post(self.app_url + '/approve', {'nonce': 'x'}).status, 404)
        self.assertEqual(self.browser.get(self.app_url + '/wait?x').status, 404)
        V.wait(100)
        self.assertFalse(self.approvals.asking)
        for _ in range(A.QUESTIONS_MAX):
            self.ask()
        self.assertEqual(self.browser.get(self.link()).status, 503)

    def test_the_port_is_taken(self):
        self.begin()
        second = A.Approvals(self.home, 'files', self.key, self.approvals._server.server_address[1])
        self.assertFalse(second.listening)
        second.close()

    def test_no_test_uses_the_real_port(self):
        self.begin()
        for port in (47110, 47111, 47112):
            for how in ('bind', 'connect', 'connect_ex'):
                with socket.socket() as s, self.assertRaises(AssertionError):
                    getattr(s, how)(('127.0.0.1', port))
        with self.assertRaises(AssertionError):
            A.Approvals(self.home, 'files', self.key)

    def test_the_program_with_another_port(self):
        """The whole program, with a home of its own and nothing of the person's.  It looks for no board, whatever is plugged in."""
        begin = ('from desktop import setup\ndef ports(): raise SystemExit("it looked for a board")\nsetup.ports = ports\n'
                 'from desktop.__main__ import main\nmain()')
        env = {k: v for k, v in os.environ.items() if not k.startswith('XDG_')} | {
            'HOME': self.home, 'APPDATA': self.home, 'LOCALAPPDATA': self.home, 'QT_QPA_PLATFORM': 'offscreen'}

        own = '--home', os.path.join(self.home, 'second'), '--store', 'files'

        def start(*more, own=own):
            p = subprocess.Popen([sys.executable, '-c', begin, '--no-device', *own, *more],
                                 cwd=os.path.dirname(os.path.dirname(os.path.abspath(A.__file__))), env=env, text=True,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.addCleanup(p.communicate)
            self.addCleanup(p.kill)
            return p
        first = start('--port', '0')
        address = first.stdout.readline().strip()
        self.assertRegex(address, r'\Ahttp://127\.0\.0\.1:[0-9]+/\Z')
        port = address.rstrip('/').rpartition(':')[2]
        self.assertNotIn(int(port), (0, 47110))
        self.assertEqual(T.Browser().get(address + 'authorize?x').status, 400)     # it answers, and refuses that
        for wrong, why in ((port, 'taken'), ('-1', 'from 0 to 65535'), ('70000', 'from 0 to 65535')):
            p = start('--port', wrong)
            self.assertIn(why, p.communicate(timeout=120)[1])
            self.assertNotEqual(p.returncode, 0)
        time.sleep(2)           # it would have looked by now, more than once
        self.assertIsNone(first.poll())
        usual = subprocess.run([sys.executable, '-c', 'from authority.system import data_folder; print(data_folder())'], env=env, text=True,
                               cwd=os.path.dirname(os.path.dirname(os.path.abspath(A.__file__))), capture_output=True).stdout.strip()
        self.assertTrue(usual.startswith(self.home))
        for few in ((), own[:2], own[2:], ('--home', usual, *own[2:]), (*own[:2], '--store', 'keyring')):
            p = start('--port', '0', own=few)
            self.assertIn('a --home of its own', ' '.join(p.communicate(timeout=120)[1].split()))
            self.assertNotEqual(p.returncode, 0)
            self.assertFalse(os.path.exists(usual))

    def test_started_without_devices(self):
        self.found = ['/dev/ttyACM0']
        self.open()
        for thing in (self.key, self.model):
            thing._find = setup.no_ports
        self.key.show()
        V.wait(900)
        self.assertEqual((self.key.state, self.key.title), ('none', 'Started without devices'))
        self.picture('device-off')
        self.key.ask('site', lambda dev: self.fail('asked'), [])        # as for something that a site wants signed
        self.assertIn('started without devices', self.key.error)

    def test_questions(self):
        """Every question has its words, pictures of the longest."""
        self.begin()
        for action, more in (('signup', ''), ('contact', '&address=someone.with.a.long.name@mail.example&sequence=1'),
                             ('contact', '&address=none&sequence=2')):
            ctx = 'accounts.a-rather-long-name-for-a-shop.example'
            q = urllib.parse.urlencode({'context': ctx, 'challenge': '00' * P.CHALLENGE_LEN, 'action': action,
                                        'return': f'https://{ctx}/authority/v0/return/{action}'})
            self.ask(f'{self.app_url}/authorize?{q}{more}')
            self.until(lambda: self.approvals.asking)
            self.assertIn(ctx, self.approvals.title)
            self.assertNotIn('{', self.approvals.title)
            self.picture('approve-' + action + more[-1:])
            self.approvals.deny(self.approvals.question)

    def key_link(self, name, back, **more) -> str:
        return f'{self.app_url}/authorize?' + urllib.parse.urlencode({'action': 'key', 'context': name, 'to': E.TO, 'return': back, **more})

    def key_from(self, out, name) -> list:
        self.until(lambda: out or self.approvals.error or self.key.error, 30)
        self.assertEqual((self.approvals.error, self.key.error), ('', ''))
        back, answer = re.search(r'content="0;url=([^"]+)"', out[0].body)[1].split('#allodial-key=')
        return back, N.open_answer(E.SECRET, name, bytes.fromhex(answer))

    def test_a_key_for_a_program_and_for_a_site(self):
        self.begin()
        store = FileStore(self.home)
        put_everyday(store, 0, everyday_record(0, 5, [K.everyday_branch(SEED, 0, 5)]))
        replace.keep(store, 2, [K.everyday_branch(SEED, 0, 2)])
        for name, back, title in ((E.PROGRAM, E.HERE, 'Give the program allodial-suite its encryption key?'),
                                  ('shop.example', E.site('shop.example'), 'Give shop.example its encryption key?')):
            out = self.waits(self.ask(self.key_link(name, back, earlier='2'))[1])
            self.until(lambda: self.approvals.asking)
            self.assertEqual(self.approvals.title, title)
            V.wait(900)
            self.picture('approve-key-' + name[:4])
            calls = len(self.dev.calls)
            self.click('Approve')
            self.assertEqual(self.key_from(out, name), (back, [(5, E.own_key(name, 5)), (2, E.own_key(name, 2))]))
            self.assertEqual(len(self.dev.calls), calls)        # both are on this computer
            self.until(lambda: not self.approvals.asking)
        out = self.waits(self.ask(self.key_link(E.PROGRAM, E.HERE))[1])
        self.until(lambda: self.approvals.asking)
        self.approvals.deny(self.approvals.question)
        self.until(lambda: out)
        self.assertIn(f'content="0;url={E.HERE}#allodial-key=denied"', out[0].body)
        # one that is not here comes from the device
        out = self.waits(self.ask(self.key_link(E.PROGRAM, E.HERE, earlier='3'))[1])
        self.until(lambda: self.approvals.asking)
        self.approvals.approve(self.approvals.question)
        given = self.key_from(out, E.PROGRAM)[1]
        self.assertEqual([g for g, _ in given], [5, 3, 2])      # and what it had before
        self.assertEqual(given[1][1], N.key_for([(b'c' * 32, b'k' * 32)], E.PROGRAM))
        self.assertIn(('everyday', 3), self.dev.calls)

    @unittest.skipUnless(os.environ.get('DEVICE'), 'DEVICE is not set')
    def test_with_a_device(self):
        with connect() as dev:
            dev.call('debug_clean_reset')
            dev.debug_set_mnemonic(MNEMONIC)
            dev.auth_user(holder=StoreHolder(FileStore(self.home)))
            dev.call('logout')
        self.found = ['/dev/ttyACM0']
        self.open(open_device=lambda p: connect())
        self.key.show()
        self.settle('locked', 30)
        self.key.unlock()
        self.settle('unlocked', 60)
        self.key.addEveryday()
        self.settle(seconds=60)
        self.app_url = f'http://127.0.0.1:{self.approvals._server.server_address[1]}'
        self.base, self.browser = self.site(), T.Browser()
        self.browser.get(self.base)
        pre = next(c.value for c in self.browser.jar if c.name == 'pre')
        out = self.waits(self.ask(self.shop.authorize_url('signup', pre))[1])
        self.until(lambda: self.approvals.asking)
        self.assertTrue(self.approvals.title.startswith('Register at'))
        V.wait(900)
        self.click('Approve')
        self.until(lambda: out or self.approvals.error or self.key.error, 90)
        self.assertEqual((self.approvals.error, self.key.error), ('', ''))
        self.assertIn('Your account', self.finish(out[0]).body)
        self.settle(seconds=60)
        self.assertEqual([(p['name'], p['due']) for p in self.key.places], [(self.shop.rec.context, '')])
        # the everyday key is replaced, and the site told, through the app
        self.key.replaceEveryday()
        self.settle(seconds=60)
        self.assertEqual(self.key.places[0]['due'], 'here')
        self.key.tell(self.shop.rec.context)
        self.settle(seconds=90)
        self.assertEqual((self.key.error, self.key.places[0]['due']), ('', ''))
        self.assertNotIn('Your account', self.browser.get(self.base + '/account').body)     # that session is over
        out = self.waits(self.ask()[1])
        self.until(lambda: self.approvals.asking)
        self.approvals.approve(self.approvals.question)
        self.until(lambda: out, 30)
        self.assertIn('Your account', self.finish(out[0]).body)
        with connect() as dev:
            dev.call('debug_clean_reset')


class Users(unittest.TestCase):
    @unittest.skipUnless(os.path.exists('/proc/net/tcp'), 'Windows is in tests/test_systems.py, macOS cannot tell')
    def test_whose_connection(self):
        import socket
        with socket.create_server(('127.0.0.1', 0)) as s, socket.create_connection(s.getsockname()) as c:
            port = s.getsockname()[1]
            self.assertFalse(another_user(c.getsockname(), port))
            uid = os.getuid
            os.getuid = lambda: uid() + 1
            try:
                self.assertTrue(another_user(c.getsockname(), port))
            finally:
                os.getuid = uid


if __name__ == '__main__':
    unittest.main()
