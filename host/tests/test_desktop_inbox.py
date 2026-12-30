"""An inbox in the desktop app: the program it runs in, and the page.

  python3 -m unittest tests.test_desktop_inbox                               with a device played by software
  DEVICE=tcp:127.0.0.1:30121 python3 -m unittest tests.test_desktop_inbox    and with one that approves by itself
PICTURES=dir saves the pages."""

import json
import os
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request

from authority import keys as K
from authority import secp
from authority.device import OwnerSignature, SignupResult
from authority.holder import SoftwareHolder
from authority.secret_store import FileStore
from desktop import inbox, replace, setup
from tests import test_desktop_key as D
from tests import test_desktop_replace as R
from tests import test_desktop_window as V
from tests import test_inbox as I
from tests.test_device import MNEMONIC, connect


class SoftDevice(R.FakeDevice):
    """Signs what a device would, and keeps what it was asked to sign."""

    def __init__(self, *a):
        super().__init__(*a)
        self.approved, self.no = [], None

    def _signs(self, what):
        if self.no:
            raise self.no
        self.approved.append(what)
        return SoftwareHolder([R.SEEDS[self.seed]])

    @staticmethod
    def _out(sigs):
        return OwnerSignature(*sigs[0][1:])

    def get_owner_keys(self, context, wallet=0, slot=1, old=False):
        return SoftwareHolder([R.SEEDS[self.seed - old]])._slot_keys(context, 1)

    def signup(self, context, generation, challenge, wallet, **kw):
        h = self._signs(('signup', context))
        h.generation = generation
        pairs, everyday, sigs = h._signup_signed(context, challenge, [1])
        return SignupResult(pairs, 1, K.key_set(pairs, 1), everyday, [self._out(sigs)])

    def sign(self, context, message, wallet, **kw):
        return self._out(self._signs((context, message))._text_signed(context, message, [1]))

    def replace(self, context, generation, wallet, **kw):
        new, sigs = self._signs(('replace', context, generation))._owner_replace(context, generation, [1])
        return new, self._out(sigs)


@unittest.skipUnless(secp.native(), 'the signing library is not built')
class Program(I.Running):
    """The two sides of it, without a window."""

    def setUp(self):
        super().setUp()
        self.home = os.path.join(self.tmp.name, 'home')
        self.store, self.dev, self.said = FileStore(self.home), SoftDevice([D.A]), []
        self.where = {'domain': I.DOMAIN, 'url': self.url, 'proxy': None}

    def run_it(self, **other):
        p = inbox.Program(self.home, self.where | other, self.told)
        self.addCleanup(p.close)
        return p

    def told(self, program, m):
        self.said.append(m)
        if 'ask' in m:
            def work():
                try:
                    program.answer(m['ask'], inbox.approve(self.dev, self.home, self.store, program.domain, m['statement']))
                except setup.SetupError as e:
                    program.answer(m['ask'], error=str(e))
            threading.Thread(target=work).start()

    def mine(self):
        replace.move(self.dev, self.home, self.store)
        p = self.run_it()
        inbox.take(self.dev, self.home, self.store, p, self.code)
        return p, p.yours(self.home, self.store)

    def page(self, link: str, request: str, /, **body) -> dict:
        """What the inbox's page in the browser asks its program."""
        base, key = link.split('/#key=')
        r = urllib.request.Request(f'{base}/api/{request}', json.dumps(body).encode(), {
            'Content-Type': 'application/json', 'Origin': base, 'X-Key': key})
        try:
            with urllib.request.urlopen(r, timeout=30) as reply:
                return json.load(reply)
        except urllib.error.HTTPError as e:
            return json.load(e)

    def subjects(self, link) -> list:
        return sorted(m['subject'] for m in self.page(link, 'fetch')['messages'])

    def test_claim_read_and_approve(self):
        p, link = self.mine()
        self.assertEqual(self.page(link, 'state')['addresses'], {})
        self.assertEqual(self.page(link, 'address', name='me', policy='held')['addresses'], {'me': 'held'})
        self.assertEqual(self.dev.approved[0], ('signup', I.DOMAIN))
        self.assertEqual([a[0] for a in self.dev.approved], ['signup', I.DOMAIN])       # one signature, under its name
        self.send(subject='first')
        state = self.page(link, 'fetch')
        self.assertEqual((len(state['held']), state['messages']), (1, []))
        state = self.page(link, 'release', ids=[state['held'][0]['id']])
        self.assertEqual([m['subject'] for m in state['messages']], ['first'])
        end = time.monotonic() + 5              # the program says it by itself, and the page may have its answer first
        while {'unread': 1, 'held': 0, 'error': '', 'warnings': []} not in [m.get('news') for m in self.said]:
            self.assertLess(time.monotonic(), end, self.said)
            time.sleep(0.02)

    def test_what_it_is_given(self):
        """The key for its own domain, and no way to the others."""
        real, sent = inbox.Program._send, []
        inbox.Program._send = lambda p, m: (sent.append(m), real(p, m))
        self.addCleanup(setattr, inbox.Program, '_send', real)
        p, link = self.mine()
        (yours,) = [m for m in sent if m['do'] == 'yours']
        self.assertEqual(yours['keys'], {0: K.everyday_seckey_from_branches([K.everyday_branch(R.SEEDS[0], 0, 0)], I.DOMAIN).hex()})
        for cc, k in replace.keys(self.store, 0)[0]:
            self.assertNotIn(k.hex(), json.dumps(sent))
        if sys.platform != 'linux':             # the others show nobody what a program was started with in a file
            return
        with open(f'/proc/{p._p.pid}/environ', 'rb') as f:
            self.assertNotIn(b'DBUS', f.read())
        with open(f'/proc/{p._p.pid}/cmdline', 'rb') as f:
            self.assertNotIn(yours['keys'][0].encode(), f.read())

    def test_a_refusal_reaches_the_page(self):
        p, link = self.mine()
        self.dev.no = setup.SetupError('Stopped on the device. Nothing was changed.')
        self.assertIn('Stopped on the device', self.page(link, 'address', name='me', policy='open')['error'])
        self.dev.no = None
        self.assertEqual(self.page(link, 'address', name='me', policy='open')['addresses'], {'me': 'open'})

    def test_wrong_code_and_wrong_place(self):
        replace.move(self.dev, self.home, self.store)
        p = self.run_it()
        with self.assertRaisesRegex(setup.SetupError, 'refused'):
            inbox.take(self.dev, self.home, self.store, p, 'nonsense')
        self.assertFalse(inbox.known(self.home, I.DOMAIN))
        with self.assertRaisesRegex(setup.SetupError, 'no account'):
            inbox.take(self.dev, self.home, self.store, p, '')
        for url in ('http://mail.example', 'https://x.onion', 'ftp://x'):
            with self.assertRaises(setup.SetupError):
                self.run_it(url=url)
        away = self.run_it(url='http://127.0.0.1:9')
        with self.assertRaisesRegex(setup.SetupError, I.DOMAIN):
            inbox.take(self.dev, self.home, self.store, away, self.code)

    def test_an_inbox_from_before_a_seed_was_replaced(self):
        """Its everyday key is one that nothing here makes, and it is replaced as it is taken."""
        p, link = self.mine()
        p.close()
        (account, record), = self.inbox.accounts.items()
        record['everyday'] = SoftwareHolder([b'\x05' * 64])._everyday_seckey(I.DOMAIN).hex()
        self.inbox.accounts['ab' * 32] = self.inbox.accounts.pop(account)
        self.home = os.path.join(self.tmp.name, 'new')
        self.store = FileStore(self.home)
        replace.move(self.dev, self.home, self.store)
        with self.assertRaisesRegex(setup.SetupError, 'Replace the everyday key on the Device page'):
            inbox.take(self.dev, self.home, self.store, self.run_it(), '')
        self.assertFalse(inbox.known(self.home, I.DOMAIN))
        replace.move(self.dev, self.home, self.store)
        p = self.run_it()
        inbox.take(self.dev, self.home, self.store, p, '')
        self.assertEqual(self.dev.approved[-1], ('replace', I.DOMAIN, 1))
        self.assertEqual(self.inbox.accounts['ab' * 32]['generation'], 1)
        self.assertEqual(self.page(p.yours(self.home, self.store), 'state')['addresses'], {})

    def test_a_new_key(self):
        """Mail from before stays readable, here and at the server, also after a restart; a new seed too."""
        p, link = self.mine()
        self.page(link, 'address', name='me', policy='open')
        self.page(link, 'address', name='shy', policy='held')
        self.send(subject='one')
        self.send(to='shy', subject='held from before')
        self.assertEqual(self.subjects(link), ['one'])
        for step in range(2):
            if step:
                self.dev.another_seed()
                self.dev.old_marks = {}         # as if removed: this device plays no swap
                self.dev.seed, self.dev.marks = 0, R.MARKS[:1]
            replace.move(self.dev, self.home, self.store)
            self.send(subject=f'late {step}')   # under the old key still
            self.assertEqual(replace.told(self.home), [(I.DOMAIN, '', False)])
            replace.tell(self.dev, self.home, self.store, I.DOMAIN, place=p)
            p.yours(self.home, self.store)
            self.assertEqual(replace.told(self.home), [(I.DOMAIN, '', True)])
        self.assertEqual(self.subjects(link), ['late 0', 'late 1', 'one'])
        self.store.names('earlier') and [self.store.delete('earlier', n) for n in self.store.names('earlier')]
        p.close()
        p = self.run_it()
        link = p.yours(self.home, self.store)
        state = self.page(link, 'fetch')
        self.assertEqual((state['error'], len(state['messages'])), (None, 3))
        state = self.page(link, 'release', ids=[m['id'] for m in state['held']])
        self.assertIn('held from before', [m['subject'] for m in state['messages']])

    def test_found_again_from_another_computer(self):
        p, link = self.mine()
        self.page(link, 'address', name='me', policy='open')
        self.send(subject='under the first key')
        p.close()
        replace.move(self.dev, self.home, self.store)
        p = self.run_it()
        replace.tell(self.dev, self.home, self.store, I.DOMAIN, place=p)
        self.send(subject='under the second')
        p.close()
        self.home = os.path.join(self.tmp.name, 'other')
        self.store = FileStore(self.home)
        replace.move(self.dev, self.home, self.store)               # an older key than the inbox's: not enough
        p = self.run_it()
        with self.assertRaisesRegex(setup.SetupError, 'number 2'):
            inbox.take(self.dev, self.home, self.store, p, '')
        self.assertFalse(inbox.known(self.home, I.DOMAIN))
        replace.move(self.dev, self.home, self.store, generation=1)
        for n in self.store.names('earlier'):
            self.store.delete('earlier', n)
        inbox.take(self.dev, self.home, self.store, p, '')
        link = p.yours(self.home, self.store)
        state = self.page(link, 'fetch')
        self.assertEqual([m['subject'] for m in state['messages']], ['under the second'])       # the others do not wait
        self.assertIn('number 1', state['error'])
        self.assertIn({'missing': 0}, self.said)
        inbox.key_from_device(self.dev, self.home, self.store, p, 0)
        self.assertEqual(self.subjects(link), ['under the first key', 'under the second'])

    def test_it_ends_with_the_app(self):
        p, link = self.mine()
        p._p.stdin.close()
        self.assertEqual(p._p.wait(10), 0)
        end = time.monotonic() + 5
        while {'ended': True} not in self.said:
            self.assertLess(time.monotonic(), end)
            time.sleep(0.02)
        with self.assertRaisesRegex(setup.SetupError, 'stopped'):
            p.info()

    def test_no_answer_after_it_broke(self):
        p, _ = self.mine()
        waiting = []

        def ask():
            try:
                p.call('info')
            except setup.SetupError as e:
                waiting.append(str(e))
        self.http.shutdown()                    # a server that does not answer
        t = threading.Thread(target=ask)
        t.start()
        time.sleep(0.3)
        p._p.kill()
        t.join(10)
        self.assertEqual(waiting, ['The inbox has stopped.'])
        self.http = I.http_server(self.inbox)
        threading.Thread(target=self.http.serve_forever, daemon=True).start()


class Typed(unittest.TestCase):
    def test_what_was_typed(self):
        self.assertEqual(inbox.wanted(' Mail.Example. ', '', False), {'domain': 'mail.example', 'url': 'https://mail.example', 'proxy': None})
        self.assertEqual(inbox.wanted('a.example', 'box.example:8443/', True)['url'], 'https://box.example:8443')
        self.assertEqual(inbox.wanted('a.example', 'abc.onion', True)['url'], 'http://abc.onion')
        self.assertEqual(inbox.wanted('a.example', 'http://127.0.0.1:81', False)['url'], 'http://127.0.0.1:81')
        for bad in ('', 'mail', 'me@mail.example', 'a b.example'):
            with self.assertRaises(setup.SetupError):
                inbox.wanted(bad, '', False)


@unittest.skipUnless(V.window and secp.native(), 'PySide6-Essentials or the signing library is not here')
class Page(D.Page):
    locals().update({k: None for k in dir(D.Page) if k.startswith('test_')})

    def device(self):
        return SoftDevice([D.A])

    def setUp(self):
        super().setUp()
        self.server = Program('mine')
        self.server.setUp()
        self.addCleanup(self.server.doCleanups)

    def idle(self):
        self.until(lambda: not self.inbox.busy and not self.key.working, 30)

    def test_from_the_first_to_the_last(self):
        self.show(self.device())
        replace.move(self.dev, self.home, FileStore(self.home))
        self.key.look()
        self.settle('unlocked')
        self.assertFalse(self.shown('text', 'Inbox'))
        self.inbox.start()
        self.assertFalse(self.inbox.busy)           # nothing runs until one is added
        self.win.setProperty('height', 1500)
        V.wait(100)
        self.picture('inbox-offer')
        self.click('Add an inbox')
        self.win.setProperty('height', 620)
        V.wait(100)
        self.picture('inbox-add')
        fields = {f.property('placeholderText').split()[0]: f for f in self.shown('placeholderText')}
        fields['Its'].setProperty('text', I.DOMAIN)
        fields['Address'].setProperty('text', self.server.url)
        fields['Claim'].setProperty('text', 'wrong')
        self.click('Add')
        self.idle()
        self.assertIn('refused', self.key.error)
        self.assertFalse(self.inbox.added)
        self.picture('inbox-refused')
        fields['Claim'].setProperty('text', self.server.code)
        self.click('Add')
        self.idle()
        self.assertEqual((self.key.error, self.inbox.error, self.inbox.running), ('', '', True))
        self.until(lambda: self.inbox.news)
        self.picture('inbox-running')
        self.click('Open the inbox')
        ((link, folder, _),) = self.opened

        done = []
        threading.Thread(target=lambda: done.append(self.server.page(link, 'address', name='me', policy='held'))).start()
        self.until(lambda: done, 30)                # the page's question went to the device, through the app
        self.assertEqual(done[0]['addresses'], {'me': 'held'})
        self.server.send()
        self.server.page(link, 'fetch')
        self.until(lambda: self.inbox.news == 'No new mail, 1 waiting for the device.')

        self.idle()
        self.key.replaceEveryday()
        self.idle()
        self.assertEqual([p['due'] for p in self.key.places], ['here'])
        self.key.tell(I.DOMAIN)
        self.idle()
        self.assertEqual((self.key.error, [p['due'] for p in self.key.places]), ('', ['']))
        self.assertIsNone(self.server.page(link, 'fetch')['error'])

        self.found = []                             # without the device: said on the page, at once
        self.until(lambda: self.key.port == '')
        done.clear()
        threading.Thread(target=lambda: done.append(self.server.page(link, 'address', name='b', policy='open'))).start()
        self.until(lambda: done, 30)
        self.assertIn('Plug it in', done[0]['error'])

        self.click('Stop')
        self.assertFalse(self.inbox.running)
        self.picture('inbox-stopped')
        self.click('Start it')
        self.idle()
        self.assertTrue(self.inbox.running)
        self.click('Remove from the app')
        V.wait(50)
        self.picture('inbox-remove')
        self.click('Remove')
        self.assertFalse(self.inbox.added)
        self.assertTrue(os.path.isdir(os.path.join(folder, f'mail-{I.DOMAIN}')))
        self.inbox.add(I.DOMAIN, self.server.url, '', False)        # known here: no code, no device
        self.idle()
        self.assertTrue(self.inbox.running)

    def test_it_dies(self):
        self.show(self.device())
        replace.move(self.dev, self.home, FileStore(self.home))
        self.inbox.add(I.DOMAIN, self.server.url, self.server.code, False)
        self.idle()
        self.inbox._program._p.kill()
        self.until(lambda: not self.inbox.running)
        self.assertEqual(self.inbox.error, 'The inbox has stopped.')
        self.inbox.start()
        self.idle()
        self.assertEqual((self.inbox.running, self.inbox.error), (True, ''))


@unittest.skipUnless(os.environ.get('DEVICE') and secp.native(), 'DEVICE is not set')
class OnADevice(Program):
    locals().update({k: None for k in dir(Program) if k.startswith('test_')})

    def setUp(self):
        super().setUp()
        self.dev = connect()
        self.addCleanup(self.dev.close)
        self.addCleanup(self.dev.call, 'debug_clean_reset')
        self.dev.call('debug_clean_reset')
        self.dev.debug_set_mnemonic(MNEMONIC)

    def test_all_of_it(self):
        p, link = self.mine()
        self.assertEqual(self.page(link, 'address', name='me', policy='held')['addresses'], {'me': 'held'})
        self.send(subject='held')
        self.dev.debug_set_mnemonic(R.NEXT, old=[(1, MNEMONIC)])
        replace.move(self.dev, self.home, self.store)
        replace.tell(self.dev, self.home, self.store, I.DOMAIN, place=p)
        p.yours(self.home, self.store)
        (account,) = self.inbox.accounts.values()
        self.assertEqual((account['generation'], account['swap_sequence']), (1, 1))
        state = self.page(link, 'fetch')
        state = self.page(link, 'release', ids=[m['id'] for m in state['held']])
        self.assertEqual([m['subject'] for m in state['messages']], ['held'])
        self.page(link, 'address', name='you', policy='open')
        self.send(subject='after', to='you')
        p.close()
        self.home = os.path.join(self.tmp.name, 'other')
        self.store = FileStore(self.home)
        replace.move(self.dev, self.home, self.store, generation=1)
        p = self.run_it()
        inbox.take(self.dev, self.home, self.store, p, '')
        # the first one came under a key from the old seed, which no device can make again: it is on the first computer
        self.assertEqual(self.subjects(p.yours(self.home, self.store)), ['after'])
        self.assertIn({'missing': 0}, self.said)
        inbox.key_from_device(self.dev, self.home, self.store, p, 0)
        self.assertEqual(self.subjects(p.yours(self.home, self.store)), ['after'])


if __name__ == '__main__':
    unittest.main()
