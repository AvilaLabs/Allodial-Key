"""Public accounts in the desktop app (docs/PUBLIC.md), with made-up ones: a directory and a server on this computer.

  python3 -m unittest tests.test_desktop_public                               with a device played by software
  DEVICE=tcp:127.0.0.1:30121 python3 -m unittest tests.test_desktop_public    and with one that approves by itself
PICTURES=dir saves the pages."""

import datetime
import hashlib
import json
import os
import tempfile
import unittest

from authority import keys as K
from authority import plc
from authority.device import DeviceError
from authority.secret_store import FileStore, StoreHolder
from desktop import public, setup, words
from desktop.computers import Book
from tests import test_desktop_key as D
from tests import test_desktop_window as V
from tests.plc_world import World, ecdsa, other_key, pds, sign
from tests.test_device import MNEMONIC, USER_CANCELLED, connect
from tests.test_device_keyset import fixed_words

NEXT = fixed_words(1)
SEEDS = [K.bip39_seed(MNEMONIC), K.bip39_seed(NEXT)]
THIEF = 'https://thief.example'


class SoftDevice(D.FakeDevice):
    """Has the rules of the firmware for what it signs (main/process/authority_rpc.c)."""
    seed, old, no = SEEDS[0], None, None

    @property
    def marks(self):
        return [hashlib.sha256(self.seed).hexdigest()[:16]]

    def replace_seed(self):
        self.old, self.seed = self.seed, SEEDS[1]

    @property
    def old_marks(self):
        return {1: hashlib.sha256(self.old).hexdigest()[:16]} if self.old else {}

    def _key(self, seed, did):
        return plc.did_key(plc.public(plc.secret([seed], 0, did)))

    def get_plc_key(self, did, wallet=0):
        if self.no:
            raise self.no
        return self._key(self.seed, did)

    def sign_plc(self, did, now, new, wallet=0):
        if self.no:
            raise self.no
        plc.check(now), plc.check(new)
        for seed in filter(None, (self.seed, self.old)):
            if self._key(seed, did) in now['rotationKeys']:
                assert new['rotationKeys'][0] == self._key(self.seed, did) and new['prev'] == plc.cid(now)
                return plc.signed(new, ecdsa(hashlib.sha256(plc.encode(new)).digest(), plc.secret([seed], 0, did)))
        raise DeviceError(-32602, 'This device has no key there')


class Names:
    """The names' own addresses are https, which there is none of here."""

    def __init__(self, opener):
        self.opener = opener

    def open(self, url, *a, **kw):
        if isinstance(url, str):
            raise OSError('nobody there')
        return self.opener.open(url, *a, **kw)


class Somewhere:
    def way(self):
        w = public.Way(self.home, self.world.url, self.world.url)
        w.opener = Names(w.opener)
        return w

    def later(self, **how):
        """The same as if everything had happened that much earlier."""
        by = datetime.timedelta(**how)
        for e in self.world.records.logs[self.world.did]:
            t = datetime.datetime.fromisoformat(e['createdAt'].replace('Z', '+00:00')) - by
            e['createdAt'] = t.isoformat(timespec='milliseconds').replace('+00:00', 'Z')

    @property
    def did(self):
        return self.world.did

    @property
    def keys(self):
        return self.world.last()['rotationKeys']


class Rules(Somewhere, unittest.TestCase):
    """The two sides of it, without a window."""

    def setUp(self):
        self.world = World()
        self.addCleanup(self.world.close)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = tmp.name
        self.dev = self.device()

    def device(self):
        return SoftDevice([D.A])

    def new_seed(self):
        self.dev.replace_seed()
        self.new_book()

    def new_book(self):
        book = Book(self.home)
        book.seeds = self.dev.seed_marks()[0]
        book.save()

    def protect(self):
        self.new_book()
        h = public.find(self.way(), 'alice.example')
        left = public.take_over(self.dev, self.home, self.way(), h.did)
        self.assertEqual(left[0], self.dev.get_plc_key(self.did))
        account = public.sign_in(self.way(), h, World.PASSWORD)
        public.protect(self.home, self.way(), account, *left, World.CODE)
        return left[0]

    def look(self):
        return public.look(self.home, self.way(), self.did)

    def says(self, text, call, *a):
        with self.assertRaisesRegex(setup.SetupError, text):
            call(*a)

    def test_protected_robbed_and_undone(self):
        key = self.protect()
        self.assertEqual(self.keys, [key, other_key(2), other_key(1)])
        self.assertEqual((self.look()['state'], self.look()['changes'], self.world.tokens), ('same', [], set()))
        self.world.by_server(services=pds(THIEF))
        self.world.by_server(alsoKnownAs=['at://thief.example'], rotationKeys=[other_key(9), other_key(1)])
        s = self.look()
        self.assertEqual((s['state'], s['changes'], s['server']), ('changed', ['alsoKnownAs', 'rotationKeys', 'services'], THIEF))
        self.assertTrue(s['until'])
        self.assertEqual(public.load(self.home)[self.did]['handle'], 'alice.example')      # as its owner knows it
        public.undo(self.dev, self.home, self.way(), self.did)
        s = self.look()
        self.assertEqual((s['state'], s['server'], s['handle'], self.keys), ('same', self.world.url, 'alice.example', [key, other_key(2), other_key(1)]))
        self.says('nothing left', public.undo, self.dev, self.home, self.way(), self.did)

    def test_closed_and_opened_again(self):
        self.protect()
        self.world.records.add(self.did, sign({'type': 'plc_tombstone', 'prev': plc.cid(self.world.last())}, 1))
        s = self.look()
        self.assertEqual((s['state'], s['changes']), ('changed', ['closed']))
        public.undo(self.dev, self.home, self.way(), self.did)
        self.assertEqual(self.look()['state'], 'same')

    def test_what_its_owner_did(self):
        key = self.protect()
        self.world.by_server(alsoKnownAs=['at://alice.new.example'])
        s = self.look()
        self.assertEqual(s['changes'], ['alsoKnownAs'])
        public.accept(self.home, self.did, s['cid'], s['handle'])
        self.assertEqual((self.look()['state'], public.load(self.home)[self.did]['handle']), ('same', 'alice.new.example'))
        self.says('nothing left', public.undo, self.dev, self.home, self.way(), self.did)
        # a later one goes back to what was accepted, and not further
        self.world.by_server(services=pds(THIEF))
        public.undo(self.dev, self.home, self.way(), self.did)
        self.assertEqual((plc.handle(self.world.last()), self.keys[0]), ('alice.new.example', key))

    def test_too_late(self):
        key = self.protect()
        self.world.by_server(rotationKeys=[other_key(9), key, other_key(1)])
        self.later(hours=73)
        s = self.look()
        self.assertEqual((s['state'], s['until']), ('changed', None))
        self.says('nothing left', public.undo, self.dev, self.home, self.way(), self.did)
        public.accept(self.home, self.did, s['cid'], s['handle'])
        self.assertEqual(self.look()['state'], 'below')
        self.assertIsNone(public.take_over(self.dev, self.home, self.way(), self.did, key))
        self.assertEqual((self.look()['state'], self.keys), ('same', [key, other_key(9), other_key(1)]))
        self.world.by_server(2 if other_key(2) in self.keys else 1, rotationKeys=[other_key(1)])
        self.later(hours=73)
        s = self.look()
        public.accept(self.home, self.did, s['cid'], s['handle'])
        self.assertEqual(self.look()['state'], 'out')
        self.assertTrue(public.take_over(self.dev, self.home, self.way(), self.did, key))    # the server has to sign again

    def test_another_seed(self):
        was = self.protect()
        self.assertFalse(public.behind(self.home, public.load(self.home)[self.did]))
        self.new_seed()
        self.assertTrue(public.behind(self.home, public.load(self.home)[self.did]))
        self.assertIsNone(public.take_over(self.dev, self.home, self.way(), self.did, was))
        key = self.dev.get_plc_key(self.did)
        self.assertNotEqual(key, was)
        self.assertEqual((self.keys, self.look()['state']), ([key, other_key(2), other_key(1)], 'same'))
        self.assertFalse(public.behind(self.home, public.load(self.home)[self.did]))

    def test_on_a_second_computer(self):
        key, first = self.protect(), self.home
        with tempfile.TemporaryDirectory() as self.home:
            self.assertIsNone(public.take_over(self.dev, self.home, self.way(), self.did))      # no server, no password
            self.assertEqual(public.load(self.home)[self.did]['key'], key)
            self.world.by_server(services=pds(THIEF))
            public.undo(self.dev, self.home, self.way(), self.did)
            self.new_book()
            self.new_seed()
            public.take_over(self.dev, self.home, self.way(), self.did, key)
            self.home, second = first, self.home
            # the first one sees that the device did it, and with the new seed finds the new key there already
            self.assertEqual(self.look()['state'], 'out')
            self.new_book()
            before = self.world.last()
            self.assertIsNone(public.take_over(self.dev, self.home, self.way(), self.did, key))
            self.assertEqual((self.world.last(), self.look()['state']), (before, 'same'))
            self.home = second
        self.home = first

    def test_the_server_answers_wrongly(self):
        self.new_book()
        h = public.find(self.way(), self.did)
        self.says('password', public.sign_in, self.way(), h, 'x')
        account = public.sign_in(self.way(), h, World.PASSWORD)
        self.says('code from the email', public.protect, self.home, self.way(), account, other_key(5), [], 'x')
        self.world.spoil = lambda op: dict(op, alsoKnownAs=[])
        self.says('something else', public.protect, self.home, self.way(), account, other_key(5), [], World.CODE)
        self.world.down = True
        self.says('refused|reached', public.find, self.way(), self.did)
        self.says('refused|reached', public.protect, self.home, self.way(), account, other_key(5), [], World.CODE)
        self.assertEqual(public.load(self.home), {})

    def test_the_answer_of_the_directory_is_lost(self):
        self.protect()
        self.world.by_server(services=pds(THIEF))
        way = self.way()
        submit = way.directory.submit

        def lost(*a):
            submit(*a)
            raise OSError
        way.directory.submit = lost
        public.undo(self.dev, self.home, way, self.did)
        self.assertEqual(self.look()['state'], 'same')
        self.world.by_server(services=pds(THIEF))

        def never(*a):
            raise OSError
        way.directory.submit = never
        self.says('reached', public.undo, self.dev, self.home, way, self.did)
        self.assertEqual(self.look()['state'], 'changed')

    def test_an_older_record_is_noticed(self):
        self.protect()
        log = self.world.records.logs[self.did]
        self.world.records.logs[self.did] = log[:1]
        self.says('older record', self.look)

    def test_a_damaged_list(self):
        self.protect()
        path = os.path.join(self.home, public.NAME)
        good = json.load(open(path))
        for bad in ('', '[]', '{"x": {}}', json.dumps({self.did: {}}), json.dumps({'did:web:x': good[self.did]}),
                    json.dumps({self.did: good[self.did] | {'cid': 5}})):
            with open(path, 'w') as f:
                f.write(bad)
            self.says('damaged', public.load, self.home)
        public.clear(self.home)
        self.assertEqual(public.load(self.home), {})

    def test_words(self):
        for text in (words.ACCOUNTS_OFFER, *words.ACCOUNTS.values()):
            words.tokens(text)
        self.assertEqual(set(words.CHANGES), {'services', 'alsoKnownAs', 'rotationKeys', 'verificationMethods', 'closed', 'written'})
        self.assertEqual(set(words.STANDS), {public.BELOW, public.OUT, public.CLOSED})


@unittest.skipUnless(os.environ.get('DEVICE'), 'DEVICE is not set')
class OnADevice(Rules):
    def device(self):
        dev = connect()
        self.addCleanup(dev.close)
        dev.debug_set_mnemonic(MNEMONIC)
        self.addCleanup(dev.debug_set_mnemonic, MNEMONIC)
        return dev

    def new_seed(self):
        self.dev.debug_set_mnemonic(NEXT, old=[(1, MNEMONIC)])
        self.new_book()


@unittest.skipUnless(V.window, 'PySide6-Essentials is not installed')
class Page(Somewhere, V.Window):
    test_every_definition_opens_above_its_word = test_the_question_mark = None
    test_a_whole_setup = test_pictures_in_the_dark = test_the_window_reaches_no_other_computer = None

    settle = D.Page.settle

    def show(self):
        self.world = World()
        self.addCleanup(self.world.close)
        self.dev = SoftDevice([D.A])
        StoreHolder(FileStore(self.home)).save(bytes.fromhex(D.A), b'a' * 32)
        self.found = ['/dev/ttyACM0']
        self.open(open_device=lambda path: self.dev, way=lambda: self.way())
        self.key.show()
        self.settle('unlocked')

    def idle(self):
        self.until(lambda: not self.accounts.working)
        V.wait(400)
        self.until(lambda: not self.accounts.working)

    def type(self, name, text):
        (field,) = [i for i in self.shown('placeholderText') if i.property('placeholderText') == name]
        field.setProperty('text', text)

    def step(self, name):
        self.until(lambda: self.accounts.step == name and not self.accounts.working)
        V.wait(60)

    def protect(self):
        self.click('Protect an account')
        self.step('name')
        self.type('alice.bsky.social', 'alice.example')
        self.click('Continue')
        self.step('password')
        self.type("The account's password", World.PASSWORD)
        self.click('Continue')
        self.step('code')
        self.type('Code from the email', World.CODE)
        self.click('Protect it')
        self.step('')
        self.idle()

    def test_protected_robbed_and_undone(self):
        self.show()
        self.bring(self.shown('text', 'Protect an account')[0])
        self.picture('accounts-offer')
        self.world.two_steps = True
        self.click('Protect an account')
        self.step('name')
        self.picture('accounts-name')
        self.type('alice.bsky.social', 'bob.example')
        self.click('Continue')
        self.until(lambda: 'no account' in self.accounts.error)
        self.type('alice.bsky.social', '@alice.example')
        self.dev.no = DeviceError(USER_CANCELLED, 'no')
        self.click('Continue')
        self.step('key')
        self.assertIn('Stopped on the device', self.key.error)
        self.picture('accounts-key')
        self.dev.no = None
        self.click('Ask the device')
        self.step('password')
        self.type("The account's password", 'x')
        self.click('Continue')
        self.until(lambda: 'did not take the password' in self.accounts.error)
        self.type("The account's password", World.PASSWORD)
        self.picture('accounts-password')
        self.click('Continue')
        self.step('step')
        self.type('Code for signing in', World.STEP)
        self.picture('accounts-step')
        self.click('Continue')
        self.step('code')
        self.picture('accounts-code')
        self.type('Code from the email', 'x')
        self.click('Protect it')
        self.until(lambda: 'code from the email' in self.accounts.error)
        self.type('Code from the email', World.CODE)
        self.click('Protect it')
        self.step('')
        self.idle()
        (a,) = self.accounts.accounts
        self.assertEqual((a['name'], a['state'], a['text'], a['undo'], self.accounts.error), ('alice.example', 'same', '', '', ''))
        self.picture('accounts-same')
        self.assertFalse([t for t in self.shown('text') if World.PASSWORD in str(t.property('text'))])

        self.win.setProperty('tab', 'device')
        alarms = []
        self.accounts.alarm.connect(lambda: alarms.append(1))
        self.world.by_server(services=pds(THIEF))
        self.accounts.look()
        self.idle()
        self.assertEqual((alarms, self.win.property('tab')), ([1], 'accounts'))
        self.assertIn('thief.example', self.accounts.accounts[0]['text'])
        self.picture('accounts-changed')
        self.accounts.look()
        self.idle()
        self.assertEqual(alarms, [1])       # said once
        self.click('Undo it')
        self.idle()
        self.assertEqual((self.accounts.accounts[0]['state'], plc.server(self.world.last())), ('same', self.world.url))
        self.assertTrue(all(World.PASSWORD not in open(os.path.join(d, f), errors='replace').read() for d, _, fs in os.walk(self.home) for f in fs))

    def test_it_was_me_and_out_of_the_app(self):
        self.show()
        self.protect()
        self.world.by_server(alsoKnownAs=['at://alice.new.example'])
        self.click('Look now')
        self.idle()
        self.click('It was me')
        self.idle()
        self.assertEqual([(a['name'], a['state']) for a in self.accounts.accounts], [('alice.new.example', 'same')])
        self.world.down = True
        self.click('Look now')
        self.idle()
        self.assertTrue(self.accounts.trouble)
        self.world.down = False
        self.click('Look now')
        self.idle()
        self.assertEqual(self.accounts.trouble, '')
        self.click('Remove from the app')
        self.click('Stop looking after it?')
        self.assertEqual(self.accounts.accounts, [])

    def test_another_seed(self):
        self.show()
        self.protect()
        self.dev.replace_seed()
        book = Book(self.home)
        book.seeds = self.dev.marks
        book.save()
        self.accounts.look()
        self.idle()
        self.assertTrue(self.accounts.behind)
        self.picture('accounts-new-seed')
        self.click('Give it the new key')
        self.idle()
        self.assertEqual((self.accounts.behind, self.accounts.accounts[0]['state'], self.keys[0]), (False, 'same', self.dev.get_plc_key(self.did)))

    def test_given_up_half_way(self):
        self.show()
        self.click('Protect an account')
        self.step('name')
        self.type('alice.bsky.social', self.did)
        self.click('Continue')
        self.step('password')
        self.type("The account's password", World.PASSWORD)
        self.click('Continue')
        self.step('code')
        self.assertTrue(self.world.tokens)
        self.click('Cancel')
        self.idle()
        self.assertEqual((self.world.tokens, len(self.world.records.logs[self.did]), self.win.property('tab')), (set(), 1, 'device'))

    def test_a_damaged_list_can_go(self):
        os.makedirs(self.home)
        with open(os.path.join(self.home, public.NAME), 'w') as f:
            f.write('{')
        self.show()
        self.accounts.start()
        self.win.setProperty('tab', 'accounts')
        V.wait(80)
        self.assertIn('damaged', self.accounts.trouble)
        self.click('Remove the list')
        V.wait(80)
        self.assertEqual((self.accounts.trouble, self.accounts.accounts), ('', []))


if __name__ == '__main__':
    unittest.main()
