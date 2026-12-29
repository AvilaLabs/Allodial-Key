"""The desktop app's passwords page.

  python3 -m unittest tests.test_desktop_passwords                              needs PySide6-Essentials, else skips
  DEVICE=tcp:127.0.0.1:30121 python3 -m unittest tests.test_desktop_passwords   and one from a device that approves by
                                                                                itself: an emulator or a board
PICTURES=dir saves the pages."""

import json
import os
import time
import unittest
from unittest import mock

from authority import keys as K
from authority import passwords as W
from authority import sites as S
from authority.device import DeviceError
from authority.secret_store import FileStore, StoreHolder, everyday_record, get_everyday, put_everyday
from desktop import carry, computers, hot, replace, words
from tests import test_desktop_key as D
from tests import test_desktop_window as V
from tests.listed import now, seen
from tests.test_device import MNEMONIC, connect

SEED = K.bip39_seed(MNEMONIC)


def everyday(site, number=0, generation=0, style=W.LONG):
    return W.write(W.everyday_key([K.everyday_branch(SEED, 0, generation)], site, number), style)


def device(site, number=0, style=W.LONG):
    return W.write(W.device_key([SEED], 0, site, number), style)


class FakeDevice(D.FakeDevice):
    seeds = [SEED]
    marks = property(lambda self: [hot.mark_of(s) for s in self.seeds])

    def get_everyday_branches(self, generation, wallet=0):
        self.calls.append(('everyday', generation))
        return [K.everyday_branch(s, wallet, generation) for s in self.seeds]

    def get_password_key(self, site, number, wallet, old, seeds):
        self.calls.append(('password', site, number, old))
        if self.fail:
            raise self.fail
        return W.device_key(self.seeds[:seeds], wallet, site, number)


@unittest.skipUnless(V.window, 'PySide6-Essentials is not installed')
class Clipboard(unittest.TestCase):
    def test_a_password_is_there_for_a_person_and_then_gone(self):
        app = V.window.make_app()
        from desktop import clipboard as C
        gone = []
        c = C.Clipboard(gone=lambda: gone.append(1), seconds=1.2)
        board = app.clipboard()
        c.copy('secret')
        self.assertEqual(board.text(), '')              # a program that reads at once is not a person
        V.wait(700)
        self.assertEqual((board.text(), gone), ('secret', []))
        kept = board.mimeData()
        V.wait(800)
        self.assertEqual((board.text(), gone, c._offer), ('', [1], None))
        del kept
        c.copy('secret')
        board.setText('something else')     # copied by the person since: left alone
        c.forget()
        self.assertEqual(board.text(), 'something else')
        c.copy('one')
        one = c._offer
        c.copy('two')
        self.assertEqual((one.text, c._offer.text), ('', 'two'))
        c.forget()


@unittest.skipUnless(V.window, 'PySide6-Essentials is not installed')
class Page(D.Page):
    test_nothing_is_sent_while_nobody_does_anything = test_states = test_a_computer_that_is_not_connected = None
    test_errors_in_words = test_add_remove_and_the_everyday_key = test_two_computers_with_one_device = None
    test_page_words = None

    def start(self, dev=None, generation=0):
        self.store = FileStore(self.home)
        if generation is not None:
            put_everyday(self.store, 0, everyday_record(0, generation, [K.everyday_branch(SEED, 0, generation)]))
            seen(self.home)
        self.show(dev or FakeDevice([D.A]))
        self.page = self.passwords
        self.addCleanup(self.page._clipboard.forget)      # as at the end of the app
        self.click('Passwords')
        self.ready()

    def click(self, text):
        """Also the tabs, which are not pills."""
        found = [b for b in self.shown('text', text) if b.property('plain') is not None or b.property('checked') is not None]
        self.assertEqual(len(found), 1, text)
        self.assertTrue(found[0].isEnabled(), text)
        self.bring(found[0])
        V.QTest.mouseClick(self.win, V.Qt.LeftButton, V.Qt.NoModifier, self.middle(found[0]))

    def ready(self, seconds=20):
        """Nothing runs any more, also not what the app does by itself: Windows lets nobody touch a file in use."""
        V.wait(60)
        self.until(lambda: not self.page.busy and not self.key.busy, seconds)
        V.wait(60)
        self.until(lambda: not self.page.busy and not self.key.busy, seconds)

    def text_copied(self):
        return self.page._clipboard._offer.text if self.page._clipboard._offer else None

    def add(self, site, login='', device_only=False):
        self.page.add(site, login, device_only)
        self.ready()
        self.assertEqual(self.page.error, '')
        return self.page.chosen

    def row(self, entry_id):
        return next(e for e in self.page.sites if e['id'] == entry_id)

    def test_from_the_first_site_to_a_new_password(self):
        self.start()
        self.picture('passwords-empty')
        self.assertIsNone(S.read(self.home))            # looking writes nothing
        self.click('Add a site')
        V.wait(80)
        site, login = self.shown('placeholderText')
        self.assertFalse(self.shown('text', 'Add')[0].isEnabled())
        site.setProperty('text', 'https://www.Shop.example/login')
        login.setProperty('text', 'me@mail.example')
        self.picture('passwords-adding')
        self.click('Add')
        self.ready()
        (e,) = self.page.sites
        self.assertEqual((e['site'], e['login'], e['due'], self.page.chosen), ('shop.example', 'me@mail.example', '', e['id']))
        self.assertTrue(self.shown('text', words.ADDED))
        self.click('Copy')
        self.ready()
        self.assertEqual(self.text_copied(), everyday('shop.example'))
        self.click('Show')
        self.ready()
        self.assertTrue(self.shown('text', everyday('shop.example')))
        self.picture('passwords-shown')
        self.click('Hide')
        V.wait(50)
        self.assertFalse(self.shown('text', everyday('shop.example')))
        self.click('Change password')
        self.ready()
        self.picture('passwords-changing')
        self.assertEqual(self.row(e['id'])['due'], 'changing')
        self.assertFalse(self.shown('text', words.ADDED))
        self.page.copy(e['id'], 'before')
        self.ready()
        self.assertEqual(self.text_copied(), everyday('shop.example'))
        self.page.copy(e['id'], 'now')
        self.ready()
        self.assertEqual(self.text_copied(), everyday('shop.example', 1))
        self.click('The site has the new one')
        self.ready()
        self.click('The site won\'t accept it')
        V.wait(80)
        self.picture('passwords-styles')
        self.click('16 with a symbol')
        self.ready()
        self.page.copy(e['id'], 'now')
        self.ready()
        self.assertEqual(self.text_copied(), everyday('shop.example', 2, style=W.SYMBOL))
        self.click('Keep the old one')
        self.ready()
        self.click('Remove')
        self.click('Remove it from the list?')
        V.wait(700)
        self.ready()
        self.assertEqual(len(self.page.sites), 1)       # not with a double click
        self.click('Remove it from the list?')
        self.ready()
        self.assertEqual(self.page.sites, [])
        self.assertNotIn(('password', 'shop.example', 0, False), self.dev.calls)
        raw = S.read(self.home)
        self.assertNotIn(b'shop', raw)
        self.assertEqual([t for t in self.said if 'cannot' in t.lower()], [])

    def test_passkeys_are_in_the_list(self):
        sites = S.Sites()
        old = sites.add_passkey(b'1' * 32, 'bank.example', b'me', 'me@mail.example', now(0, bytes(64)))['id']
        put_everyday(FileStore(self.home), 0, everyday_record(0, 1, [K.everyday_branch(SEED, 0, 1)]))
        sites.add('shop.example', now(1), 'me@mail.example')
        new = sites.add_passkey(b'2' * 32, 'shop.example', b'me', 'me@mail.example', now(1))['id']
        S.write(os.path.join(self.home, S.NAME), sites.seal([K.everyday_branch(SEED, 0, 1)], 0, 1))
        self.start()
        self.assertEqual([(e['site'], e['kind'], e['due']) for e in self.page.sites],
                         [('bank.example', 'passkey', 'old'), ('shop.example', 'everyday', ''), ('shop.example', 'passkey', '')])
        def pills(text):
            return len([b for b in self.shown('text', text) if b.property('plain') is not None])
        self.assertEqual((pills('Copy'), len(self.shown('text', 'passkey'))), (1, 1))
        for entry in old, new:
            self.page.choose(entry)
            V.wait(80)
            self.picture('passwords-passkey' + ('-old' if entry == old else ''))
            for word in 'Copy', 'Show', 'Change password', 'Make it device only', 'The site won\'t accept it':
                self.assertEqual(pills(word), word == 'Copy', word)       # the one of the password
            self.twice('Remove', 'Remove it from the list?')
            self.ready()
        self.assertEqual([e['kind'] for e in self.page.sites], ['everyday'])

    def test_keys_do_not_reach_what_a_question_covers(self):
        self.start()
        self.add('shop.example', 'me')
        (change,) = [b for b in self.shown('text', 'Change password') if b.property('plain') is not None]
        self.bring(change)
        change.forceActiveFocus()
        asked = self.approvals._desk.ask({'action': 'signin', 'context': 'evil.example', 'challenge': '00' * 32,
                                          'return': 'https://evil.example/', 'address': ''})
        asked.watched = 1
        V.wait(900)
        self.assertTrue(self.approvals.asking)
        at = []
        for i in range(5):
            V.QTest.keyClick(self.win, V.Qt.Key_Space if i == 0 else V.Qt.Key_Tab)
            V.wait(30)
            at.append(self.win.activeFocusItem().property('text'))
        self.ready()
        self.assertEqual((self.page.sites[0]['due'], self.approvals.asking), ('', True))
        self.assertLessEqual(set(at), {None, 'Approve', 'Deny'})
        self.assertIn('Approve', at)

    def test_what_is_typed_wrong(self):
        self.start()
        for typed in ('my bank', 'http://'):
            self.page.add(typed, '', False)
            self.ready()
            self.assertIn('address', self.page.error)
        self.add('a.example')
        self.page.add('a.example', '', False)
        self.ready()
        self.assertIn('in the list already', self.page.error)
        self.assertEqual(len(self.page.sites), 1)

    def test_device_only(self):
        self.start(FakeDevice([D.A], 'LOCKED'))
        e = self.add('bank.example', device_only=True)
        self.page.copy(e, 'now')
        self.ready()
        self.assertIn('auth_user', self.dev.calls)      # unlocked on the way
        self.assertIn(('password', 'bank.example', 0, False), self.dev.calls)
        self.assertEqual(self.text_copied(), device('bank.example'))
        self.page._clipboard.forget()
        self.dev.fail = DeviceError(-32000, 'x')
        self.page.show(e, 'now')
        self.ready()
        self.assertIn('Stopped on the device', self.key.error)
        self.assertTrue(self.shown('text', self.key.error))
        self.assertEqual((self.text_copied(), self.page.revealedText), (None, ''))
        self.page.choose(e)
        self.page.choose(e)
        self.assertEqual(self.key.error, '')
        self.dev.fail = None
        self.page.setDeviceOnly(e, False)
        self.ready()
        self.page.copy(e, 'before')
        self.ready()
        self.assertEqual(self.text_copied(), device('bank.example'))
        self.page.copy(e, 'now')
        self.ready()
        self.assertEqual(self.text_copied(), everyday('bank.example', 1))
        self.found = []         # and without the device it says what to do
        self.until(lambda: self.key.state == 'none')
        self.page.copy(e, 'before')
        self.ready()
        self.assertIn('Plug it in', self.key.error)

    def test_no_everyday_key_yet(self):
        self.start(FakeDevice([D.A], 'LOCKED'), generation=None)
        self.assertEqual(self.page.state, 'nokey')
        self.picture('passwords-nokey')
        self.click('Put it on this computer')
        self.until(lambda: self.page.state == 'list')

    def test_after_the_everyday_key_was_replaced(self):
        self.start()
        a, b, c = self.add('a.example'), self.add('b.example'), self.add('bank.example', device_only=True)
        # as the command line does it: the old one is not kept
        put_everyday(self.store, 0, everyday_record(0, 1, [K.everyday_branch(SEED, 0, 1)]))
        self.page.look()
        self.ready()            # the list needs the old key, and the device gives it
        self.until(lambda: len(self.page.sites) == 3 and not self.page.busy)
        self.assertIn(('everyday', 0), self.dev.calls)
        self.assertEqual(S.Sites.head(S.read(self.home))['generation'], 1)      # and is sealed with the new one now
        self.assertEqual(self.page.due, 2)
        self.assertEqual([self.row(x)['due'] for x in (a, b, c)], ['old', 'old', ''])
        self.picture('passwords-due')
        self.page.copy(a, 'now')
        self.ready()
        self.assertEqual(self.text_copied(), everyday('a.example'))     # what the site still has
        self.page.change(a)
        self.ready()
        self.page.copy(a, 'now')
        self.ready()
        self.assertEqual(self.text_copied(), everyday('a.example', 1, 1))
        self.page.done(a)
        self.ready()
        self.assertEqual(self.page.due, 1)
        self.assertEqual(self.dev.calls.count(('everyday', 0)), 1)

    def test_one_that_does_not_work(self):
        """The list says one thing and the site another.  The page shows what else it could be, and keeps what the person finds."""
        self.start()
        a = self.add('a.example')
        self.page.change(a)
        self.ready()
        self.page.done(a)       # said too soon: the site still has the first one
        self.ready()
        before = S.read(self.home)
        self.click('It doesn\'t work')
        self.ready()
        self.assertTrue(self.shown('text', words.TRIES))
        self.assertEqual((len(self.page.tries), len([b for b in self.shown('text', 'This one worked') if b.property('plain')])), (5, 5))
        self.picture('passwords-tries')
        self.assertEqual(S.read(self.home), before)     # looking changes nothing
        self.page.copy(a, 'try 0')
        self.ready()
        self.assertEqual(self.text_copied(), everyday('a.example'))
        self.page.show(a, 'try 1')
        self.ready()
        self.assertEqual((self.page.revealed, self.page.revealedText), (f'{a} try 1', everyday('a.example', 1, style=W.PLAIN)))
        self.click('Show more')
        self.ready()
        self.assertEqual(len(self.page.tries), 10)
        self.assertEqual(self.dev.calls.count(('password', 'a.example', 1, False)), 0)      # the device is asked for one at a time
        n = self.page.tries.index('device')
        self.page.copy(a, f'try {n}')
        self.ready()
        self.assertEqual(self.text_copied(), device('a.example', 1))
        self.page.works(a, 0)
        self.ready()
        self.assertEqual((self.page.error, self.page.tries, self.row(a)['due']), ('', [], ''))
        self.assertFalse(self.shown('text', words.TRIES))
        self.page.copy(a, 'now')
        self.ready()
        self.assertEqual(self.text_copied(), everyday('a.example'))
        # the second one is not given out again, and while it is being changed neither of the two is among the others
        self.page.change(a)
        self.ready()
        self.page.copy(a, 'now')
        self.ready()
        self.assertEqual(self.text_copied(), everyday('a.example', 2))
        self.click('Neither works')
        self.ready()
        self.picture('passwords-neither')
        self.page.copy(a, 'try 0')
        self.ready()
        self.assertEqual(self.text_copied(), everyday('a.example', 1))
        self.click('Close')
        self.assertEqual(self.page.tries, [])

    def test_a_password_from_a_lost_list(self):
        """Begun anew, the list has the first number only, and the site a later one."""
        self.start()
        a = self.add('a.example')
        for _ in range(3):
            self.page.doesNotWork(a)
            self.ready()
        found = []
        for n, kind in enumerate(self.page.tries):
            if kind == S.EVERYDAY:
                self.page.copy(a, f'try {n}')
                self.ready()
                found.append(self.text_copied())
        self.assertIn(everyday('a.example', 2), found)
        self.page.works(a, [n for n, k in enumerate(self.page.tries) if k == S.EVERYDAY][found.index(everyday('a.example', 2))])
        self.ready()
        self.page.copy(a, 'now')
        self.ready()
        self.assertEqual(self.text_copied(), everyday('a.example', 2))

    def test_the_earlier_key_comes_sooner_than_the_page_is_done(self):
        """On a slow computer the page may still be ending when the device has answered."""
        self.start()
        self.add('a.example')
        put_everyday(self.store, 0, everyday_record(0, 1, [K.everyday_branch(SEED, 0, 1)]))
        real = self.page._outcome
        with mock.patch.object(self.page, '_outcome', lambda work: (real(work), time.sleep(0.5))[0]):
            self.page.look()
            self.until(lambda: self.page.due == 1 and not self.page.busy, 8)
        self.assertEqual(self.page.state, 'list')

    def test_after_seeds_were_added(self):
        """What was made before is still made from the seeds there were then, and what is made from now on from all."""
        more = [SEED, K.bip39_seed('zoo ' * 11 + 'wrong'), K.bip39_seed('legal winner thank year wave sausage worth useful legal winner thank yellow')]
        self.start()
        self.until(lambda: computers.Book(self.home).seeds)
        a, b, c = self.add('a.example'), self.add('b.example'), self.add('bank.example', device_only=True)
        raw, was = S.read(self.home), get_everyday(self.store, 0)
        self.dev.seeds, self.dev.carried = more, b''
        dev = self.dev
        replace.move(dev, self.home, self.store)
        self.page.look()
        self.ready()

        def copied(entry, which='now'):
            self.page.copy(entry, which)
            self.ready()
            self.assertEqual(self.page.error, '')
            return self.text_copied()
        now = lambda site, number: W.write(W.everyday_key([K.everyday_branch(s, 0, 1) for s in more], site, number), W.LONG)
        self.assertEqual((copied(a), copied(c)), (everyday('a.example'), device('bank.example')))
        self.page.change(a)
        self.ready()
        self.page.change(c)
        self.ready()
        self.assertEqual((copied(a), copied(a, 'before')), (now('a.example', 1), everyday('a.example')))
        self.assertEqual((copied(c), copied(c, 'before')), (W.write(W.device_key(more, 0, 'bank.example', 1), W.LONG), device('bank.example')))

        # another computer, where the list is still the one from before: the device gives the earlier key made from all
        other = os.path.join(self.home, 'other')
        store = FileStore(other)
        put_everyday(store, 0, was)
        S.write(os.path.join(other, S.NAME), raw)
        self.assertEqual(carry.sync(dev, self.home, self.store), 0)
        self.assertEqual((carry.sync(dev, other, store), carry.state(other)[0]), (0, carry.NEWER_KEY))
        replace.move(dev, other, store, 1)
        self.assertEqual(carry.sync(dev, other, store), 2)
        theirs = S.Sites.open(S.read(other), [K.everyday_branch(s, 0, 1) for s in more], 0, 1)
        self.assertEqual([(theirs.entries[a][k]['number'], theirs.entries[a][k]['seeds']) for k in ('now', 'before')], [(1, 3), (0, 1)])

        # and this one, with the earlier key gone
        for n in self.store.names('earlier'):
            self.store.delete('earlier', n)
        dev.calls.clear()
        self.page.look()
        self.ready()
        self.assertEqual(copied(b), everyday('b.example'))
        self.assertIn(('everyday', 0), dev.calls)

    def test_a_saved_copy(self):
        self.start()
        self.add('a.example')
        path = os.path.join(self.home, 'copy.sealed')
        self.page.saveCopy(self.url(path))
        self.ready()
        self.assertIn(path, self.page.note)
        self.add('b.example')
        os.unlink(os.path.join(self.home, S.NAME))      # another computer, or this one after a loss
        put_everyday(self.store, 0, everyday_record(0, 1, [K.everyday_branch(SEED, 0, 1)]))
        self.page.look()
        self.ready()
        self.assertEqual(self.page.sites, [])
        self.page.openCopy([self.url(path)])
        self.until(lambda: self.page.sites)
        self.ready()
        self.assertEqual(([e['site'] for e in self.page.sites], self.page.note), (['a.example'], '1 site added or brought up to date.'))
        with open(path, 'wb') as f:
            f.write(b'nonsense')
        self.page.openCopy([self.url(path)])
        self.ready()
        self.assertIn('not a list of sites', self.page.error)
        self.assertEqual(len(self.page.sites), 1)

    def on_the_device(self):
        return S.Sites.carried(self.dev.carried, [K.everyday_branch(SEED, 0, 0)])

    def test_the_device_carries_the_list(self):
        dev = FakeDevice([D.A])
        dev.carried = b''
        self.start(dev)
        self.assertEqual((self.page.carried, dev.calls.count('put')), ('same', 0))     # two empty lists
        e = self.add('shop.example')
        self.until(lambda: self.page.carried == 'same')        # by itself, as the device is unlocked
        self.assertEqual([x['site'] for x in self.on_the_device().shown()], ['shop.example'])
        self.picture('passwords-synced')
        self.key.lock()
        self.ready()
        self.page.change(e)
        self.ready()
        self.assertEqual(self.page.carried, 'changed')
        self.picture('passwords-not-synced')
        phone = self.on_the_device()        # which meanwhile was at the phone
        phone.add('forum.example', now())
        dev.carried = phone.carry([K.everyday_branch(SEED, 0, 0)], 0)
        self.click('Sync')
        self.until(lambda: self.page.note)
        self.ready()
        self.assertEqual((self.page.note, self.page.carried, self.key.error), ('1 site came from the device.', 'same', ''))
        self.assertEqual([x['site'] for x in self.page.sites], ['forum.example', 'shop.example'])
        self.assertTrue(self.on_the_device().entries[e]['before'])
        puts = dev.calls.count('put')
        self.click('Sync')
        self.ready()
        self.assertEqual((dev.calls.count('put'), self.page.carried), (puts, 'same'))      # nothing to do

    def test_the_device_takes_no_more_for_now(self):
        dev = FakeDevice([D.A])
        dev.carried = b''
        self.start(dev)
        self.add('shop.example')
        self.until(lambda: self.page.carried == 'same')
        had, dev.often = dev.carried, True
        self.add('bank.example')
        self.until(lambda: self.page.carried == 'later')        # by itself: nothing that looks like an error
        self.ready()
        self.assertEqual((self.key.error, self.page.error, dev.carried), ('', '', had))
        self.until(lambda: self.shown('text', words.CARRIED['later']))
        self.picture('passwords-later')
        self.click('Sync')                                      # asked for: it is said
        self.ready()
        self.assertEqual((self.key.error, dev.carried), (words.SYNC_LATER, had))
        self.assertEqual(len(self.page.sites), 2)
        dev.often = False
        self.click('Sync')
        self.until(lambda: self.page.carried == 'same')
        self.ready()
        self.assertEqual((self.key.error, len(self.on_the_device().shown())), ('', 2))

    def test_lists_the_device_cannot_give(self):
        dev = FakeDevice([D.A])
        self.start(dev)
        self.add('shop.example')
        self.assertEqual(self.page.carried, 'software')
        self.picture('passwords-old-software')
        dev.carried = b'AKL1' + bytes(60)                      # damaged, or of seeds nobody has any more
        had, asked = dev.carried, dev.calls.count('put')
        self.click('Sync')
        self.until(lambda: self.page.carried == 'closed')
        self.ready()
        self.key.look()
        self.add('bank.example')        # nothing done here writes over it
        self.ready()
        self.assertEqual((self.page.carried, dev.carried, dev.calls.count('put')), ('closed', had, asked))
        self.picture('passwords-closed-list')
        self.click('Replace it with this one')
        self.until(lambda: self.page.carried == 'same')
        self.ready()
        self.assertEqual(len(self.on_the_device().shown()), 2)
        self.page.remove(next(e['id'] for e in self.page.sites if e['site'] == 'bank.example'))
        self.ready()
        other = S.Sites()
        other.add('forum.example', now(2))
        dev.carried = other.carry([K.everyday_branch(SEED, 0, 2)], 2)      # the key was replaced on another computer
        self.click('Sync')
        self.ready()
        self.assertEqual((self.page.carried, self.page.carriedNumber), ('newer', 3))
        self.picture('passwords-newer-key')
        self.click('Get that key')
        self.until(lambda: len(self.page.sites) == 2)
        self.ready()
        self.assertEqual((self.key.everydayNumber, self.page.carried, self.page.due), (3, 'same', 1))
        self.assertEqual(S.Sites.carried_generation(dev.carried), 2)
        other = S.Sites()
        other.add('forum.example', now(1))
        dev.carried = other.carry([K.everyday_branch(SEED, 0, 1)], 1)      # one this computer never had
        dev.calls.clear()
        self.key.look()
        self.until(lambda: self.page.carried == 'earlier')
        self.assertNotIn(('everyday', 1), dev.calls)            # not without being asked
        self.click('Sync')
        self.ready()
        self.assertIn(('everyday', 1), dev.calls)
        self.assertEqual((self.page.carried, S.Sites.carried_generation(dev.carried)), ('same', 2))

    def test_a_made_up_number_moves_nothing(self):
        dev = FakeDevice([D.A])
        dev.carried = b''
        self.start(dev)
        self.add('shop.example')
        for number, asked in ((1023, False), (65, False), (3, True)):
            dev.carried = b'AKL1' + number.to_bytes(4, 'big') + bytes(60)
            dev.calls.clear()
            self.click('Sync')
            self.ready()
            if asked:       # near enough to be true: its key tells
                self.assertEqual(self.page.carried, 'newer')
                self.click('Get that key')
                self.until(lambda: self.key.error)
                self.assertIn('does not open with its key', self.key.error)
            self.assertEqual(self.page.carried, 'closed')
            self.assertEqual((('everyday', number) in dev.calls, self.key.everydayNumber), (asked, 1), number)
            self.click('Replace it with this one')
            self.until(lambda: self.page.carried == 'same')
            self.ready()
            self.assertEqual([x['site'] for x in self.on_the_device().shown()], ['shop.example'])
        path = os.path.join(self.home, 'copy.sealed')
        for number, says in ((1023, 'not a list'), (2, '')):
            raw = json.loads(self.page_list().seal([K.everyday_branch(SEED, 0, 0)], 0, 0))
            with open(path, 'w') as f:
                json.dump(dict(raw, generation=number), f)
            self.page.openCopy([self.url(path)])
            self.ready()
            self.assertEqual(self.key.everydayNumber, 1, number)
            self.assertTrue(self.page.error or self.key.error, number)
            self.assertIn(says, self.page.error)

    def page_list(self):
        s = S.Sites()
        s.add('planted.example', now())
        return s

    def test_a_mistyped_passphrase_at_a_new_computer(self):
        dev, list_ = FakeDevice([D.A]), S.Sites()
        list_.add('shop.example', now())
        dev.carried = had = list_.carry([K.everyday_branch(SEED, 0, 0)], 0)
        dev.seeds = [K.bip39_seed(MNEMONIC, 'typo')]
        self.start(dev, generation=None)
        self.assertEqual(self.shown('text', 'Go on without that list'), [])
        self.click('Put it on this computer')
        self.until(lambda: self.key.error)
        self.ready()
        self.assertIn('does not open with its key', self.key.error)
        self.assertEqual((self.key.everyday, get_everyday(self.store, 0), dev.carried), (False, None, had))
        self.picture('passwords-other-words')
        dev.seeds = [SEED]                              # entered again, rightly this time
        self.click('Put it on this computer')
        self.until(lambda: self.page.sites)
        self.ready()
        self.assertEqual(([e['site'] for e in self.page.sites], self.key.error, dev.carried), (['shop.example'], '', had))

    def test_other_words_on_purpose(self):
        dev, list_ = FakeDevice([D.A]), S.Sites()
        list_.add('shop.example', now())
        dev.carried = had = list_.carry([K.everyday_branch(SEED, 0, 0)], 0)
        dev.seeds = [K.bip39_seed(MNEMONIC, 'another')]
        self.start(dev, generation=None)
        self.click('Put it on this computer')
        self.until(lambda: self.key.error)
        self.ready()
        self.click('Go on without that list')
        self.until(lambda: self.key.everyday)
        self.ready()
        self.assertEqual((self.key.error, self.page.carried, dev.carried), ('', 'closed', had))     # that is asked about by itself

    def test_a_number_the_lost_computer_did_not_have(self):
        dev = FakeDevice([D.A])
        dev.carried = b''
        self.start(dev, generation=None)
        self.click('Put it on this computer')
        self.until(lambda: self.key.everyday)
        self.ready()
        self.assertEqual(self.key.everydayNumber, 1)
        self.assertIn("'skips'", str(self.key.replaceText))
        self.key.replaceEveryday()
        self.until(lambda: self.key.everydayNumber > 1)
        self.ready()
        self.assertEqual(self.key.everydayNumber, 17)
        self.assertNotIn('skips', str(self.key.replaceText))
        self.key.replaceEveryday()
        self.until(lambda: self.key.everydayNumber > 17)
        self.assertEqual(self.key.everydayNumber, 18)

    def test_a_device_with_other_seeds_makes_nothing(self):
        dev = FakeDevice([D.A])
        self.start(dev)
        e = self.add('bank.example', device_only=True)
        self.key.lock()
        self.ready()
        dev.seeds = [K.bip39_seed(MNEMONIC, 'typo')]    # a passphrase was mistyped when it was unlocked
        self.page.copy(e, 'now')
        self.until(lambda: self.key.error)
        self.ready()
        self.assertEqual((self.key.error, self.text_copied()), (words.NOT_ITS_SEED, None))
        self.assertFalse([c for c in dev.calls if c[0] == 'password'])

    def test_the_first_key_is_the_one_the_others_have(self):
        dev, list_ = FakeDevice([D.A]), S.Sites()
        list_.add('shop.example', now(4))
        dev.carried = list_.carry([K.everyday_branch(SEED, 0, 4)], 4)
        self.start(dev, generation=None)
        self.click('Put it on this computer')
        self.until(lambda: self.page.sites)
        self.ready()
        self.assertEqual((self.key.everydayNumber, self.page.carried, self.key.error), (5, 'same', ''))

    def test_many_sites(self):
        self.start()
        sites = S.Sites()
        for i, n in enumerate(('github.com', 'bank.example', 'news.example', 'shop.example', 'forum.example', 'mail.example',
                               'x' * 40 + '.example', 'travel.example', 'music.example', 'library.example', 'games.example')):
            sites.add(n, now(), 'me@mail.example' if i % 2 else '', S.DEVICE if i == 1 else S.EVERYDAY)
        S.write(os.path.join(self.home, S.NAME), sites.seal([K.everyday_branch(SEED, 0, 0)], 0, 0))
        self.page.look()
        self.ready()
        self.picture('passwords-many')
        self.page.choose(self.page.sites[1]['id'])
        V.wait(100)
        self.picture('passwords-many-chosen')
        (find,) = self.shown('placeholderText')
        find.setProperty('text', 'BANK')
        V.wait(100)
        self.assertEqual(len(self.shown('text', 'device only')), 1)
        self.assertFalse(self.shown('text', 'github.com'))
        self.win.contentItem()

    @unittest.skipUnless(os.environ.get('DEVICE'), 'DEVICE is not set')
    def test_with_a_device(self):
        with connect() as dev:
            dev.call('debug_clean_reset')
            dev.debug_set_mnemonic(MNEMONIC)
            dev.auth_user(holder=StoreHolder(FileStore(self.home)))
            dev.call('logout')
        self.found = ['/dev/ttyACM0']
        self.open(open_device=lambda p: connect())
        self.page = self.passwords
        self.addCleanup(self.page._clipboard.forget)
        self.key.show()
        self.settle('locked', 30)
        self.win.setProperty('tab', 'passwords')
        self.ready()
        self.click('Put it on this computer')           # unlocks it first
        self.until(lambda: self.page.state == 'list', 90)
        e, d = self.add('shop.example'), self.add('bank.example', device_only=True)
        self.page.copy(e, 'now')
        self.ready()
        self.assertEqual((self.page.error, self.key.error, self.text_copied()), ('', '', everyday('shop.example')))
        self.page.copy(d, 'now')
        self.ready(60)
        self.assertEqual((self.key.error, self.text_copied()), ('', device('bank.example')))
        with connect() as dev:
            dev.call('debug_clean_reset')


if __name__ == '__main__':
    unittest.main()
