"""Replacing the everyday key and a seed from the desktop app.

  python3 -m unittest tests.test_desktop_replace                               what it keeps; the page if PySide6 is here
  DEVICE=tcp:127.0.0.1:30121 python3 -m unittest tests.test_desktop_replace    and with a device and a recognizer
PICTURES=dir saves the pages."""

import contextlib
import io
import os
import tempfile
import threading
import unittest
from unittest import mock

from authority import cli
from authority import keys as K
from authority import passwords as W
from authority import sites as S
from authority.secret_store import FileStore, everyday_record, get_everyday, put_everyday
from authority.server import Client, Recognizer, make_server
from desktop import computers, replace, setup, telling
from tests import test_desktop_key as D
from tests import test_desktop_passwords as P
from tests import test_desktop_window as V
from tests.test_device import MNEMONIC, connect

NEXT = 'legal winner thank year wave sausage worth useful legal winner thank yellow'
SEEDS = [K.bip39_seed(MNEMONIC), K.bip39_seed(NEXT)]
MARKS = ['01' * 8, '02' * 8]


class FakeDevice(D.FakeDevice):
    """One whose seed can be replaced."""
    seed = 0

    def get_everyday_branches(self, generation, wallet=0):
        self.calls.append(('everyday', generation))
        return [K.everyday_branch(SEEDS[self.seed], wallet, generation)]

    def get_password_key(self, site, number, wallet, old, seeds):
        return W.device_key([SEEDS[self.seed - 1 if old else self.seed]], wallet, site, number)

    def another_seed(self, keep=True):
        self.seed, self.marks, self.old_marks = 1, MARKS[1:], {1: MARKS[0]} if keep else {}


class Keeping(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home, self.store, self.dev = tmp.name, FileStore(tmp.name), FakeDevice([D.A])

    def list(self) -> S.Sites:
        now = get_everyday(self.store, 0)['generation']
        return S.Sites.open(S.read(self.home), replace.earlier(self.store, now), 0, now)

    def keep(self, sites: S.Sites):
        now = get_everyday(self.store, 0)['generation']
        S.write(os.path.join(self.home, S.NAME), sites.seal(replace.earlier(self.store, now), 0, now))

    def password(self, how, site='a.example') -> str:
        return W.write(W.everyday_key(replace.earlier(self.store, how['generation']), site, how['number']), how['style'])

    def test_the_old_key_is_kept_until_no_password_needs_it(self):
        replace.move(self.dev, self.home, self.store)
        self.assertEqual(get_everyday(self.store, 0)['generation'], 0)
        sites = S.Sites()
        e = sites.add('a.example', 0)
        self.keep(sites)
        was = self.password(e['now'])
        self.assertEqual(replace.unfinished(self.home, self.store), 0)
        for g in (1, 2):
            replace.move(self.dev, self.home, self.store)
            self.assertEqual((get_everyday(self.store, 0)['generation'], computers.Book(self.home).generation), (g, g))
        self.assertEqual(self.store.names('earlier'), ['0-0', '0-1'])
        self.assertEqual(replace.unfinished(self.home, self.store), 1)
        sites = self.list()
        self.assertEqual((self.password(sites.entries[e['id']]['now']), sites.replaced), (was, {}))
        replace.prune(self.store, sites)
        self.assertEqual(self.store.names('earlier'), ['0-0'])
        sites.change(e['id'], 2)
        self.keep(sites)
        replace.prune(self.store, sites)
        self.assertEqual((self.store.names('earlier'), replace.unfinished(self.home, self.store)), (['0-0'], 1))
        sites.done(e['id'])
        self.keep(sites)
        replace.prune(self.store, sites)
        self.assertEqual((self.store.names('earlier'), replace.unfinished(self.home, self.store)), ([], 0))

    def test_a_replaced_seed(self):
        replace.move(self.dev, self.home, self.store)
        sites = S.Sites()
        a, b = sites.add('a.example', 0)['id'], sites.add('bank.example', 0, kind=S.DEVICE)['id']
        self.keep(sites)
        self.dev.another_seed()
        replace.move(self.dev, self.home, self.store)
        self.assertEqual(computers.Book(self.home).seeds, MARKS[1:])
        self.assertEqual(replace.unfinished(self.home, self.store), 2)
        sites = self.list()
        self.assertEqual((sites.replaced, sites.entries[b]['now']['old'], sites.entries[a]['now']['old']), ({1: 1}, True, False))
        sites.change(b, 1)
        self.assertEqual([sites.entries[b][k]['old'] for k in ('now', 'before')], [False, True])
        self.assertEqual(S.Sites.open(sites.seal(replace.earlier(self.store, 1), 0, 1),
                                      replace.earlier(self.store, 1), 0, 1).replaced, {1: 1})

    def test_which_seeds(self):
        book = computers.Book(self.home)
        self.assertEqual(replace.compare(book, MARKS[:1], {}), replace.SAME)        # nothing seen before
        book.seeds = MARKS[:1]
        self.assertEqual(replace.compare(book, MARKS[:1], {}), replace.SAME)
        self.assertEqual(replace.compare(book, MARKS[1:], {1: MARKS[0]}), replace.NEW)
        self.assertEqual(replace.compare(book, MARKS[1:], {}), replace.OTHER)
        self.assertEqual(replace.compare(book, MARKS, {}), replace.GROWN)
        self.assertEqual(replace.compare(book, MARKS[::-1], {}), replace.OTHER)
        book.seeds = [MARKS[0], '03' * 8, '04' * 8]
        self.assertEqual(replace.compare(book, [MARKS[0], '05' * 8, '04' * 8], {2: '03' * 8}), replace.NEW)
        self.assertEqual(replace.compare(book, [MARKS[0], '05' * 8, '04' * 8], {3: '03' * 8}), replace.OTHER)

    def test_never_back_to_an_older_one(self):
        put_everyday(self.store, 0, everyday_record(0, 3, self.dev.get_everyday_branches(3)))
        for g in (0, 3, 1024):
            with self.assertRaises(setup.SetupError):
                replace.move(self.dev, self.home, self.store, generation=g)
        replace.move(self.dev, self.home, self.store, generation=7)
        self.assertEqual(get_everyday(self.store, 0)['generation'], 7)

    def test_a_list_that_came_ahead_of_its_key(self):
        """The list was copied from a computer that has the newer key already."""
        replace.move(self.dev, self.home, self.store)
        sites = S.Sites()
        sites.add('a.example', 2)
        S.write(os.path.join(self.home, S.NAME), sites.seal(self.dev.get_everyday_branches(2), 0, 2))
        self.assertEqual(replace.unfinished(self.home, self.store), -1)
        replace.move(self.dev, self.home, self.store, generation=2)
        self.assertEqual(len(self.list().shown()), 1)


@unittest.skipUnless(os.environ.get('DEVICE'), 'DEVICE is not set')
class WithADevice(unittest.TestCase):
    CTX = 'bank.example'

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home, self.store = tmp.name, FileStore(tmp.name)
        self.rec = Recognizer(self.CTX)
        self.srv = make_server(self.rec, 0)
        self.addCleanup(self.srv.server_close)
        self.url = f'http://127.0.0.1:{self.srv.server_address[1]}'
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.up = True
        self.addCleanup(self.down)
        self.dev = connect()
        self.addCleanup(self.dev.close)
        self.addCleanup(self.dev.call, 'debug_clean_reset')
        self.dev.call('debug_clean_reset')

    def down(self):
        if self.up:
            self.srv.shutdown()
            self.up = False

    def signs_in(self) -> bool:
        with contextlib.redirect_stdout(io.StringIO()):
            return cli.main(['--home', self.home, '--store', 'files', '--url', self.url, 'signin', self.CTX]) == 0

    def sign_up(self):
        replace.move(self.dev, self.home, self.store)
        holder, save = replace._holder(self.dev, self.home, self.store)
        c = Client(self.url)
        self.assertTrue(c.post('signup', holder.signup(c.info(), self.CTX))['ok'])
        holder.known[self.CTX]['url'] = self.url
        save()
        self.assertTrue(self.signs_in())

    def tell(self):
        telling.sign(self.dev, self.home, self.store, self.CTX)
        telling.send(self.home, self.store, self.CTX)

    def test_both(self):
        self.dev.debug_set_mnemonic(MNEMONIC)
        self.sign_up()
        self.assertEqual(replace.told(self.home), [(self.CTX, self.url, True)])
        replace.move(self.dev, self.home, self.store)
        self.assertEqual(replace.told(self.home), [(self.CTX, self.url, False)])
        self.assertTrue(self.signs_in())            # with the old key, until it is told
        self.tell()
        self.assertEqual(replace.told(self.home), [(self.CTX, self.url, True)])
        self.assertTrue(self.signs_in())
        (account,) = self.rec.accounts.values()
        self.assertEqual((account['generation'], account['swap_sequence']), (1, 0))

        self.dev.debug_set_mnemonic(NEXT, old=[(1, MNEMONIC)])
        now, old = self.dev.seed_marks()
        self.assertEqual(replace.compare(computers.Book(self.home), now, old), replace.NEW)
        replace.move(self.dev, self.home, self.store)
        self.assertTrue(self.signs_in())
        self.tell()
        (account,) = self.rec.accounts.values()
        self.assertEqual((account['generation'], account['swap_sequence']), (2, 1))
        self.assertTrue(self.signs_in())
        self.assertFalse(self.store.names('earlier') and self.store.names('everyday') != ['0'])

        self.dev.debug_set_mnemonic(NEXT)           # the old seed is removed: the new one does it alone
        replace.move(self.dev, self.home, self.store)
        self.down()
        with self.assertRaises(setup.SetupError) as e:
            self.tell()
        self.assertIn('could not be reached', str(e.exception))
        self.assertEqual(replace.told(self.home), [(self.CTX, self.url, False)])

    def test_marks(self):
        words = [MNEMONIC, NEXT, 'zoo ' * 11 + 'wrong']
        self.dev.debug_set_mnemonic(words[0], mnemonics=words[1:], threshold=2)
        want = [K.owner_pubkey(K.bip39_seed(w), 0, 'allodial-key.mark')[:8].hex() for w in words]
        self.assertEqual(self.dev.seed_marks(), (want, {}))
        self.dev.debug_set_mnemonic(words[0], old=[(1, words[2])])
        self.assertEqual(self.dev.seed_marks(), (want[:1], {1: want[2]}))


@unittest.skipUnless(V.window, 'PySide6-Essentials is not installed')
class TwoReplaced(unittest.TestCase):
    """The device makes a password with every old seed it has, and those may not be the ones it was made from."""

    def test_the_wrong_one_is_never_given(self):
        dev = mock.Mock()
        for old, how_old, gone, seeds, given in (
                ({}, False, [], 3, True), ({2: 'm'}, True, [2], 3, True), ({1: 'm', 2: 'm'}, True, [1, 2], 3, True),
                ({1: 'm', 2: 'm'}, True, [1], 1, True),      # made from the first alone
                ({2: 'm'}, True, [1, 2], 3, False),          # one of them is gone
                ({1: 'm', 2: 'm'}, True, [2], 3, False),     # made after the first was replaced
                ({}, True, [1], 1, False),
                ({1: 'm'}, True, [], 1, True)):              # marked on another computer
            with self.subTest(old=old, gone=gone):
                dev.reset_mock()
                dev.seed_marks.return_value = (['a', 'b', 'c'], old)
                how = {'number': 4, 'old': how_old, 'seeds': seeds}
                if given:
                    replace.password_key(dev, 'bank.example', how, gone)
                    dev.get_password_key.assert_called_once_with('bank.example', 4, 0, how_old, seeds)
                else:
                    with self.assertRaisesRegex(setup.SetupError, 'no longer has together'):
                        replace.password_key(dev, 'bank.example', how, gone)
                    dev.get_password_key.assert_not_called()


class Page(P.Page):
    locals().update({k: None for k in dir(P.Page) if k.startswith('test_')})

    def begin(self, **kw):
        self.start(FakeDevice([D.A]))
        self.add('a.example'), self.add('bank.example', device_only=True)
        self.click('Device')
        self.settle('unlocked')

    def shows(self, text) -> bool:
        return any(text in str(t.property('text')) for t in self.shown('text'))

    def test_a_lost_computer(self):
        self.begin()
        self.assertEqual((self.key.everydayNumber, self.key.due, self.key.seedReplaced), (1, 0, False))
        self.click('Replace it')
        V.QTest.qWait(80)
        self.picture('key-replacing')
        self.assertFalse(self.shown('text', 'Get that one')[0].isEnabled())
        self.click('Make a new one')
        self.until(lambda: self.key.everydayNumber == 2)
        self.settle()
        self.assertEqual((self.key.error, self.key.everydayNumber, self.key.due), ('', 2, 1))
        self.assertTrue(self.shows('One password is still'))
        self.picture('key-replaced')
        self.click('See which')
        self.ready()
        self.assertEqual([(e['site'], e['due']) for e in self.page.sites], [('a.example', 'old'), ('bank.example', '')])
        self.page.copy(self.page.sites[0]['id'], 'now')
        self.ready()
        self.assertEqual(self.text_copied(), P.everyday('a.example'))       # what the site still has
        self.assertNotIn(('everyday', 0), self.dev.calls)
        self.page.change(self.page.sites[0]['id'])
        self.ready()
        self.page.done(self.page.sites[0]['id'])
        self.ready()
        self.assertEqual(self.store.names('earlier'), [])
        self.click('Device')
        self.settle()
        self.assertEqual(self.key.due, 0)

    def test_replaced_on_another_computer(self):
        self.begin()
        self.click('Replace it')
        V.QTest.qWait(80)
        (field,) = self.shown('placeholderText', 'Number')
        for wrong in ('1', '0', '1025', 'x'):
            field.setProperty('text', wrong)
            self.assertFalse(self.shown('text', 'Get that one')[0].isEnabled(), wrong)
        field.setProperty('text', '4')
        self.click('Get that one')
        V.QTest.qWait(50)
        self.settle()
        self.assertEqual((self.key.everydayNumber, self.dev.calls.count(('everyday', 3))), (4, 1))

    def test_a_replaced_seed(self):
        self.begin()
        self.dev.another_seed()
        self.key.look()
        self.settle()
        self.assertTrue(self.key.seedReplaced)
        self.picture('key-new-seed')
        self.click('Continue with the new seed')
        self.until(lambda: not self.key.seedReplaced)
        self.settle()
        self.assertEqual((self.key.error, self.key.seedReplaced, self.key.due), ('', False, 2))
        self.assertTrue(self.shows('Leave the old seed'))
        self.picture('key-new-seed-after')
        self.click('Passwords')
        self.ready()
        bank = self.page.sites[1]['id']
        self.page.copy(bank, 'now')
        self.ready()
        self.assertEqual(self.text_copied(), W.write(W.device_key(SEEDS[:1], 0, 'bank.example', 0), W.LONG))
        self.page.change(bank)
        self.ready()
        self.page.copy(bank, 'now')
        self.ready()
        self.assertEqual(self.text_copied(), W.write(W.device_key(SEEDS[1:], 0, 'bank.example', 1), W.LONG))
        for e in self.page.sites:
            if e['due'] == 'old':
                self.page.change(e['id'])
                self.ready()
            self.page.done(e['id'])
            self.ready()
        self.click('Device')
        self.settle()
        self.assertTrue(self.shows('Nothing on this computer needs the old seed'))

    def test_other_words(self):
        self.begin()
        self.dev.another_seed(keep=False)
        self.key.look()
        self.settle()
        self.assertTrue(self.key.seedReplaced)
        self.picture('key-other-seed')


if __name__ == '__main__':
    unittest.main()
