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
from desktop import carry, computers, hot, replace, setup, telling
from tests import test_desktop_key as D
from tests import test_desktop_passwords as P
from tests import test_desktop_window as V
from tests.test_device import MNEMONIC, connect

NEXT = 'legal winner thank year wave sausage worth useful legal winner thank yellow'
SEEDS = [K.bip39_seed(MNEMONIC), K.bip39_seed(NEXT)]
MARKS = [hot.mark_of(s) for s in SEEDS]


class FakeDevice(D.FakeDevice):
    """One whose seed can be replaced."""
    seed, marks = 0, MARKS[:1]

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
        return replace.open_list(self.store, S.read(self.home))

    @property
    def now(self) -> S.Now:
        return replace.current(self.home, self.store)

    def keep(self, sites: S.Sites):
        S.write(os.path.join(self.home, S.NAME), sites.seal(self.now.branches, 0, self.now.generation))

    def password(self, how, site='a.example') -> str:
        return W.write(W.everyday_key(replace.key_of(self.store, how), site, how['number']), how['style'])

    def test_the_old_key_is_kept_until_no_password_needs_it(self):
        replace.move(self.dev, self.home, self.store)
        self.assertEqual(get_everyday(self.store, 0)['generation'], 0)
        sites = S.Sites()
        e = sites.add('a.example', self.now)
        self.keep(sites)
        was = self.password(e['now'])
        self.assertEqual(replace.unfinished(self.home, self.store), 0)
        for g in (1, 2):
            replace.move(self.dev, self.home, self.store)
            self.assertEqual((get_everyday(self.store, 0)['generation'], computers.Book(self.home).generation), (g, g))
        self.assertEqual(replace.kept(self.store), [0, 1])
        self.assertEqual(replace.unfinished(self.home, self.store), 1)
        sites = self.list()
        self.assertEqual(self.password(sites.entries[e['id']]['now']), was)
        replace.prune(self.store, sites)
        self.assertEqual(replace.kept(self.store), [0])
        sites.change(e['id'], self.now)
        self.keep(sites)
        replace.prune(self.store, sites)
        self.assertEqual((replace.kept(self.store), replace.unfinished(self.home, self.store)), ([0], 1))
        sites.done(e['id'])
        self.keep(sites)
        replace.prune(self.store, sites)
        self.assertEqual((self.store.names('earlier'), replace.unfinished(self.home, self.store)), ([], 0))

    def test_a_replaced_seed(self):
        replace.move(self.dev, self.home, self.store)
        sites = S.Sites()
        a, b = sites.add('a.example', self.now)['id'], sites.add('bank.example', self.now, kind=S.DEVICE)['id']
        self.keep(sites)
        self.dev.another_seed()
        replace.move(self.dev, self.home, self.store)
        self.assertEqual(computers.Book(self.home).seeds, MARKS[1:])
        self.assertEqual(replace.unfinished(self.home, self.store), 2)
        sites = self.list()
        self.assertEqual([e['id'] for e in sites.due(self.now)], [a, b])
        sites.change(b, self.now)
        self.assertEqual([self.now.is_old(sites.entries[b][k], S.DEVICE) for k in ('now', 'before')], [False, True])
        for which, seed in (('now', SEEDS[1]), ('before', SEEDS[0])):
            how = sites.entries[b][which]
            self.assertEqual(replace.password_key(self.dev, 'bank.example', how), W.device_key([seed], 0, 'bank.example', how['number']))

    def test_what_the_key_itself_tells_counts(self):
        """computers.json is lost, or this computer was stopped before it was written."""
        replace.move(self.dev, self.home, self.store)
        path = os.path.join(self.home, computers.NAME)
        with open(path) as f:
            before = f.read()
        self.dev.another_seed()
        replace.move(self.dev, self.home, self.store)
        for left in before, '', '{"names": 1}', None:
            os.unlink(path)
            if left is not None:
                with open(path, 'w') as f:
                    f.write(left)
            replace.heal(self.home, self.store)
            book = computers.Book(self.home)
            self.assertEqual((book.generation, book.seeds), (1, MARKS[1:]))
        self.assertEqual(replace.following(self.store, book, 1), 2)

    def test_a_number_that_was_only_told(self):
        replace.move(self.dev, self.home, self.store)
        book = computers.Book(self.home)
        book.heard = 3
        book.save()
        replace.heal(self.home, self.store)
        book = computers.Book(self.home)
        self.assertEqual((book.generation, book.known, replace.following(self.store, book, 0)), (0, 3, 4))

    def test_a_damaged_list_and_the_one_on_the_device(self):
        replace.move(self.dev, self.home, self.store)
        sites = S.Sites()
        sites.add('a.example', self.now)
        self.keep(sites)
        self.dev.carried = b''
        carry.sync(self.dev, self.home, self.store)
        path = os.path.join(self.home, S.NAME)
        with open(path, 'rb') as f:
            raw = f.read()
        for n, name in enumerate(('sites.damaged', 'sites.damaged2')):
            S.write(path, raw[:len(raw) // 2 + n])
            self.assertEqual(carry.sync(self.dev, self.home, self.store), 1)
            self.assertEqual([e['site'] for e in self.list().shown()], ['a.example'])
            with open(os.path.join(self.home, name), 'rb') as f:
                self.assertEqual(f.read(), raw[:len(raw) // 2 + n])
        S.write(path, raw[:100])        # and nothing takes the place of it if there is none on the device
        self.dev.carried = b''
        with self.assertRaises(S.SitesError):
            carry.sync(self.dev, self.home, self.store)
        with open(path, 'rb') as f:
            self.assertEqual(f.read(), raw[:100])

    def test_a_damaged_list_does_not_keep_the_key(self):
        replace.move(self.dev, self.home, self.store)
        path = os.path.join(self.home, S.NAME)
        S.write(path, b'half of it')
        self.dev.carried = b''
        carry.renew(self.dev, self.home, self.store)
        self.assertEqual((self.now.generation, S.read(self.home), len(replace.aside(self.home))), (1, None, 1))
        sites = S.Sites()
        sites.add('a.example', self.now)
        self.keep(sites)
        carry.sync(self.dev, self.home, self.store)
        S.write(path, b'half of it')
        carry.renew(self.dev, self.home, self.store)        # the device had it
        self.assertEqual((self.now.generation, [e['site'] for e in self.list().shown()]), (2, ['a.example']))

    def test_the_file_is_lost_and_the_device_has_it_with_an_earlier_key(self):
        replace.move(self.dev, self.home, self.store)
        sites = S.Sites()
        e = sites.add('a.example', self.now, kind=S.DEVICE)
        self.keep(sites)
        self.dev.carried = b''
        carry.sync(self.dev, self.home, self.store)
        replace.move(self.dev, self.home, self.store)       # and the cable came out
        replace.prune(self.store, self.list())
        self.assertEqual(replace.kept(self.store), [])
        os.unlink(os.path.join(self.home, S.NAME))
        asked = []
        carry.sync(self.dev, self.home, self.store, ask=lambda: asked.append(1))
        self.assertEqual((asked, list(self.list().entries)), ([1], [e['id']]))

    def test_the_key_is_lost_and_the_list_is_not(self):
        replace.move(self.dev, self.home, self.store)
        sites = S.Sites()
        sites.add('a.example', self.now)
        self.keep(sites)
        self.store.delete('everyday', '0')
        with mock.patch.object(self.dev, 'get_everyday_branches', lambda g, wallet=0: [K.everyday_branch(SEEDS[1], wallet, g)]):
            for g in (0, 1):        # a mistyped passphrase
                with self.assertRaises((setup.SetupError, S.SitesError)):
                    replace.move(self.dev, self.home, self.store, g)
        self.assertEqual((get_everyday(self.store, 0), replace.aside(self.home), replace.kept(self.store)), (None, [], []))
        replace.move(self.dev, self.home, self.store, 1)
        self.assertEqual((self.now.generation, [e['site'] for e in self.list().shown()]), (1, ['a.example']))
        self.store.delete('everyday', '0')
        os.unlink(os.path.join(self.home, computers.NAME))      # nor is the number known
        replace.move(self.dev, self.home, self.store)
        self.assertEqual((self.now.generation, [e['site'] for e in self.list().shown()]), (1, ['a.example']))

    def test_how_far_the_others_got_stays_unknown(self):
        """Whatever becomes of computers.json, the next key is past all that a lost computer can have had."""
        replace.move(self.dev, self.home, self.store, unsure=True)
        path = os.path.join(self.home, computers.NAME)
        for left in '', '{"names": {}, "generation": 0, "seeds": []}':
            with open(path, 'w') as f:
                f.write(left)
            replace.heal(self.home, self.store)
            self.assertEqual(replace.following(self.store, computers.Book(self.home), 0), replace.UNSURE)
        record = get_everyday(self.store, 0)        # one from before it was written there
        del record['unsure'], record['marks']
        put_everyday(self.store, 0, record)
        replace.heal(self.home, self.store)
        os.unlink(path)
        replace.heal(self.home, self.store)
        book = computers.Book(self.home)
        self.assertEqual((book.unsure, book.seeds), (True, MARKS[:1]))
        replace.move(self.dev, self.home, self.store)
        replace.heal(self.home, self.store)
        self.assertEqual((self.now.generation, computers.Book(self.home).unsure), (replace.UNSURE, False))

    def test_another_window_writes_down_an_account_meanwhile(self):
        replace.move(self.dev, self.home, self.store)
        files, name = replace.cli.Home(self.home), 'protocol-0.json'
        known = {c: {'generation': 0, 'keys': []} for c in ('a.example', 'b.example', 'c.example')}
        files.save(name, {'chains': {}, 'recognizers': known})
        holder, save = replace._holder(self.dev, self.home, self.store)
        now = {c: dict(r) for c, r in known.items() if c != 'c.example'}
        now['b.example']['url'] = now['a.example']['url'] = 'https://else'
        files.save(name, {'chains': {}, 'recognizers': dict(now, new={'generation': 0, 'keys': []})})
        for url in 'https://one', 'https://two':
            holder.known['a.example']['url'] = url
            save()
            got = files.load(name)['recognizers']
            self.assertEqual({c: r.get('url') for c, r in got.items()}, {'a.example': url, 'b.example': 'https://else', 'new': None})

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
        sites.add('a.example', S.Now(2, self.dev.get_everyday_branches(2)))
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
        a, b, c, x, y = (f'{n:02x}' * 8 for n in range(5))
        for old, made, given in (
                ({}, [a, b, c], False), ({2: x}, [a, x, c], True), ({1: x, 2: y}, [x, y, c], True), ({2: x}, [a, b, c], False),
                ({1: x, 2: y}, [x], True), ({2: x}, [a], False),    # made from the first alone
                ({2: x}, [y, x, c], None),                  # one of them is gone
                ({1: x, 2: y}, [a, y, c], None),            # made after the first was replaced
                ({1: y}, [x], None),                        # replaced twice
                ({}, [x], None), ({}, [a, b, c, x], None)):
            with self.subTest(old=old, made=made):
                dev.reset_mock()
                dev.seed_marks.return_value = ([a, b, c], old)
                how = {'number': 4, 'seeds': len(made), 'of': S.seeds_id(made)}
                if given is not None:
                    replace.password_key(dev, 'bank.example', how)
                    dev.get_password_key.assert_called_once_with('bank.example', 4, 0, given, len(made))
                else:
                    with self.assertRaisesRegex(setup.SetupError, 'no longer has together'):
                        replace.password_key(dev, 'bank.example', how)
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
        V.wait(80)
        self.picture('key-replacing')
        self.assertFalse(self.shown('text', 'Get that one')[0].isEnabled())
        self.click('Make a new one')
        self.until(lambda: self.key.everydayNumber == 2)
        self.settle()
        self.assertEqual((self.key.error, self.key.everydayNumber, self.key.due), ('', 2, 1))
        self.assertTrue(self.shows('One password or passkey is still'))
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
        V.wait(80)
        (field,) = self.shown('placeholderText', 'Number')
        for wrong in ('1', '0', '1025', 'x'):
            field.setProperty('text', wrong)
            self.assertFalse(self.shown('text', 'Get that one')[0].isEnabled(), wrong)
        field.setProperty('text', '4')
        self.click('Get that one')
        V.wait(50)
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
