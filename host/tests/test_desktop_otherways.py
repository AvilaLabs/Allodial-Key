"""Allowing no other way into an account than one's own keys: docs/PROTOCOL.md section 5.  The device is played by software.

  python3 -m unittest tests.test_desktop_otherways"""

import datetime
import tempfile
import unittest

from authority import keys as K
from authority import secp
from authority.secret_store import FileStore
from tests import test_desktop_key as D
from tests import test_desktop_replace as R
from tests import test_desktop_telling as T
from tests import test_desktop_window as V

try:
    from desktop import hot, otherways, replace, setup, telling
except ImportError:
    otherways = None


class Device(T.Device):
    right = False

    def words_checked(self):
        return self.right

    def ways(self, context, none, sequence, wallet, **kw):
        return self._out(self._signs(('ways', context, none))._ways_signed(context, none, sequence, [1]))


@unittest.skipUnless(secp.native() and otherways, 'the signing library is not built, or PySide6-Essentials not installed')
class OtherWays(unittest.TestCase, T.Sites):
    NAME = 'a.example'

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        store, dev = FileStore(tmp.name), Device([D.A])
        replace.move(dev, tmp.name, store)
        self.sign_ups(tmp.name, store, dev, self.NAME)
        self.rec = self.sites[self.NAME]
        self.rec.trial_days = 30
        self.day = datetime.date(2030, 1, 1)
        self.papers = otherways.Papers(lambda: self.day)

    def change(self, none):
        otherways.change(self.dev, self.home, self.store, self.NAME, none, self.papers)

    def stands(self) -> tuple:
        (account, a), = self.rec.accounts.items()
        return a.get('ways', 'allowed'), self.rec.only_keys(account)

    def refused(self, says, call, *a):
        with self.assertRaisesRegex(setup.SetupError, says):
            call(*a)

    def test_the_words_come_first(self):
        self.refused('words', self.change, True)
        self.assertEqual((self.came, self.dev.approved), ([], []))         # nobody was asked anything
        self.assertFalse(self.papers.ask_device(self.dev))
        self.refused('words', self.change, True)
        self.dev.right = True
        self.assertTrue(self.papers.ask_device(self.dev))
        self.dev.right = False                                               # locked since then, and it's still today
        self.assertTrue(self.papers.ask_device(self.dev))
        self.change(True)
        self.assertEqual(self.stands(), ('none', True))
        self.day += datetime.timedelta(1)
        self.change(False)                                                   # the way back never takes them
        self.assertEqual(self.stands(), ('allowed', False))
        self.refused('words', self.change, True)
        self.dev.right = True
        self.assertTrue(self.papers.ask_device(self.dev))
        self.change(True)
        self.dev.another_seed()                                              # another seed's words are not these
        self.assertFalse(otherways.Papers(lambda: self.day).seen(self.dev.seed_marks()[0]))
        self.assertFalse(self.papers.seen(self.dev.seed_marks()[0]))

    def test_words_typed_into_the_app(self):
        mark = hot.mark_of(R.SEEDS[0])
        self.papers.typed('  ' + R.MNEMONIC.upper().replace(' ', '\n') + ' ', mark)
        self.assertTrue(self.papers.seen([mark]))
        other = otherways.Papers()
        self.refused('another seed', other.typed, K.new_mnemonic(), mark)
        self.refused('not one of the words', other.typed, 'hallo', mark)
        self.assertFalse(other.seen([mark]))
        self.assertFalse(other.seen([]))

    def test_how_it_stands(self):
        self.assertEqual(otherways.ask(self.home, self.NAME), {'ways': 'allowed', 'sequence': 0, 'days': 30, 'since': 0})
        (a,) = self.rec.accounts.values()
        a['added'] = int(self.rec.now())
        self.assertEqual(otherways.ask(self.home, self.NAME)['since'], a['added'] + 30 * 86400)
        self.papers.note(self.dev.seed_marks()[0])
        self.refused('on trial', self.change, True)
        self.assertEqual(self.stands(), ('allowed', False))
        for days in (None, 7):
            self.rec.trial_days = days
            self.refused("doesn't offer", otherways.ask, self.home, self.NAME)

    def test_a_site_that_says_other_things(self):
        good = self.rec.handle('find', {'curve': telling.known(self.home, self.NAME)['keys'][0]['curve']})['accounts'][0]
        for accounts in (None, [], [None], [dict(good, account='00' * 32)], [dict(good, ways='maybe')], [dict(good, ways_sequence=2**20 + 1)],
                         [dict(good, ways_sequence=-1)], [dict(good, ways_from='soon')], [dict(good, ways_from=2**40)], [good, good]):
            with self.subTest(accounts=accounts):
                self.rec.handle = lambda name, body, a=accounts: {'ok': True, 'accounts': a}
                self.refused("didn't answer", otherways.ask, self.home, self.NAME)

    def test_a_site_that_takes_it_and_does_nothing(self):
        self.papers.note(self.dev.seed_marks()[0])
        real = self.rec.handle
        self.rec.handle = lambda name, body: {'ok': True} if name == 'ways' else real(name, body)
        self.refused('has not taken this', self.change, True)

    def test_the_answer_is_lost(self):
        self.papers.note(self.dev.seed_marks()[0])
        self.deaf.add((self.NAME, 'ways'))
        self.change(True)                   # it is asked how it stands
        self.assertEqual(self.stands(), ('none', True))


@unittest.skipUnless(secp.native() and V.window, 'the signing library is not built, or PySide6-Essentials not installed')
class Page(R.Page, T.Sites):
    locals().update({k: None for k in dir(R.Page) if k.startswith('test_')})
    NAME = 'a.example'

    def setUp(self):
        super().setUp()
        self.device = Device([D.A])
        self.start(self.device)
        self.sign_ups(self.home, self.store, self.device, self.NAME)
        self.rec = self.sites[self.NAME]
        self.rec.trial_days = 30
        self.click('Device')
        self.key.look()
        self.settle('unlocked')

    def test_on_and_off(self):
        ways = self.key.ways
        self.click('Other ways in')
        self.assertEqual((ways.place, ways.asked, self.came), (self.NAME, False, []))      # opening it asks nobody
        self.picture('ways-closed')
        self.click('Ask the site')
        self.settle()
        self.assertEqual((ways.needsWords, ways.may, ways.only, [n for _, n in self.came]), (True, False, False, ['find']))
        ways.allow(False)                   # not without the words, whatever the page shows
        self.assertFalse(self.key.working)
        self.picture('ways-words')
        self.click('I typed them')
        self.settle()
        self.assertIn("haven't been typed", self.key.error)
        self.device.right = True
        self.click('I typed them')
        self.settle()
        self.assertEqual((self.key.error, ways.may), ('', True))
        self.click('Allow no other way in')
        self.settle()
        self.assertEqual((self.key.error, ways.only, self.device.approved), ('', True, [('ways', self.NAME, True)]))
        self.picture('ways-none')
        self.click('Allow other ways in again')
        self.settle()
        self.assertEqual((self.key.error, ways.only, ways.may), ('', False, True))
        self.click('Close')
        self.assertEqual((ways.place, ways.asked), ('', False))

    def test_a_key_on_trial(self):
        (a,) = self.rec.accounts.values()
        a['added'] = int(self.rec.now())
        self.click('Other ways in')
        self.click('Ask the site')
        self.settle()
        ways = self.key.ways
        self.assertEqual((ways.early, ways.needsWords, ways.may), (True, False, False))
        self.assertIn('change a password', ways.stands)
        day = datetime.date.today() + datetime.timedelta(31)
        self.assertIn(f'From {day:%B} {day.day}, {day.year} you can', ways.stands)
        self.picture('ways-trial')

    def test_a_site_without_it(self):
        self.rec.trial_days = None
        self.click('Other ways in')
        self.click('Ask the site')
        self.settle()
        self.assertIn("doesn't offer this", self.key.error)
        self.assertFalse(self.key.ways.asked)


if __name__ == '__main__':
    unittest.main()
