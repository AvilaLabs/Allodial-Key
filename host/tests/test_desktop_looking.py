"""A site that isn't in the list and may still have an earlier key: docs/PROTOCOL.md section 5.  The device is played by software.

  python3 -m unittest tests.test_desktop_looking"""

import json
import os
import socket
import tempfile
import unittest
from unittest import mock

from authority import secp
from authority.secret_store import FileStore
from tests import test_desktop_key as D
from tests import test_desktop_telling as T

try:
    from desktop import looking, replace, setup, telling
except ImportError:
    looking = None


@unittest.skipUnless(secp.native() and looking, 'the signing library is not built, or PySide6-Essentials not installed')
class Looking(unittest.TestCase, T.Sites):
    NAME = 'a.example'

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        store, dev = FileStore(tmp.name), T.Device([D.A])
        replace.move(dev, tmp.name, store)
        self.sign_ups(tmp.name, store, dev, self.NAME, 'b.example')

    def forget(self, name=NAME) -> dict:
        """As if the account had been made on another computer: what the site's link asks for then."""
        path = os.path.join(self.home, 'protocol-0.json')
        with open(path) as f:
            d = json.load(f)
        url = d['recognizers'].pop(name)['url']
        with open(path, 'w') as f:
            json.dump(d, f)
        return {'action': 'signin', 'context': name, 'challenge': '00' * 16, 'return': url + '/authority/v0/return/signin'}

    def look(self, r):
        return looking.look(self.dev, self.home, self.store, r)

    def answers(self, r, *accounts, **more):
        """The site says something else."""
        rec = self.sites[r['context']]
        rec.handle = lambda name, body: {'ok': True, 'accounts': list(accounts), **more}

    def found(self) -> dict:
        (account, a), = self.sites[self.NAME].accounts.items()
        return dict({k: a[k] for k in ('keys', 'threshold', 'generation', 'everyday', 'everyday_hash', 'swap_sequence')}, account=account)

    def test_when_it_is_offered(self):
        r = self.forget()
        self.assertFalse(looking.may_have_old(self.home, r))        # no key was ever replaced
        replace.move(self.dev, self.home, self.store)
        self.assertTrue(looking.may_have_old(self.home, r))
        self.assertFalse(looking.may_have_old(self.home, dict(r, action='signup')))
        self.assertFalse(looking.may_have_old(self.home, dict(r, context='b.example')))
        self.assertEqual(self.came, [])         # and to know that, nobody was asked

    def test_an_earlier_key(self):
        r = self.forget()
        replace.move(self.dev, self.home, self.store)
        self.assertEqual(self.look(r), looking.OLD)
        self.assertEqual({x for x in self.came}, {(self.NAME, 'find')})
        self.assertEqual((self.dev.approved, self.generation(self.NAME)), ([], 0))      # nothing is replaced by looking
        self.assertFalse(looking.may_have_old(self.home, r))
        self.assertTrue(self.signs_in(self.NAME))       # with the key it has
        looking.tell(self.dev, self.home, self.store, r)
        self.assertEqual(self.generation(self.NAME), 1)
        self.assertTrue(self.signs_in(self.NAME))
        self.assertIn((self.NAME, True), [(c, done) for c, _, done in replace.told(self.home)])

    def test_after_a_seed_was_replaced(self):
        r = self.forget()
        self.dev.another_seed()
        replace.move(self.dev, self.home, self.store)
        self.assertEqual(self.look(r), looking.OLD)
        looking.tell(self.dev, self.home, self.store, r)
        self.assertEqual([x[0] for x in self.dev.approved], ['swap', 'replace'])
        self.assertTrue(self.signs_in(self.NAME))

    def test_the_newest_key(self):
        replace.move(self.dev, self.home, self.store)
        telling.sign(self.dev, self.home, self.store, self.NAME)
        telling.send(self.home, self.store, self.NAME)
        r = self.forget()
        self.assertEqual(self.look(r), looking.LISTED)
        self.assertTrue(self.signs_in(self.NAME))

    def test_a_site_that_says_other_things(self):
        r = self.forget()
        replace.move(self.dev, self.home, self.store)
        a = self.found()
        for said, out in (((), looking.NONE), ((dict(a, generation=7),), looking.HIGHER), (('x',), looking.NONE),
                          ((dict(a, account='00' * 32, everyday='11' * 32),), looking.UNSURE)):
            self.answers(r, *said)
            with self.subTest(said=said):
                self.assertEqual(self.look(r), out)
                self.assertTrue(looking.may_have_old(self.home, r))         # nothing was written down
        for wrong in ({'ok': False, 'error': 'no'}, {'accounts': None}, {'ok': 1}):
            self.answers(r, **wrong)
            with self.subTest(wrong=wrong), self.assertRaisesRegex(setup.SetupError, "didn't answer"):
                self.look(r)
        # whatever it says, what it gets is the app's own number
        self.answers(r, dict(a, swap_sequence=5))
        self.assertEqual(self.look(r), looking.OLD)
        telling.sign(self.dev, self.home, self.store, self.NAME)
        ((name, body),) = telling.load(self.home)['waiting'][self.NAME]['steps']
        self.assertEqual((name, body['generation']), ('replace', 1))

    def test_one_that_does_not_answer(self):
        r = self.forget()
        replace.move(self.dev, self.home, self.store)
        with socket.create_server(('127.0.0.1', 0)) as s, mock.patch.object(looking, 'WAIT', 0.3):
            quiet = dict(r, **{'return': f'http://127.0.0.1:{s.getsockname()[1]}/authority/v0/return/signin'})
            with self.assertRaisesRegex(setup.SetupError, "didn't answer"):
                self.look(quiet)
        self.assertTrue(looking.may_have_old(self.home, r))

    def test_an_onion_address_without_tor(self):
        r = self.forget()
        replace.move(self.dev, self.home, self.store)
        there = {'context': 'abc.onion', 'return': 'https://abc.onion/authority/v0/return/signin'}
        with mock.patch('socket.getaddrinfo', side_effect=AssertionError('looked up')), \
                self.assertRaisesRegex(setup.SetupError, 'only Tor gets there'):
            self.look({**r, **there})


if __name__ == '__main__':
    unittest.main()
