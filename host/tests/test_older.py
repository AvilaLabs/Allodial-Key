"""An account that had a password before it had a key, at the reference site: docs/PROTOCOL.md section 9.

  python3 -m unittest tests.test_older
"""

import json
import re
import unittest
import urllib.parse

from authority import keys as K
from authority import older as O
from authority.app import make_app_server, software_app
from authority.holder import SoftwareHolder
from authority.recognizer import Recognizer
from authority.server import Client
from tests.test_web import MNEMONIC, Browser, WebCase, link, serve

CTX, WORD, OTHER = 'shop.example', 'a good password', 'another password'
DAY = 86400


class People(unittest.TestCase):
    def setUp(self):
        self.time, self.told = 1000000.0, []
        self.rec = Recognizer(CTX, None, lambda: self.time, 30)
        self.people = O.People(self.rec, lambda: self.time, lambda address, text: self.told.append((address, text)))
        self.people.create('me', WORD, 'me@mail.example')
        self.h = SoftwareHolder(K.bip39_seed(MNEMONIC))

    def no(self, what, text):
        with self.assertRaises(O.No) as e:
            what()
        self.assertIn(text, str(e.exception))

    def add(self, holder=None, name='me'):
        self.people.prove(name, WORD)
        info = self.rec.info()
        self.people.begin(name, info['challenge'])
        return self.people.add((holder or self.h).signup(info, CTX))

    def ways(self, none, sequence):
        return self.rec.ways(self.h.set_ways(self.rec.info(), CTX, none, sequence))

    def test_added(self):
        r = self.add()
        self.assertTrue(r['ok'], r)
        self.assertEqual(self.people.people['me']['account'], r['account'])
        ((address, text),) = self.told
        self.assertEqual(address, 'me@mail.example')
        self.assertIn('within 30 days', text)
        # the password goes on working, and so does the key
        self.assertEqual(self.people.who(self.people.sign_in('me', WORD)), 'me')
        self.assertTrue(self.rec.signin(self.h.signin(self.rec.info(), CTX))['ok'])
        # and no second key, whoever has the password
        self.no(lambda: self.people.prove('me', WORD), 'has a key already')

    def test_the_password_is_asked_for_right_then(self):
        self.no(lambda: self.people.prove('me', OTHER), O.WRONG)
        self.no(lambda: self.people.prove('nobody', WORD), O.WRONG)
        self.people.prove('me', WORD)
        info = self.rec.info()
        self.people.begin('me', info['challenge'])
        self.time += O.PROOF_TTL + 1
        r = self.people.add(self.h.signup(info, CTX))
        self.assertEqual((r['ok'], self.people.people['me']['account'], self.rec.accounts), (False, None, {}))

    def test_two_at_once(self):
        """Both were begun before either was there."""
        infos = [self.rec.info() for _ in range(2)]
        for i in infos:
            self.people.begin('me', i['challenge'])
        self.assertTrue(self.people.add(self.h.signup(infos[0], CTX))['ok'])
        thief = SoftwareHolder(K.bip39_seed('legal winner thank year wave sausage worth useful legal winner thank yellow'))
        self.assertIn('has a key already', self.people.add(thief.signup(infos[1], CTX))['error'])
        self.assertEqual(len(self.rec.accounts), 1)

    def test_no_other_way_in(self):
        self.add()
        sid = self.people.sign_in('me', WORD)
        self.people.forgot('me')
        code = re.search(r'is (\d{8})', self.told[-1][1]).group(1)
        self.assertIn('on trial', self.ways(True, 1)['error'])
        self.time += 30 * DAY
        sid = self.people.sign_in('me', WORD)
        self.people.forgot('me')
        code = re.search(r'is (\d{8})', self.told[-1][1]).group(1)
        self.assertTrue(self.ways(True, 1)['ok'])
        self.assertIn('your key only', self.told[-1][1])
        self.assertIsNone(self.people.who(sid))
        for what in (lambda: self.people.sign_in('me', WORD), lambda: self.people.prove('me', WORD), lambda: self.people.take_off('me', WORD)):
            self.no(what, O.ONLY_KEYS)
        # who doesn't know the password isn't told either
        self.no(lambda: self.people.sign_in('me', OTHER), O.WRONG)
        self.no(lambda: self.people.reset('me', code, OTHER), 'wrong code')
        n = len(self.told)
        self.people.forgot('me')
        self.assertEqual((len(self.told), self.people.codes), (n, {}))
        self.assertTrue(self.rec.signin(self.h.signin(self.rec.info(), CTX))['ok'])
        # and back, with a notice to both addresses
        self.assertTrue(self.rec.contact(self.h.set_contact(self.rec.info(), CTX, 'new@mail.example', 1))['ok'])
        self.assertTrue(self.ways(False, 2)['ok'])
        self.assertEqual([a for a, _ in self.told[n:]], ['me@mail.example', 'new@mail.example'])
        self.assertEqual(self.people.who(self.people.sign_in('me', WORD)), 'me')

    def test_taken_off(self):
        """A thief who had the password for a day"""
        self.add()
        self.no(lambda: self.people.take_off('me', OTHER), O.WRONG)
        self.time += 30 * DAY - 1
        self.people.take_off('me', WORD)
        self.assertEqual((self.rec.accounts, self.people.people['me']['account']), ({}, None))
        self.assertIn('taken off', self.told[-1][1])
        self.no(lambda: self.people.take_off('me', WORD), 'has no key')
        self.h = SoftwareHolder(K.bip39_seed(MNEMONIC))
        self.assertTrue(self.add()['ok'])
        self.time += 30 * DAY
        self.no(lambda: self.people.take_off('me', WORD), 'not on trial any more')
        self.assertEqual(len(self.rec.accounts), 1)

    def test_a_code(self):
        self.people.forgot('nobody')
        self.assertEqual(self.told, [])
        sid = self.people.sign_in('me', WORD)
        self.people.forgot('me')
        code = re.search(r'is (\d{8})', self.told[-1][1]).group(1)
        self.people.reset('me', code, OTHER)
        self.assertIsNone(self.people.who(sid))
        self.no(lambda: self.people.sign_in('me', WORD), O.WRONG)
        self.no(lambda: self.people.reset('me', code, WORD), 'wrong code')      # good once
        self.people.forgot('me')
        code = re.search(r'is (\d{8})', self.told[-1][1]).group(1)
        self.time += O.CODE_TTL + 1
        self.no(lambda: self.people.reset('me', code, WORD), 'too old')

    def test_what_is_refused(self):
        for name, password, address in (('', WORD, 'a@b'), ('a b', WORD, 'a@b'), ('x' * 41, WORD, 'a@b'), ('you', 'short', 'a@b'),
                                        ('you', WORD, 'a b'), ('me', WORD, 'a@b')):
            with self.assertRaises(O.No):
                self.people.create(name, password, address)


class InTheBrowser(WebCase):
    def setUp(self):
        self.app = software_app(MNEMONIC)
        self.app_srv = make_app_server(self.app, 0)
        self.app_url = f'http://127.0.0.1:{self.app_srv.server_address[1]}'
        self.told = []
        self.site_srv, self.site = O.make_older_server(self.app_url, 0, tell=lambda *a: self.told.append(a))
        self.site_url = f'http://{self.site.rec.context}'
        for s in (self.app_srv, self.site_srv):
            serve(s)
        self.b = Browser()
        self.to('new', name='me', password=WORD, address='me@mail.example')

    def to(self, what, browser=None, **form):
        return (browser or self.b).post(f'{self.site_url}/password/{what}', form)

    def page(self, browser=None):
        return (browser or self.b).get(self.site_url + '/password/account')

    def test_story(self):
        self.assertIn('change it before you add your key', self.page().body)
        self.assertEqual(self.to('add', password=OTHER).status, 400)
        r = self.to('add', password=WORD)
        self.assertEqual(r.status, 200, r.body)
        r = self.submit(self.approve(self.approval(link(r.body))))
        self.assertEqual(r.status, 303, r.body)
        self.assertIn('Other ways in: allowed', self.account().body)
        self.assertIn('has a key', self.page().body)
        self.assertEqual(self.to('add', password=WORD).status, 400)
        # the app sends the setting itself, and there it is on trial
        client = Client(self.site_url)
        curve = json.loads(json.dumps(list(self.site.rec.accounts.values())[0]))['keys'][0]['curve']
        (a,) = client.post('find', {'curve': curve})['accounts']
        self.assertEqual((a['ways'], a['ways_from'] > self.site.rec.now() + 29 * DAY, client.info()['ways']), ('allowed', True, 30))
        self.assertEqual(client.post('ways', {'account': a['account'], 'ways': 'none', 'sequence': 1, 'sigs': []})['ok'], False)
        self.assertEqual(self.to('off', password=WORD).status, 303)
        self.assertEqual(self.account().status, 303)        # the session that the key began has ended
        self.assertEqual(len(self.told), 2)

    def test_only_in_the_browser_that_gave_the_password(self):
        """Somebody sends a link that would add your key to their account."""
        thief = Browser()
        self.to('new', thief, name='thief', password=OTHER, address='thief@mail.example')
        theirs = link(self.to('add', thief, password=OTHER).body)
        r = self.submit(self.approve(self.approval(theirs)))
        self.assertEqual(r.status, 400)
        self.assertIn('not asked for by this browser', r.body)
        self.assertEqual(self.site.rec.accounts, {})

    def test_a_stolen_session(self):
        """It has the cookie and not the password."""
        thief = Browser()
        for c in self.b.jar:
            thief.jar.set_cookie(c)
        self.assertIn('me', self.page(thief).body)
        for what in 'add', 'off':
            self.assertEqual(self.to(what, thief).status, 400)
        self.assertEqual(self.to('add', Browser(), password=WORD).status, 400)       # and the password without a sign-in
        self.assertEqual(self.site.people.adding, {})

    def test_a_sign_up_of_its_own_is_as_before(self):
        self.assertIn('Your account', self.signup().body)
        self.assertNotIn('added', list(self.site.rec.accounts.values())[0])
        self.assertIsNone(self.site.people.people['me']['account'])

    def test_pages(self):
        self.assertEqual(Browser().get(self.site_url + '/password').status, 200)
        for path in 'nothing', '_me', '':
            self.assertEqual(self.to(path).status, 400)
        self.assertEqual(self.to('out').status, 303)
        self.assertEqual(self.page().status, 303)
        q = urllib.parse.urlsplit(self.page().headers['Location'])
        self.assertEqual(q.path, '/password')


if __name__ == '__main__':
    unittest.main()
