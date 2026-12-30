"""Two versions of one site in the list, and the password that the site really has (docs/PASSWORDS.md section 3).

  python3 -m unittest tests.test_merge
  RUNS=20000 python3 -m unittest tests.test_merge      more of the made-up histories
  OLD=file python3 -m unittest tests.test_merge        with computers among them that run an earlier sites.py, as git show gives it"""

import importlib.util
import os
import random
import unittest
from unittest import mock

from authority import keys as K
from authority import passwords as W
from authority import sites as S
from tests.listed import SEED, now

SEEDS = SEED, K.bip39_seed('zoo ' * 11 + 'wrong')


def copy(s: S.Sites) -> S.Sites:
    return S.Sites(s.entries.values(), s.passkeys.values(), s.generation)


def offered(s: S.Sites, site: str = 'shop.example') -> list:
    """How each password is made that the list shows for the site"""
    return [h for e in s.shown() if e['site'] == site for h in (e['now'], e['before']) if h]


class Cases(unittest.TestCase):
    def setUp(self):
        self.clock = 1_800_000_000
        patch = mock.patch.object(S.time, 'time', lambda: self.clock)
        patch.start()
        self.addCleanup(patch.stop)
        self.a = S.Sites()
        self.id = self.a.add('shop.example', now(), 'me')['id']
        self.b = copy(self.a)

    def later(self, act):
        self.clock += 60
        return act()

    def both(self) -> S.Sites:
        """What the two come to, which is the same on either side and stays so."""
        a, b = copy(self.a), copy(self.b)
        a.merge(self.b), b.merge(self.a)
        self.assertEqual(a.inside(), b.inside())
        for old in self.a, self.b, b:
            self.assertEqual((a.merge(old), a.inside()), (0, b.inside()))
        return a

    def test_a_name_changed_later_hides_no_password(self):
        self.later(lambda: self.a.change(self.id, now()))
        has = self.later(lambda: self.a.done(self.id))['now']
        self.later(lambda: self.b.rename(self.id, 'me too'))
        self.assertIn(has, offered(self.both()))

    def test_going_back_later_hides_no_password(self):
        """Also where both computers made the very same one: the site took it from one and refused it from the other."""
        for style in W.LONG, W.SYMBOL:
            with self.subTest(style=style):
                self.setUp()
                self.later(lambda: self.a.change(self.id, now(), style=style))
                has = self.later(lambda: self.a.done(self.id))['now']
                self.later(lambda: self.b.change(self.id, now()))
                self.later(lambda: self.b.undo(self.id))
                self.assertIn(has, offered(self.both()))


def earlier_version(path: str):
    """The module as it was, beside the one of now"""
    spec = importlib.util.spec_from_file_location('authority.sites_before', path)
    out = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(out)
    return out


class World:
    """Some computers and a phone, each with a clock of its own, a device that carries the list between them, copies from any
    time, and sites that know which password they have.  The person tells the app only what is so.  `reset`: they may also set a
    password without knowing the one before, by a message to their address."""
    SITES = 'a.example', 'b.example'

    def __init__(self, seed: int, reset: bool, old=None):
        self.r, self.reset, self.time, self.said = random.Random(seed), reset, 1_800_000_000, []
        self.keys = [now(0)]
        self.truth = {}       # an account, by the id of its entry: how its password is made
        self.lists = [(old if old and i and self.r.random() < .6 else S).Sites() for i in range(self.r.randint(2, 4))]
        self.ahead = [self.r.choice((0, 0, 5, -86400, 86400, 400 * 86400)) for _ in self.lists]
        self.device, self.copies = S.Sites(), []

    def now(self, s) -> S.Now:
        return self.keys[s.generation]

    def meet(self, s, other):
        """As carry.sync() and an opened copy do it"""
        other = type(s)(other.entries.values(), other.passkeys.values(), other.generation)
        earlier = other.generation < s.generation
        s.generation = max(s.generation, other.generation)
        s.take(other, earlier)

    def sync(self, s):
        self.meet(s, self.device)
        self.device = copy(s)

    def shown(self, s) -> list:
        return [h for e in s.shown() for h in S._hows(e)]

    def knows(self, s, e) -> bool:
        return S._in(self.truth[e['id']], S._hows(e))

    def step(self):
        self.time += self.r.choice((0, 1, 60, 86400))
        i = self.r.randrange(len(self.lists))
        s, do = self.lists[i], self.r.choice(('add', 'change', 'change', 'answer', 'rename', 'rename', 'remove', 'sync', 'sync', 'copy', 'open', 'key'))
        self.said.append((i, do))
        with mock.patch.object(S.time, 'time', lambda: self.time + self.ahead[i]), mock.patch.object(os, 'urandom', self.r.randbytes):
            if do == 'sync':
                return self.sync(s)
            if do == 'copy':
                return self.copies.append(copy(s))
            if do == 'open':
                return self.copies and self.meet(s, self.r.choice(self.copies))
            if do == 'key':
                if self.r.random() < .3:       # with other seeds sometimes, one or two.  The list on the device is taken in first
                    self.sync(s)
                    seeds = self.r.choice(((), (SEEDS[0],), SEEDS))
                    self.keys.append(now(len(self.keys), *seeds))
                    s.generation = len(self.keys) - 1
                return None
            if do == 'add':
                if len(self.truth) < 4:         # each is an account of its own.  One added twice is in test_passwords.py
                    e = s.add(self.r.choice(self.SITES), self.now(s), f'{len(self.said)}', self.r.choice((S.EVERYDAY, S.DEVICE)))
                    self.truth[e['id']] = e['now']
                return None
            mine = [e for e in s.shown() if e['id'] in self.truth]
            return mine and self.edit(s, self.r.choice(mine), do)

    def edit(self, s, e, do):
        if do == 'rename':
            return s.rename(e['id'], e['login'][:3] + self.r.choice((' me', ' work', '')))
        if do == 'remove':
            if self.r.random() < .2:
                s.remove(e['id'])
                self.truth.pop(e['id'])
            return None
        if e['before']:
            return self.answer(s, e)
        if do == 'change':
            knew = self.knows(s, e)
            new = s.change(e['id'], self.now(s), self.r.choice((None, S.EVERYDAY, S.DEVICE)), self.r.choice((None, W.PLAIN)))
            if (knew or self.reset and self.r.random() < .5) and self.r.random() < .8:
                self.truth[e['id']] = new['now']
            if self.r.random() < .7:        # else the page is closed, and what the site has is not said yet
                self.answer(s, new)
        return None

    def answer(self, s, e):
        if S._in(self.truth[e['id']], [e['now']]):
            s.done(e['id'])
        elif S._in(self.truth[e['id']], [e['before']]):
            s.undo(e['id'])

    def all_meet(self):
        for _ in range(4):
            for s in self.lists:
                self.sync(s)


class Histories(unittest.TestCase):
    def run_all(self, reset: bool, old=None) -> tuple:
        shown = accounts = 0
        for n in range(int(os.environ.get('RUNS', 400))):
            with self.subTest(run=n, reset=reset):
                w = World(n, reset, old)
                for _ in range(w.r.randint(4, 40)):
                    w.step()
                w.all_meet()
                same = w.lists[0]
                for s in w.lists:
                    self.assertEqual(s.inside(), same.inside(), w.said)
                for i, how in w.truth.items():
                    accounts += 1
                    if S._in(how, w.shown(same)):
                        shown += 1
                    elif not reset and not old:
                        self.fail(('hidden', w.said, how, same.shown()))
                self.settled(w)
        return shown, accounts

    def settled(self, w):
        """The page "It doesn't work" has the right one, and what the person says there stays so."""
        w.lists = [copy(s) for s in w.lists]
        for i, how in w.truth.items():
            s = w.r.choice(w.lists)
            w.sync(s)
            if i not in s.entries or s.entries[i]['gone']:      # taken together with another, or beside it alone
                continue
            found = next((n for n, h in enumerate(s.could_be(i, w.now(s))) if S._in(how, [h])), None)
            self.assertIsNotNone(found, (w.said, how))
            w.time += 60
            with mock.patch.object(S.time, 'time', lambda: w.time):
                s.settle(i, how)
            w.all_meet()
            for s in w.lists:
                self.assertTrue(S._in(how, [s.entries[i]['now']]) and not s.entries[i]['before'], w.said)

    def test_the_password_of_the_site_is_shown(self):
        shown, accounts = self.run_all(False)
        self.assertGreater(accounts, 300)
        self.assertEqual(shown, accounts)

    def test_or_can_be_found(self):
        """Somebody who sets a password twice without the one before, on two computers that did not meet, may have to look for it."""
        shown, accounts = self.run_all(True)
        self.assertGreater(shown, accounts * .97)

    @unittest.skipUnless(os.environ.get('OLD'), 'OLD is not set')
    def test_with_an_earlier_version(self):
        """That one still loses a password when it is the one that merges, and more of them among its own kind.  The lists become
        the same all the same, and what is lost can be found."""
        shown, accounts = self.run_all(False, earlier_version(os.environ['OLD']))
        self.assertGreater(shown, accounts * .99)


if __name__ == '__main__':
    unittest.main()
