"""Two computers and the device between them, whatever is done on either and in whatever order (docs/PASSWORDS.md section 3).

  python3 -m unittest tests.test_two_computers
  RUNS=3000 python3 -m unittest tests.test_two_computers      more of the made-up histories"""

import functools
import hashlib
import os
import random
import tempfile
import unittest
from unittest import mock

from authority import keys as K
from authority import passwords as W
from authority import sites as S
from authority import system
from authority.device import DeviceError
from authority.secret_store import FileStore, get_everyday, record_branches
from desktop import carry, computers, replace, setup
from tests import test_examples as E

SEEDS = [K.bip39_seed(w) for w in (E.ABANDON, E.LEGAL, E.ZOO)]
branch = functools.lru_cache(None)(K.everyday_branch)


class Device:
    """What it makes from the seeds it has, and the list it carries (main/list_store.h)"""
    def __init__(self):
        self.known = set()          # the numbers that whoever has seen its list can know of
        self.now, self.old, self.raw, self.full = [SEEDS[0]], {}, b'', False

    def replace_seed(self):
        self.old, self.now = {1: self.now[0]}, [SEEDS[1], *self.now[1:]]

    def seed_marks(self):
        def mark(seed):
            return hashlib.sha256(seed).hexdigest()[:16]
        return [mark(s) for s in self.now], {slot: mark(s) for slot, s in self.old.items()}

    def get_everyday_branches(self, generation, wallet=0):
        return [branch(s, wallet, generation) for s in self.now]

    def _hash(self):
        return hashlib.sha256(self.raw).digest() if self.raw else bytes(32)

    def get_list(self, unless=None):
        return self._hash(), None if unless == self._hash() else self.raw

    def put_list(self, raw, was):
        if self.full:
            raise DeviceError(carry.TOO_OFTEN, 'Too many changes')
        if was != self._hash():
            raise DeviceError(-1, 'The list has changed')
        self.raw = raw
        return self._hash()

    def get_password_key(self, site, number, wallet, old, seeds):
        return W.device_key([self.old.get(i, s) if old else s for i, s in enumerate(self.now, 1)][:seeds], wallet, site, number)


class Computer:
    def __init__(self, dev, home):
        os.makedirs(home)
        self.dev, self.home, self.store = dev, home, FileStore(home)
        replace.move(dev, home, self.store)

    @property
    def generation(self):
        return get_everyday(self.store, 0)['generation']

    def sites(self) -> S.Sites:
        raw = S.read(self.home)
        if raw is None:
            return S.Sites()
        g = S.Sites.head(raw)['generation']
        return S.fitted(replace.earlier(self.store, g), lambda b: S.Sites.open(raw, b, 0, g))[1]

    def edit(self, act):
        sites, branches = self.sites(), record_branches(get_everyday(self.store, 0))
        out = act(sites, self.generation, len(branches))
        S.write(os.path.join(self.home, S.NAME), sites.seal(branches, 0, self.generation))
        replace.prune(self.store, sites)
        return out

    def new_key(self):
        replace.move(self.dev, self.home, self.store)

    def sync(self) -> str:
        """What a person does who plugs it in and follows what the app says."""
        for _ in range(4):
            if replace.compare(computers.Book(self.home), *self.dev.seed_marks()) != replace.SAME:
                self.new_key()
            carry.sync(self.dev, self.home, self.store, ask=lambda: None)
            state = carry.state(self.home)[0]
            if state == carry.CLOSED and self.dev.old:      # made with the seed before: only the other computer opens that
                carry.sync(self.dev, self.home, self.store, over=True)
                self.dev.known = set()
                return carry.state(self.home)[0]
            if state != carry.NEWER_KEY:
                return state
            g = carry.listed(self.dev)
            replace.move(self.dev, self.home, self.store, *carry.newer(self.dev, g, g))
        return state

    def password(self, site, how):
        """None if nobody can make it any more, which the app says."""
        gone = self.sites().gone(how['generation'], how['seeds'])
        if how['kind'] == S.DEVICE:
            return replace.password_key(self.dev, site, how, gone)
        keys = replace.earlier(self.store, how['generation'], how['seeds']) or \
            (None if gone else self.dev.get_everyday_branches(how['generation']))
        return keys and W.everyday_key(keys[:how['seeds']], site, how['number'])


class Two(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir, self.clock = tmp.name, 1_800_000_000
        patch = mock.patch.object(S.time, 'time', lambda: self.clock)
        patch.start()
        self.addCleanup(patch.stop)

    def two(self, name='', both=True):
        dev = Device()
        a = Computer(dev, os.path.join(self.dir, name + 'a'))
        a.sync()
        b = Computer(dev, os.path.join(self.dir, name + 'b')) if both else None
        return dev, a, b


class Told(Two):
    def test_the_seed_was_replaced_while_the_other_was_away(self):
        """It knows only that it was after the last key it had, and must not call old what was made since."""
        for twice in (False, True):
            dev, a, b = self.two(str(twice))
            bank = a.edit(lambda s, g, n: s.add('bank.example', g, kind=S.DEVICE))['id']
            shop = a.edit(lambda s, g, n: s.add('shop.example', g))['id']
            for c in (a, b):
                self.assertEqual(c.sync(), carry.SAME)
            dev.replace_seed()
            a.sync()
            for i in (bank, shop):
                self.clock += 60
                a.edit(lambda s, g, n: (s.change(i, g), s.done(i)))
            right = {i: a.password(e['site'], e['now']) for i, e in a.sites().entries.items()}
            a.sync()
            if twice:
                a.new_key()
                a.sync()
            for c in (b, a, b, a):
                self.assertEqual(c.sync(), carry.SAME)
            for c in (a, b):
                self.assertEqual({e['id']: c.password(e['site'], e['now']) for e in c.sites().shown()}, right)
                self.assertFalse(c.sites().entries[bank]['now']['old'])

    def test_a_key_replaced_with_no_site_in_the_list(self):
        """The other computer's next one must be another, or whoever has the first computer has that one too."""
        dev, a, b = self.two()
        a.new_key()
        self.assertEqual(a.sync(), carry.SAME)
        b.new_key()
        self.assertGreater(b.generation, a.generation)

    def test_a_key_from_before_seeds_were_added(self):
        dev, a, b = self.two()
        dev.now.append(SEEDS[2])
        a.new_key()
        a.edit(lambda s, g, n: s.add('shop.example', g, seeds=n))
        a.sync()
        replace.move(dev, b.home, b.store, a.generation, [branch(SEEDS[0], 0, a.generation)])
        carry.sync(dev, b.home, b.store)
        self.assertEqual(carry.state(b.home)[0], carry.CLOSED)      # nobody was there to approve
        os.unlink(os.path.join(b.home, carry.NAME))
        carry.sync(dev, b.home, b.store, ask=lambda: None)
        self.assertEqual((carry.state(b.home)[0], len(b.sites().shown())), (carry.SAME, 1))


class Crash(BaseException):
    pass


class Histories(Two):
    ACTS = 'add', 'add', 'change', 'change', 'done', 'undo', 'remove', 'sync', 'sync', 'sync', 'key', 'seed'

    def test_whatever_is_done(self):
        """No site is lost, no number is given out again by anybody who could know, and every password stays what it was."""
        for n in range(int(os.environ.get('RUNS', 60))):
            with self.subTest(run=n):
                self.history(n)

    def history(self, n: int):
        r, left = random.Random(n), [0]
        dev, *both = self.two(str(n))
        made, added, removed, said = {}, set(), set(), []
        for c in both:
            c.known = set()

        def write(path, raw):
            """The program or the cable stops here once, before the file is there or after."""
            left[0] -= 1
            if left[0] == 0 and r.random() < .5:
                raise Crash()
            system.write(path, raw)
            if left[0] == 0:
                raise Crash()

        def sync(c):
            state = c.sync()
            self.assertEqual(state, carry.SAME, said)
            c.known |= dev.known
            dev.known = set(c.known)

        with mock.patch.object(S, 'write', write):
            for _ in range(24):
                self.clock += r.choice((0, 1, 60))
                c, act = r.choice(both), r.choice(self.ACTS)
                left[0] = r.randrange(1, 7) if act in ('sync', 'add') and r.random() < .4 else 0
                said.append(('ab'[both.index(c)], act, left[0]))
                try:
                    if act == 'sync':
                        sync(c)
                    elif act == 'key':          # the app does both in one go (window.replaceEveryday)
                        c.new_key()
                        sync(c)
                    elif act == 'seed':
                        if not dev.old and r.random() < .3:
                            dev.replace_seed()
                    else:
                        self.change(r, c, act, made, added, removed, said)
                except Crash:
                    pass
                except (S.SitesError, setup.SetupError) as e:
                    said.append(str(e))
            left[0] = 0
            for c in both * 3:
                sync(c)
        a, b = (c.sites() for c in both)
        self.assertEqual(a.inside(), b.inside(), said)
        self.assertEqual(added - removed - {(e['site'], e['login']) for e in a.shown()}, set(), said)
        for c in both:
            for e in c.sites().shown():
                for h in (e['now'], e['before']):
                    was = h and made.get((e['id'], h['kind'], h['number'], h['generation']))
                    got = was and c.password(e['site'], h)
                    self.assertIn(got, (was, None), (said, e))
                    if was and not got:         # only one of a seed that is gone, which the app says
                        self.assertTrue(c.sites().gone(h['generation'], h['seeds']))

    def change(self, r, c, act, made, added, removed, said):
        shown = c.sites().shown()
        e = r.choice(shown) if shown else None
        site, login, kind = f's{r.randrange(3)}.example', r.choice(('', 'me')), r.choice((S.EVERYDAY, S.DEVICE))
        if act != 'add' and not e:
            return
        if act in ('add', 'change') and replace.compare(computers.Book(c.home), *c.dev.seed_marks()) != replace.SAME:
            kind = S.EVERYDAY       # the device makes none before this computer goes on with its new seed (replace.known)
        out = c.edit(lambda s, g, n: s.add(site, g, login, kind, seeds=n) if act == 'add' else s.change(e['id'], g, kind, seeds=n)
                     if act == 'change' else getattr(s, act)(e['id']))
        said.append((out['site'], out['login'], out['now']))
        if act == 'add':
            added.add((site, login))
            removed.discard((site, login))
        elif act == 'remove':
            removed.add((e['site'], e['login']))
        if act in ('add', 'change'):
            how = out['now']
            self.assertNotIn((out['site'], how['number']), c.known, said)
            c.known.add((out['site'], how['number']))
            made[out['id'], how['kind'], how['number'], how['generation']] = c.password(out['site'], how)


if __name__ == '__main__':
    unittest.main()
