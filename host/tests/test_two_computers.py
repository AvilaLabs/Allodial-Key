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
from authority.secret_store import FileStore, get_everyday, put_everyday
from desktop import carry, computers, replace, setup, words
from tests import test_examples as E

SEEDS = [K.bip39_seed(w) for w in (E.ABANDON, E.LEGAL, E.ZOO)] + [hashlib.sha512(b'seed %d' % i).digest() for i in range(9)]
branch = functools.lru_cache(None)(K.everyday_branch)


class Device:
    """What it makes from the seeds it has, and the list it carries (main/list_store.h)"""
    def __init__(self, seeds=1):
        self.known = set()          # the numbers that whoever has seen its list can know of
        self.fresh = iter(SEEDS)
        self.now, self.old, self.raw, self.full = [next(self.fresh) for _ in range(seeds)], {}, b'', False
        self.step = lambda act: act()

    def replace_seed(self, slot=1):
        self.old[slot], self.now[slot - 1] = self.now[slot - 1], next(self.fresh)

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
        self.step(lambda: setattr(self, 'raw', raw))
        return self._hash()

    def get_password_key(self, site, number, wallet, old, seeds):
        assert len(self.now) >= seeds and (not old or min(self.old) <= seeds)
        return W.device_key([self.old.get(i, s) if old else s for i, s in enumerate(self.now, 1)][:seeds], wallet, site, number)


class Computer:
    def __init__(self, dev, home):
        os.makedirs(home)
        self.dev, self.home, self.store = dev, home, FileStore(home)
        replace.move(dev, home, self.store)

    @property
    def now(self):
        return replace.current(self.home, self.store)

    @property
    def generation(self):
        return get_everyday(self.store, 0)['generation']

    def sites(self) -> S.Sites:
        raw = S.read(self.home)
        return S.Sites() if raw is None else replace.open_list(self.store, raw)

    def edit(self, act):
        sites, now = self.sites(), self.now
        out = act(sites, now)
        S.write(os.path.join(self.home, S.NAME), sites.seal(now.branches, 0, now.generation))
        replace.prune(self.store, sites)
        return out

    def new_key(self):
        """What the app does for it, all in one go"""
        try:
            carry.renew(self.dev, self.home, self.store)
        except setup.SetupError as e:       # it has the key, and the list there is of one nobody here has
            if str(e) != words.NOT_CARRIED or carry.state(self.home)[0] not in (carry.CLOSED, carry.EARLIER_KEY, carry.NEWER_KEY):
                raise

    def sync(self) -> str:
        """What a person does who plugs it in and follows what the app says."""
        for _ in range(6):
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
            try:
                replace.move(self.dev, self.home, self.store, *carry.newer(self.dev, g, g))
            except carry.Closed:
                carry.closed(self.home, self.store, self.dev.get_list()[0])
        return state

    def password(self, site, how):
        """None if nobody can make it any more, which the app says."""
        try:
            if how['kind'] == S.DEVICE:
                return replace.password_key(self.dev, site, how)
            keys = replace.key_of(self.store, how) or replace.key_from_device(self.dev, self.store, how)
        except setup.SetupError:
            return None
        return W.everyday_key(keys, site, how['number'])


class Two(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir, self.clock = tmp.name, 1_800_000_000
        patch = mock.patch.object(S.time, 'time', lambda: self.clock)
        patch.start()
        self.addCleanup(patch.stop)

    def two(self, name='', both=True, seeds=1):
        dev = Device(seeds)
        a = Computer(dev, os.path.join(self.dir, name + 'a'))
        a.sync()
        b = Computer(dev, os.path.join(self.dir, name + 'b')) if both else None
        return dev, a, b


class Crash(BaseException):
    pass


class Told(Two):
    def test_a_new_key_that_is_interrupted_loses_no_change(self):
        """What the other computer changed was with the key before, and nobody would believe that one afterwards."""
        real = system.replace
        for seed in (False, True):
            for at in range(1, 12):
                dev, a, b = self.two(f'{seed}{at}')
                shop = a.edit(lambda s, now: s.add('shop.example', now))['id']
                a.sync(), b.sync()
                self.clock += 60
                a.edit(lambda s, now: (s.change(shop, now), s.done(shop)))
                a.sync()
                site = a.password('shop.example', a.sites().entries[shop]['now'])
                if seed:
                    dev.replace_seed()
                left = [at]

                def stop(x, y):
                    real(x, y)
                    left[0] -= 1
                    if not left[0]:
                        raise Crash()
                try:
                    with mock.patch.object(system, 'replace', stop):
                        carry.renew(dev, b.home, b.store)
                except Crash:
                    pass
                self.assertEqual(b.sync(), carry.SAME)
                self.assertEqual(b.password('shop.example', b.sites().entries[shop]['now']), site, (seed, at))
                self.assertEqual(computers.Book(b.home).generation, b.generation)
                if left[0] > 0:
                    break
            self.assertGreater(at, 4)

    def test_one_ahead_in_numbers_shows_the_later_password_too(self):
        """The first computer cannot tell how far the others got, so it goes on with number 17, and theirs count as earlier ones."""
        dev, a, b = self.two()
        book = computers.Book(a.home)
        book.unsure = True
        book.save()
        put_everyday(a.store, 0, dict(get_everyday(a.store, 0), unsure=True))
        shop = a.edit(lambda s, now: s.add('shop.example', now, 'me', kind=S.DEVICE))['id']
        a.sync(), b.sync()
        b.new_key()
        self.clock += 60
        b.edit(lambda s, now: (s.change(shop, now), s.done(shop)))
        b.sync()
        site = b.password('shop.example', b.sites().entries[shop]['now'])
        dev.replace_seed()
        a.new_key()
        b.sync()
        carry.sync(dev, a.home, a.store, ask=lambda: None)
        self.assertGreater(a.generation, b.generation)
        rows = {e['login']: a.password('shop.example', e['now']) for e in a.sites().shown()}
        self.assertEqual((set(rows), rows['me (2)']), ({'me', 'me (2)'}, site))
        for c in (b, a):
            self.assertEqual(c.sync(), carry.SAME)
            self.assertEqual([(e['login'], c.password('shop.example', e['now'])) for e in c.sites().shown()], [('me', site)])

    def test_removed_with_the_new_key_and_confirmed_later_without_it(self):
        _, a, b = self.two()
        i = a.edit(lambda s, now: s.add('shop.example', now, 'me'))['id']
        a.edit(lambda s, now: s.change(i, now))
        a.sync(), b.sync()
        a.new_key()
        a.edit(lambda s, now: s.remove(i))
        self.clock += 60
        b.edit(lambda s, now: s.done(i))
        for c in (a, b, a, b):
            c.sync()
        for c in (a, b):
            self.assertEqual([(e['login'], e['now']['number']) for e in c.sites().shown()], [('me (2)', 1)])

    def test_removed_with_the_new_key_after_the_clock_was_ahead(self):
        _, a, b = self.two()
        self.clock += 86400
        i = a.edit(lambda s, now: s.add('shop.example', now, 'me'))['id']
        a.sync(), b.sync()
        self.clock -= 86400
        a.new_key()
        a.edit(lambda s, now: s.remove(i))
        for c in (a, b, a, b):
            c.sync()
            self.assertEqual(c.sites().shown(), [])

    def test_a_later_password_after_the_clock_was_ahead(self):
        """One has the new key and changed the site.  The other has not, and gives it another password hours later."""
        for ahead in 0, 86400:
            _, a, b = self.two(name=str(ahead))
            self.clock += ahead
            i = a.edit(lambda s, now: s.add('shop.example', now, 'me'))['id']
            a.sync(), b.sync()
            self.clock += 3600 - ahead
            a.new_key()
            a.edit(lambda s, now: s.change(i, now))
            a.edit(lambda s, now: s.done(i))
            a.edit(lambda s, now: s.rename(i, 'me too'))
            self.clock += 18000
            b.edit(lambda s, now: s.change(i, now))
            b.edit(lambda s, now: s.done(i))
            site = b.password('shop.example', b.sites().entries[i]['now'])
            for c in (b, a, b, a):
                c.sync()
            for c in (a, b):
                self.assertIn(site, [c.password('shop.example', e['now']) for e in c.sites().shown()], ahead)

    def test_a_date_from_the_end_of_time_does_not_outlast_the_key(self):
        """Somebody who had the old key wrote it.  What is done with the new one keeps its order all the same."""
        dev, a, b = self.two()
        i = a.edit(lambda s, now: s.add('shop.example', now, 'me'))['id']
        a.sync(), b.sync()
        branches = dev.get_everyday_branches(0)
        thief = S.Sites.carried(dev.raw, branches)
        thief.entries[i] = dict(thief.entries[i], changed=S.ENDLESS)
        dev.raw = thief.carry(branches, 0)
        a.sync(), b.sync()
        a.new_key()
        for act in ((lambda s, now: s.rename(i, 'mine')), (lambda s, now: s.change(i, now)), (lambda s, now: s.done(i)), (lambda s, now: s.remove(i))):
            self.clock += 60
            a.edit(act)
            want = a.sites().entries[i]
            for c in (a, b, a):
                c.sync()
                self.assertEqual({k: c.sites().entries[i][k] for k in ('login', 'now', 'before', 'gone')}, {k: want[k] for k in ('login', 'now', 'before', 'gone')})
        self.assertEqual(a.sites().shown(), [])

    def test_a_key_that_the_device_does_not_know_of(self):
        """With no site in the list either.  Another computer could give its number to another key."""
        dev, a, _ = self.two(both=False)
        self.assertEqual(carry.state(a.home)[0], carry.SAME)
        with mock.patch.object(dev, 'put_list', side_effect=DeviceError(-1, 'unplugged')), self.assertRaises(setup.SetupError):
            carry.renew(dev, a.home, a.store)
        self.assertEqual(carry.state(a.home)[0], carry.CHANGED)
        self.assertEqual(a.sync(), carry.SAME)

    def test_another_device_with_fewer_seeds(self):
        dev, a, _ = self.two(both=False, seeds=3)
        a.edit(lambda s, now: s.add('bank.example', now, kind=S.DEVICE))
        a.edit(lambda s, now: s.add_passkey(b'4' * 32, 'mail.example', b'me', '', now))
        self.assertEqual(replace.unfinished(a.home, a.store), 0)
        dev.now, dev.old = [SEEDS[11]], {}
        a.new_key()
        self.assertEqual(replace.unfinished(a.home, a.store), 2)

    def test_the_seed_was_replaced_while_the_other_was_away(self):
        """It knows only that it was after the last key it had, and must not call old what was made since."""
        for twice in (False, True):
            dev, a, b = self.two(str(twice))
            bank = a.edit(lambda s, now: s.add('bank.example', now, kind=S.DEVICE))['id']
            shop = a.edit(lambda s, now: s.add('shop.example', now))['id']
            for c in (a, b):
                self.assertEqual(c.sync(), carry.SAME)
            dev.replace_seed()
            a.sync()
            for i in (bank, shop):
                self.clock += 60
                a.edit(lambda s, now: (s.change(i, now), s.done(i)))
            right = {i: a.password(e['site'], e['now']) for i, e in a.sites().entries.items()}
            a.sync()
            if twice:
                a.new_key()
                a.sync()
            for c in (b, a, b, a):
                self.assertEqual(c.sync(), carry.SAME)
            for c in (a, b):
                self.assertEqual({e['id']: c.password(e['site'], e['now']) for e in c.sites().shown()}, right)
                self.assertFalse(c.now.is_old(c.sites().entries[bank]['now'], S.DEVICE))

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
        a.edit(lambda s, now: s.add('shop.example', now))
        a.sync()
        replace.move(dev, b.home, b.store, a.generation, [branch(SEEDS[0], 0, a.generation)])
        carry.sync(dev, b.home, b.store)
        self.assertEqual(carry.state(b.home)[0], carry.CLOSED)      # nobody was there to approve
        os.unlink(os.path.join(b.home, carry.NAME))
        carry.sync(dev, b.home, b.store, ask=lambda: None)
        self.assertEqual((carry.state(b.home)[0], len(b.sites().shown())), (carry.SAME, 1))


class Histories(Two):
    ACTS = 'add', 'add', 'change', 'change', 'done', 'undo', 'remove', 'sync', 'sync', 'sync', 'key', 'seed', 'more'

    def test_whatever_is_done(self):
        """No site is lost, no number is given out again by anybody who could know, and every password stays what it was."""
        for n in range(int(os.environ.get('RUNS', 60))):
            with self.subTest(run=n):
                self.history(n)

    def history(self, n: int):
        r, left = random.Random(n), [0]
        dev, *both = self.two(str(n), seeds=r.choice((1, 1, 2, 3)))
        made, added, removed, said = {}, set(), set(), []
        for c in both:
            c.known = set()

        def step(act):
            """The program or the cable stops here once, before something is kept or after."""
            left[0] -= 1
            if left[0] == 0 and r.random() < .5:
                raise Crash()
            act()
            if left[0] == 0:
                raise Crash()
        dev.step, real, delete = step, system.replace, FileStore.delete

        def sync(c):
            state = c.sync()
            self.assertEqual(state, carry.SAME, said)
            c.known |= dev.known
            dev.known = set(c.known)

        with mock.patch.object(system, 'replace', lambda a, b: step(lambda: real(a, b))), \
                mock.patch.object(FileStore, 'delete', lambda *a: step(lambda: delete(*a))):
            for _ in range(24):
                self.clock += r.choice((0, 1, 60))
                c, act = r.choice(both), r.choice(self.ACTS)
                left[0] = r.randrange(1, 12) if r.random() < .3 else 0
                said.append(('ab'[both.index(c)], act, left[0]))
                try:
                    if act == 'sync':
                        sync(c)
                    elif act == 'key':
                        c.new_key()
                        sync(c)
                    elif act == 'seed':
                        if r.random() < .5:
                            dev.replace_seed(r.randint(1, len(dev.now)))
                    elif act == 'more':
                        if not dev.old and len(dev.now) < 4 and r.random() < .3:
                            dev.now.append(next(dev.fresh))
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
                    was, seeds = h and made.get((e['id'], h['kind'], h['number'], h['of'])) or (None, None)
                    got = was and c.password(e['site'], h)
                    self.assertIn(got, (was, None), (said, e))
                    if was and not got:         # only one of a seed that is gone, which the app says
                        self.assertNotIn(seeds, self.seeds_there(dev, h['seeds'], h['kind']), said)

    @staticmethod
    def seeds_there(dev, n: int, kind: str) -> list:
        """What the device can still make a password of so many seeds from"""
        return [dev.now[:n]] + ([[dev.old.get(i, s) for i, s in enumerate(dev.now, 1)][:n]] if kind == S.DEVICE else [])

    def change(self, r, c, act, made, added, removed, said):
        shown = c.sites().shown()
        e = r.choice(shown) if shown else None
        site, login, kind = f's{r.randrange(3)}.example', r.choice(('', 'me')), r.choice((S.EVERYDAY, S.DEVICE))
        if act != 'add' and not e:
            return
        if act in ('add', 'change') and replace.compare(computers.Book(c.home), *c.dev.seed_marks()) != replace.SAME:
            kind = S.EVERYDAY       # the device makes none before this computer goes on with its new seed (replace.known)
        if act == 'remove':     # even if it stops right after
            removed.add((e['site'], e['login']))
        out = c.edit(lambda s, now: s.add(site, now, login, kind) if act == 'add' else s.change(e['id'], now, kind) if act == 'change'
                     else getattr(s, act)(e['id']))
        said.append((out['site'], out['login'], out['now']))
        if act == 'add':
            added.add((site, login))
            removed.discard((site, login))
        if act in ('add', 'change'):
            how = out['now']
            self.assertNotIn((out['site'], how['number']), c.known, said)
            c.known.add((out['site'], how['number']))
            key = replace.key_of(c.store, how) if how['kind'] == S.EVERYDAY else None
            made[out['id'], how['kind'], how['number'], how['of']] = c.password(out['site'], how), next((
                s for s in (*self.seeds_there(c.dev, how['seeds'], S.DEVICE), [])
                if not key or key == [branch(x, 0, how['generation']) for x in s]), None)


if __name__ == '__main__':
    unittest.main()
