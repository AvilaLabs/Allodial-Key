"""Passwords made from the seed, and the sealed list of sites.

  python3 -m unittest tests.test_passwords
"""

import os
import re
import tempfile
import time
import unittest
import unittest.mock
from unittest import mock

from authority import keys as K
from authority import passwords as W
from authority import sites as S
from tests import FILE

SEEDS = [K.bip39_seed(m) for m in ('abandon ' * 11 + 'about',
                                   'legal winner thank year wave sausage worth useful legal winner thank yellow')]


def branches(generation=0, identity=0, seeds=SEEDS[:1]):
    return [K.everyday_branch(s, identity, generation) for s in seeds]


class Names(unittest.TestCase):
    def test_what_people_paste(self):
        for text, site in {
            'https://www.Shop.example/login?x=1#a': 'shop.example', 'shop.example': 'shop.example',
            ' Shop.Example. ': 'shop.example', 'accounts.google.com': 'accounts.google.com',
            'http://me:pw@shop.example:8443/': 'shop.example', 'shop.example/path': 'shop.example', 'www.com': 'www.com',
            'localhost:3000': 'localhost', 'https://b\u00fccher.example': 'xn--bcher-kva.example', '10.0.0.7': '10.0.0.7',
        }.items():
            self.assertEqual(W.site_name(text), site, text)

    def test_what_is_not_a_site(self):
        for text in ('', '   ', 'my bank', 'https://', '/', 'a..b', '.', 'x' * 65, 'a/../b c', 'http://[::1', '\u2603.\x00',
                     'shop!.example', 'me@', '\u00fc' * 70,
                     # two spellings of one name to some programs, two names to a browser
                     'fu\u00df.example', 'FU\u1e9e.example', '\u03bf\u03c2.example', 'a\u200cb.example', 'a\u200db.example'):
            with self.assertRaises(ValueError, msg=text):
                W.site_name(text)


class Making(unittest.TestCase):
    def test_every_part_of_the_name_changes_it(self):
        seen = [W.everyday_key(branches(g, i), s, n) for g in (0, 1) for i in (0, 1)
                for s in ('a.example', 'b.example') for n in (0, 1)]
        seen += [W.device_key(SEEDS[:1], i, s, n) for i in (0, 1) for s in ('a.example', 'b.example') for n in (0, 1)]
        seen += [W.everyday_key(branches(seeds=SEEDS), 'a.example'), W.device_key(SEEDS, 0, 'a.example'),
                 W.list_key(branches()), W.list_key(branches(1)),
                 K.everyday_seckey_from_branches(branches(), 'a.example')]      # and none is the sign-in key there
        self.assertEqual(len(set(seen)), len(seen))

    def test_the_text(self):
        for i in range(400):
            key = i.to_bytes(32, 'big')
            a, b, c = W.write(key), W.write(key, W.PLAIN), W.write(key, W.SYMBOL)
            self.assertRegex(a, f'^[{W.LETTERS}]{{6}}(-[{W.LETTERS}]{{6}}){{2}}$')
            self.assertRegex(b, f'^[{W.LETTERS}]{{16}}$')
            self.assertRegex(c, f'^[{W.LETTERS}]{{15}}!$')
            for t in (a, b, c):
                self.assertTrue(all(re.search(r, t) for r in ('[A-Z]', '[a-z]', '[0-9]')), t)
            self.assertNotIn(b[:6], a)
            self.assertNotIn(c[:6], a + b)

    def test_digits_by_hand(self):
        """The first attempt written out another way: base 58, the last 18 digits."""
        from authority.secp import tagged_hash
        checked = 0
        for i in range(50):
            key = bytes([i]) * 32
            v = int.from_bytes(tagged_hash('authority/v0/password/text', key + b'\0\0'), 'big') % 58 ** 18
            text = ''.join(W.LETTERS[v // 58 ** (17 - j) % 58] for j in range(18))
            if re.search('[0-9]', text) and re.search('[A-Z]', text) and re.search('[a-z]', text):
                self.assertEqual(W.write(key).replace('-', ''), text)
                checked += 1
        self.assertGreater(checked, 30)

    def test_bad_values(self):
        for site, n in (('', 0), ('A.example', 0), ('a b', 0), ('a.example', -1), ('a.example', 1024), ('a.example', True)):
            with self.assertRaises(ValueError):
                W.everyday_key(branches(), site, n)
            with self.assertRaises(ValueError):
                W.device_key(SEEDS[:1], 0, site, n)
        with self.assertRaises(ValueError):
            W.everyday_key([], 'a.example')


class Listing(unittest.TestCase):
    def test_a_site_and_its_changes(self):
        s = S.Sites()
        e = s.add('shop.example', 0, ' me@mail.example ')
        self.assertEqual((e['login'], e['now']['number'], e['before']), ('me@mail.example', 0, None))
        with self.assertRaises(S.SitesError):
            s.add('shop.example', 0, 'me@mail.example')
        two = s.add('shop.example', 0, 'work')      # a second account there has a password of its own
        self.assertEqual(two['now']['number'], 1)
        c = s.change(e['id'], 0)
        self.assertEqual((c['now']['number'], c['before']['number']), (2, 0))
        self.assertGreater(c['changed'], e['changed'])
        self.assertEqual(s.due(0), [c])
        with self.assertRaises(S.SitesError):
            s.change(e['id'], 0)
        self.assertEqual(s.undo(e['id'])['now'], e['now'])
        self.assertEqual(s.undo(e['id'])['now'], e['now'])          # once is enough
        self.assertEqual((len(s.entries), len(s.shown())), (3, 2))
        s.change(e['id'], 0, kind=S.DEVICE, style=W.PLAIN)
        d = s.done(e['id'])
        self.assertEqual((d['now']['kind'], d['now']['style'], d['now']['number'], d['before']), ('device', 'plain', 3, None))
        s.remove(e['id'])
        self.assertEqual([x['id'] for x in s.shown()], [two['id']])
        self.assertEqual(s.add('shop.example', 0, 'again')['now']['number'], 4)     # never a number used before

    def test_a_new_everyday_key_lists_what_to_change(self):
        s = S.Sites()
        a, b = s.add('a.example', 0), s.add('b.example', 0, kind=S.DEVICE)
        self.assertEqual(s.due(0), [])
        self.assertEqual([e['id'] for e in s.due(1)], [a['id']])
        s.change(a['id'], 1)
        self.assertEqual([e['id'] for e in s.due(1)], [a['id']])        # until the site has it
        s.done(a['id'])
        self.assertEqual(s.due(1), [])
        self.assertEqual(s.entries[b['id']]['now']['generation'], 0)

    def test_two_computers(self):
        a = S.Sites()
        e = a.add('a.example', 0)
        b = S.Sites.open(a.seal(branches(), 0, 0), branches(), 0, 0)
        self.assertEqual(b.entries, a.entries)
        b.change(e['id'], 0)
        b.add('b.example', 0)
        a.add('c.example', 0)
        gone = a.add('d.example', 0)
        self.assertEqual(b.merge(a), 2)
        a.remove(gone['id'])
        self.assertEqual(a.merge(b), 2)
        self.assertEqual([x['site'] for x in a.shown()], ['a.example', 'b.example', 'c.example'])
        self.assertIsNotNone(a.entries[e['id']]['before'])
        self.assertEqual(b.merge(a), 1)
        self.assertEqual(a.entries, b.entries)
        self.assertEqual(a.merge(b), 0)
        c = S.Sites()
        c.add('a.example', 0)
        d = S.Sites()
        d.add('a.example', 0)
        self.assertEqual((c.merge(d), len(c.shown())), (0, 1))

    def test_a_seed_replaced_while_two_computers_were_apart(self):
        a = S.Sites()
        x, y = a.add('x.example', 0, kind=S.DEVICE), a.add('y.example', 0, kind=S.DEVICE)
        b = S.Sites.open(a.seal(branches(), 0, 0), branches(), 0, 0)
        b.change(y['id'], 0, kind=S.DEVICE)         # before b has heard of it
        a.seed_replaced(1)
        a.change(x['id'], 1)
        a.done(x['id'])
        first, second = (S.Sites(s.entries.values(), s.replaced) for s in (a, b))
        b.seed_replaced(1)          # b hears of it last, or not at all
        for one, two in ((a, b), (first, second)):
            one.merge(two)
            two.merge(one)
            self.assertEqual(one.entries, two.entries)
            self.assertEqual((one.replaced, two.replaced), ({1: 1}, {1: 1}))
            self.assertEqual((one.entries[x['id']]['now']['generation'], one.entries[x['id']]['now']['old']), (1, False))
            changed = one.entries[y['id']]
            self.assertEqual((changed['now']['number'], changed['now']['old'], changed['before']['old']), (1, True, True))

    def test_the_file(self):
        s = S.Sites()
        s.add('secret-club.example', 0, 'someone')
        raw = s.seal(branches(), 0, 0)
        self.assertNotIn(b'secret-club', raw)
        self.assertNotIn(b'someone', raw)
        self.assertNotEqual(raw, s.seal(branches(), 0, 0))
        for _ in range(12):
            s.add(f's{_}.example', 0)
        self.assertEqual(len(raw), len(s.seal(branches(), 0, 0)))       # its size says little
        with self.assertRaises(S.OtherKey) as cm:
            S.Sites.open(raw, branches(1), 0, 1)
        self.assertEqual((cm.exception.identity, cm.exception.generation), (0, 0))
        with self.assertRaises(S.SitesError):
            S.Sites.open(raw, branches(seeds=SEEDS[1:]), 0, 0)
        with self.assertRaises(S.SitesError):       # the numbers outside are sealed in too
            S.Sites.open(raw.replace(b'"generation": 0', b'"generation": 1'), branches(), 0, 1)
        for bad in (b'', b'{}', b'[' * 100_000, b'null', raw[:-40], raw.replace(b'sites 1', b'sites 2'), b'\xff'):
            with self.assertRaises(S.SitesError):
                S.Sites.open(bad, branches(), 0, 0)
        i = raw.index(b'"sealed": "') + 40
        with self.assertRaises(S.SitesError):
            S.Sites.open(raw[:i] + (b'A' if raw[i:i + 1] != b'A' else b'B') + raw[i + 1:], branches(), 0, 0)

    def test_passkeys(self):
        a = S.Sites()
        with mock.patch.object(S.time, 'time', lambda: 1000):
            one = a.add_passkey(b'1' * 32, 'shop.example', b'me', 'me', 0, 1)
            b = S.Sites.open(a.seal(branches(), 0, 0), branches(), 0, 0)
            self.assertEqual(b.passkeys, a.passkeys)
            two = b.add_passkey(b'2' * 32, 'shop.example', b'me', 'me again', 0, 1)
            b.add_passkey(b'3' * 32, 'shop.example', b'you', 'you', 0, 1)
        self.assertEqual([e['login'] for e in b.shown_passkeys()], ['me again', 'you'])
        gone = b.passkeys[one['id']]
        self.assertEqual((gone['gone'], gone['user'], gone['login']), (True, '', ''))
        old = S.Sites(passkeys=a.passkeys.values())
        self.assertEqual(old.merge(b, earlier=True), 2)         # may add, and not take away
        self.assertEqual(len(old.shown_passkeys()), 3)
        self.assertEqual((a.merge(b), a.passkeys, a.merge(b), b.merge(a)), (3, b.passkeys, 0, 0))
        a.remove_passkey(two['id'])
        self.assertEqual((b.merge(a), len(b.shown_passkeys())), (1, 1))
        self.assertTrue(S.Sites().empty() and not b.empty())
        self.assertEqual(S.Sites.carried(b.carry(branches(), 0), branches()).passkeys, b.passkeys)
        for change in ({'id': 'AB' * 32}, {'id': 'ab' * 31}, {'user': '0'}, {'user': '00' * 65}, {'site': ''}, {'login': ' x'},
                       {'seeds': 0}, {'gone': 1}, {'changed': -1}, {'x': 1}, {'generation': True}):
            with self.assertRaises(S.SitesError, msg=change):
                S.Sites.open(S.Sites(passkeys=[{**one, **change}]).seal(branches(), 0, 0), branches(), 0, 0)
        with self.assertRaises(S.SitesError):
            S.Sites.open(S.Sites(passkeys=[{**one, 'generation': 1}]).seal(branches(), 0, 0), branches(), 0, 0)
        with mock.patch.object(S, 'PASSKEYS_MAX', 1), self.assertRaises(S.SitesError):
            b.add_passkey(b'4' * 32, 'shop.example', b'they', '', 0, 1)

    def test_what_is_inside_is_checked(self):
        s = S.Sites()
        good = s.add('a.example', 0)
        for change in ({'site': 'A b'}, {'login': 'x\n'}, {'gone': 1}, {'changed': -1}, {'now': None}, {'before': {}},
                       {'now': dict(good['now'], number=1024)}, {'now': dict(good['now'], kind='x')}, {'id': 7}, {'more': 1}):
            s.entries = {'x': dict(good, **change)}
            with self.assertRaises(S.SitesError, msg=change):
                S.Sites.open(s.seal(branches(), 0, 0), branches(), 0, 0)

    def test_a_time_that_cannot_be_never_wins(self):
        a = S.Sites()
        e = a.add('a.example', 0)
        b = S.Sites.open(a.seal(branches(), 0, 0), branches(), 0, 0)
        for far in (int(time.time()) + 2 * S.YEAR, 4_102_444_800, 1 << 53):
            b.entries[e['id']] = dict(b.entries[e['id']], login='planted', changed=far)
            came = S.Sites.open(b.seal(branches(), 0, 0), branches(), 0, 0)
            self.assertEqual((came.entries[e['id']]['changed'], a.merge(came)), (1, 0))
        # one from a clock that is months ahead counts, and what is done next is later all the same
        b.entries[e['id']] = dict(e, login='ahead', changed=int(time.time()) + S.YEAR // 2)
        self.assertEqual(a.merge(S.Sites.open(b.seal(branches(), 0, 0), branches(), 0, 0)), 1)
        a.rename(e['id'], 'mine')
        self.assertEqual((a.merge(b), b.merge(a), b.entries[e['id']]['login']), (0, 1, 'mine'))
        with mock.patch.object(S.time, 'time', lambda: 0):      # a clock that starts at nothing takes everybody's for later, not for never
            a.entries[e['id']]['changed'] = S.CLOCK
            self.assertEqual(S.Sites.open(a.seal(branches(), 0, 0), branches(), 0, 0).entries[e['id']]['changed'], S.CLOCK)

    def test_a_number_above_its_own_key_is_damage(self):
        for replaced, generation in (({1: 5}, 0), ({}, 5)):
            s = S.Sites()
            s.add('a.example', generation)
            s.replaced = replaced
            for read in (lambda: S.Sites.open(s.seal(branches(), 0, 0), branches(), 0, 0),
                         lambda: S.Sites.carried(s.carry(branches(), 0), branches())):
                with self.assertRaises(S.SitesError):
                    read()

    def test_seeds_that_were_added(self):
        """Each password says from how many seeds it is made, so that no list and no other computer can change that."""
        a = S.Sites()
        x, y = a.add('x.example', 0, kind=S.DEVICE), a.add('y.example', 0)
        a.change(x['id'], 2, seeds=3)
        x = a.entries[x['id']]
        self.assertEqual((x['now']['seeds'], x['before']['seeds'], y['now']['seeds']), (3, 1, 1))
        for read in (lambda: S.Sites.open(a.seal(branches(2), 0, 2), branches(2), 0, 2),
                     lambda: S.Sites.carried(a.carry(branches(2), 2), branches(2))):
            self.assertEqual(read().inside(), a.inside())
        # an added seed is replaced: what the first one makes is as it was
        a.seed_replaced(3, (2,))
        x = a.entries[x['id']]
        self.assertEqual((x['now']['old'], x['before']['old']), (True, False))
        self.assertEqual([a.gone(g, n) for g, n in ((0, 1), (2, 1), (2, 2), (3, 3))], [[], [], [2], []])
        a.seed_replaced(4)
        self.assertTrue(a.entries[x['id']]['before']['old'])
        self.assertEqual(S.Sites.carried(a.carry(branches(4), 4), branches(4)).replaced, {1: 4, 2: 3})

    def test_what_is_said_of_seeds_is_checked(self):
        real = S.Sites.inside
        for bad in ([[2, 1], [2, 3]], [[3, 1], [2, 3]], [[0, 1]], [[2, 0]], [[16, 2]], [[2]], [2], 7, [[True, 1]], [['2', 1]], [[1, 9]]):
            with unittest.mock.patch.object(S.Sites, 'inside', lambda s, bad=bad: dict(real(s), replaced=bad)):
                raw = S.Sites().carry(branches(8), 8)
            with self.assertRaises(S.SitesError, msg=bad):
                S.Sites.carried(raw, branches(8))
        for bad in (0, 16, True, '1', None):
            s = S.Sites()
            e = s.add('a.example', 0)
            e['now']['seeds'] = bad
            with self.assertRaises(S.SitesError, msg=bad):
                S.Sites.carried(s.carry(branches(), 0), branches())
        s = S.Sites()
        del s.add('a.example', 0)['now']['seeds']       # as written before there was more than one
        self.assertEqual(S.Sites.carried(s.carry(branches(), 0), branches()).shown()[0]['now']['seeds'], 1)

    def test_a_list_from_before_seeds_were_added(self):
        a = S.Sites()
        a.add('a.example', 1)
        raw, all_of_them = a.seal(branches(1), 0, 1), branches(1, seeds=SEEDS)
        fit, found = S.fitted(all_of_them, lambda b: S.Sites.open(raw, b, 0, 1))
        self.assertEqual((fit, found.inside()), (branches(1), a.inside()))
        with self.assertRaises(S.SitesError):
            S.fitted(branches(1, seeds=SEEDS[1:]), lambda b: S.Sites.open(raw, b, 0, 1))

    def test_an_earlier_key_may_only_add(self):
        a = S.Sites()
        x, y, z = a.add('x.example', 1), a.add('y.example', 0, kind=S.DEVICE), a.add('z.example', 0)
        b = S.Sites([dict(e) for e in a.entries.values()], a.replaced)
        w = a.add('w.example', 1)
        b.entries[w['id']] = dict(w)
        for e in b.entries.values():
            e['changed'] += 1000
        b.entries[x['id']]['gone'] = True
        b.entries[y['id']]['now'] = dict(y['now'], kind=S.EVERYDAY)
        b.entries[w['id']] |= {'now': dict(w['now'], kind=S.DEVICE, number=1023), 'before': dict(w['now'], generation=0)}
        b.add('new.example', 0)
        for n, more in enumerate(({'number': 1023}, {'number': 5}), 1):       # and nobody can use up the numbers of a site
            b.entries[str(n) * 16] = dict(w, id=str(n) * 16, login=f'{n}', now=dict(w['now'], **more), gone=n == 2)
        b.replaced = {1: 1}
        before = {k: dict(v) for k, v in a.entries.items()}
        a.merge(b, earlier=True)
        self.assertEqual([a.entries[i] for i in before], list(before.values()))
        self.assertEqual((len(a.entries), a.add('w.example', 1, 'two')['now']['number']), (len(before) + 1, 1))
        self.assertIn('new.example', [e['site'] for e in a.shown()])
        self.assertEqual((a.replaced, a.entries[y['id']]['now']['old']), ({}, False))

    def test_never_more_than_can_be_read_again(self):
        a, b = S.Sites(), S.Sites()
        with unittest.mock.patch.object(S, 'SITES_MAX', 3):
            for n in range(3):
                a.add(f'a{n}.example', 0)
                b.add(f'b{n}.example', 0)
            a.merge(b)
            self.assertEqual(len(a.entries), 3)
            S.Sites.open(a.seal(branches(), 0, 0), branches(), 0, 0)
        with unittest.mock.patch.object(S, 'SIZE_MAX', 500), self.assertRaisesRegex(S.SitesError, 'full'):
            a.seal(branches(), 0, 0)

    def test_on_the_disk(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertIsNone(S.read(d))
            S.write(os.path.join(d, S.NAME), b'x')
            self.assertEqual((S.read(d), os.stat(os.path.join(d, S.NAME)).st_mode & 0o777), (b'x', FILE))
            self.assertEqual(os.listdir(d), [S.NAME])
            if hasattr(os, 'symlink') and os.name == 'posix':       # a link left where the new file is prepared
                other = os.path.join(d, 'other')
                with open(other, 'w') as f:
                    f.write('mine')
                os.symlink(other, os.path.join(d, S.NAME + '.new'))
                S.write(os.path.join(d, S.NAME), b'y')
                with open(other) as f:
                    self.assertEqual((f.read(), S.read(d)), ('mine', b'y'))


if __name__ == '__main__':
    unittest.main()
