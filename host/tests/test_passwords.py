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
from tests.listed import now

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
        e = s.add('shop.example', now(), ' me@mail.example ')
        self.assertEqual((e['login'], e['now']['number'], e['before']), ('me@mail.example', 0, None))
        with self.assertRaises(S.SitesError):
            s.add('shop.example', now(), 'me@mail.example')
        two = s.add('shop.example', now(), 'work')      # a second account there has a password of its own
        self.assertEqual(two['now']['number'], 1)
        c = s.change(e['id'], now())
        self.assertEqual((c['now']['number'], c['before']['number']), (2, 0))
        self.assertGreater(c['changed'], e['changed'])
        self.assertEqual(s.due(now()), [c])
        with self.assertRaises(S.SitesError):
            s.change(e['id'], now())
        self.assertEqual(s.undo(e['id'])['now'], e['now'])
        self.assertEqual(s.undo(e['id'])['now'], e['now'])          # once is enough
        self.assertEqual((len(s.entries), len(s.shown())), (3, 2))
        s.change(e['id'], now(), kind=S.DEVICE, style=W.PLAIN)
        d = s.done(e['id'])
        self.assertEqual((d['now']['kind'], d['now']['style'], d['now']['number'], d['before']), ('device', 'plain', 3, None))
        s.remove(e['id'])
        self.assertEqual([x['id'] for x in s.shown()], [two['id']])
        self.assertEqual(s.add('shop.example', now(), 'again')['now']['number'], 4)     # never a number used before

    def test_a_new_everyday_key_lists_what_to_change(self):
        s = S.Sites()
        a, b = s.add('a.example', now()), s.add('b.example', now(), kind=S.DEVICE)
        self.assertEqual(s.due(now()), [])
        self.assertEqual([e['id'] for e in s.due(now(1))], [a['id']])
        s.change(a['id'], now(1))
        self.assertEqual([e['id'] for e in s.due(now(1))], [a['id']])        # until the site has it
        s.done(a['id'])
        self.assertEqual(s.due(now(1)), [])
        self.assertEqual(s.entries[b['id']]['now']['generation'], 0)

    def test_two_computers(self):
        a = S.Sites()
        e = a.add('a.example', now())
        b = S.Sites.open(a.seal(branches(), 0, 0), branches(), 0, 0)
        self.assertEqual(b.entries, a.entries)
        b.change(e['id'], now())
        b.add('b.example', now())
        a.add('c.example', now())
        gone = a.add('d.example', now())
        self.assertEqual(b.merge(a), 2)
        a.remove(gone['id'])
        self.assertEqual(a.merge(b), 2)
        self.assertEqual([x['site'] for x in a.shown()], ['a.example', 'b.example', 'c.example'])
        self.assertIsNotNone(a.entries[e['id']]['before'])
        self.assertEqual(b.merge(a), 1)
        self.assertEqual(a.entries, b.entries)
        self.assertEqual(a.merge(b), 0)
        c = S.Sites()
        c.add('a.example', now())
        d = S.Sites()
        d.add('a.example', now())
        self.assertEqual((c.merge(d), len(c.shown())), (0, 1))

    def test_a_seed_replaced_while_two_computers_were_apart(self):
        """Each says what it was made with, so it needs no word of who heard of the new seed, or when."""
        old, new = now(), now(1, SEEDS[1])
        a = S.Sites()
        x, y = a.add('x.example', old, kind=S.DEVICE), a.add('y.example', old, kind=S.DEVICE)
        b = S.Sites.open(a.seal(branches(), 0, 0), branches(), 0, 0)
        b.change(y['id'], old, kind=S.DEVICE)         # before b has heard of it
        a.change(x['id'], new)
        a.done(x['id'])
        a.merge(b)
        b.merge(a)
        self.assertEqual(a.entries, b.entries)
        self.assertEqual([e['site'] for e in a.due(new)], ['y.example'])
        changed = a.entries[y['id']]
        self.assertEqual((changed['now']['number'], [new.is_old(changed[k], S.DEVICE) for k in ('now', 'before')]), (1, [True, True]))
        self.assertFalse(new.is_old(a.entries[x['id']]['now'], S.DEVICE))

    def test_the_file(self):
        s = S.Sites()
        s.add('secret-club.example', now(), 'someone')
        raw = s.seal(branches(), 0, 0)
        self.assertNotIn(b'secret-club', raw)
        self.assertNotIn(b'someone', raw)
        self.assertNotEqual(raw, s.seal(branches(), 0, 0))
        for _ in range(12):
            s.add(f's{_}.example', now())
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
            one = a.add_passkey(b'1' * 32, 'shop.example', b'me', 'me', now())
            b = S.Sites.open(a.seal(branches(), 0, 0), branches(), 0, 0)
            self.assertEqual(b.passkeys, a.passkeys)
            two = b.add_passkey(b'2' * 32, 'shop.example', b'me', 'me again', now())
            b.add_passkey(b'3' * 32, 'shop.example', b'you', 'you', now())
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
            b.add_passkey(b'4' * 32, 'shop.example', b'they', '', now())

    def test_what_is_inside_is_checked(self):
        s = S.Sites()
        good = s.add('a.example', now())
        for change in ({'site': 'A b'}, {'login': 'x\n'}, {'gone': 1}, {'changed': -1}, {'now': None}, {'before': {}},
                       {'now': dict(good['now'], number=1024)}, {'now': dict(good['now'], kind='x')}, {'id': 7}, {'more': 1}):
            s.entries = {'x': dict(good, **change)}
            with self.assertRaises(S.SitesError, msg=change):
                S.Sites.open(s.seal(branches(), 0, 0), branches(), 0, 0)

    def test_what_comes_later(self):
        a = S.Sites()
        e = a.add('a.example', now())
        b = S.Sites.open(a.seal(branches(), 0, 0), branches(), 0, 0)
        for far in (1 << S.CLOCK, 1 << 53):         # done with a key that there is not yet
            b.entries[e['id']] = dict(e, login='planted', changed=far)
            with self.assertRaises(S.SitesError):
                b.seal(branches(), 0, 0)
        # one from a clock that is years ahead counts, also where the clock is years behind, and what is done next is later all the same
        for clock in (0, 1_600_000_000, time.time()):
            with mock.patch.object(S.time, 'time', lambda: clock):
                b.entries[e['id']] = dict(e, login='ahead', changed=max(a.entries[e['id']]['changed'], int(time.time()) + 9 * 366 * 86400))
                self.assertEqual(a.merge(S.Sites.open(b.seal(branches(), 0, 0), branches(), 0, 0)), 1)
                a.rename(e['id'], 'mine')
                self.assertEqual((a.merge(b), b.merge(a), b.entries[e['id']]['login']), (0, 1, 'mine'))

    def test_a_late_date_does_not_outlast_the_key(self):
        a = S.Sites()
        e, p = a.add('a.example', now(), 'me'), a.add_passkey(b'4' * 32, 'a.example', b'they', '', now())
        thief = S.Sites([dict(e, changed=S.ENDLESS)], [dict(p, changed=S.ENDLESS)])
        a.merge(thief)
        a.change(e['id'], now())        # with the key that the thief has too, nothing can come later
        self.assertEqual(a.entries[e['id']]['changed'], S.ENDLESS)
        a.done(e['id'])
        a.generation = 1
        a.rename(e['id'], 'mine'), a.remove_passkey(p['id'])
        self.assertEqual((a.merge(thief, earlier=True), [(x['login'], x['now']['number']) for x in a.shown()]), (0, [('mine', 1)]))
        # written only after the key was replaced, it cannot be told from a change made on another computer
        a.entries[e['id']]['changed'] = 1 << S.CLOCK | int(time.time())
        self.assertEqual(a.merge(thief, earlier=True), 1)
        self.assertEqual([(x['login'], x['now']['number'], S.signs_in(x, a.shown())) for x in a.shown()], [('me (2)', 0, 'me (2)'), ('mine', 1, 'mine')])
        a.remove(next(x['id'] for x in a.shown() if x['now']['number'] == 0))
        self.assertEqual((a.merge(thief, earlier=True), len(a.shown()), a.shown_passkeys()), (0, 1, []))
        again = S.Sites.open(a.seal(branches(1), 0, 1), branches(1), 0, 1)
        self.assertEqual((again.inside(), again.generation), (a.inside(), 1))

    def test_a_password_set_before_the_newer_key_came_is_not_lost(self):
        """Two computers.  One has the new key and renames the site.  The other has not, and gives it a new password later."""
        a = S.Sites()
        for login in ('me', 'x' * 95 + ' yz', ''):
            a.add('a.example', now(), login)
        b = S.Sites.open(a.seal(branches(), 0, 0), branches(), 0, 0)
        a.generation = 1
        for e in a.shown():
            a.done(e['id'])
        clock = time.time() + 100
        with mock.patch.object(S.time, 'time', lambda: clock):
            for e in b.shown():
                b.change(e['id'], now())
                b.done(e['id'])
        theirs = S.Sites(b.entries.values())
        self.assertEqual((a.merge(b), b.merge(a)), (3, 6))
        self.assertEqual(a.entries, b.entries)
        self.assertEqual([(e['login'], S.signs_in(e, a.shown())) for e in a.shown() if e['now']['number'] > 2],
                         [('(2)', ''), ('me (2)', 'me'), ('x' * 95 + ' (2)', 'x' * 95 + ' yz')])
        self.assertEqual({e['now']['number'] for e in a.shown()}, set(range(6)))
        self.assertEqual((a.merge(theirs), a.merge(theirs, earlier=True)), (0, 0))
        self.assertEqual(S.Sites.open(a.seal(branches(1), 0, 1), branches(1), 0, 1).entries, a.entries)

    def test_the_last_number_is_no_end(self):
        a = S.Sites()
        e = a.add('a.example', now(), 'me')
        a.entries['f' * 16] = dict(S._used('a.example', W.NUMBER_MAX), id='f' * 16)
        seen = {0}
        for i in range(30):
            n = a.change(e['id'], now())['now']['number']
            self.assertTrue(n < W.NUMBER_MAX and n not in seen, (n, seen))
            seen.add(n)
            a.done(e['id']) if i % 3 else a.undo(e['id'])
        for n in range(1, W.NUMBER_MAX):
            u = S._used('a.example', n)
            a.entries[u['id']] = u
        a.entries[e['id']] = e
        with self.assertRaisesRegex(S.SitesError, 'too many'):
            a.change(e['id'], now())

    def test_the_one_that_is_left_has_the_plain_name(self):
        a = S.Sites()
        e = a.add('a.example', now(), 'me')
        b = S._beside(dict(e, now=dict(e['now'], number=1)))
        a.entries[b['id']] = b
        other = a.add('b.example', now(), 'me (2)')
        a.remove(e['id'])
        self.assertEqual([(x['id'], x['login']) for x in a.shown()], [(b['id'], 'me'), (other['id'], 'me (2)')])
        a.merge(S.Sites([e, b]))
        self.assertEqual([x['login'] for x in a.shown()], ['me', 'me (2)'])

    def test_an_id_that_is_none(self):
        e = S.Sites().add('a.example', now())
        for bad in '\ud800' * 16, 'A' * 16, 'a' * 14, 'a' * 18, 'g' * 16, 7, None:
            with self.assertRaises(ValueError):
                S._entry(dict(e, id=bad))
        S._entry(e)

    def test_a_name_reads_the_same_everywhere(self):
        """Python and Java each know other characters.  The list says itself which ones do not print."""
        for c in '\U00013439', '\U0001345f', '\xad', '\u202e', '\ue000', '\ud800':
            s = S.Sites()
            self.assertEqual(s.add_passkey(b'4' * 32, 'a.example', b'me', f'a{c}b', now())['login'], 'a b')
            with self.assertRaises(S.SitesError):
                s.add('a.example', now(), f'a{c}b')
        for c in '\U00013430', '\u0378', '\U0001f511', '\u0301':
            self.assertEqual(S._prints(c), c != '\U00013430')

    def test_a_number_above_its_own_key_is_damage(self):
        s = S.Sites()
        s.add('a.example', now(5))
        for read in (lambda: S.Sites.open(s.seal(branches(), 0, 0), branches(), 0, 0),
                     lambda: S.Sites.carried(s.carry(branches(), 0), branches())):
            with self.assertRaises(S.SitesError):
                read()

    def test_seeds_that_were_added(self):
        """Each password says from which seeds it is made, so that no list and no other computer can change that."""
        third = K.bip39_seed('zoo ' * 11 + 'wrong')
        a, all_of_them = S.Sites(), now(2, *SEEDS, third)
        x, y = a.add('x.example', now(), kind=S.DEVICE), a.add('y.example', now())
        a.change(x['id'], all_of_them)
        x = a.entries[x['id']]
        self.assertEqual((x['now']['seeds'], x['before']['seeds'], y['now']['seeds']), (3, 1, 1))
        for read in (lambda: S.Sites.open(a.seal(branches(2), 0, 2), branches(2), 0, 2),
                     lambda: S.Sites.carried(a.carry(branches(2), 2), branches(2))):
            self.assertEqual(read().inside(), a.inside())

        def old(n):
            return [n.is_old(h, S.DEVICE) for h in (x['now'], x['before'])]
        self.assertEqual(old(all_of_them), [False, False])
        self.assertEqual(old(now(3, SEEDS[0], third, third)), [True, False])      # what the first one makes is as it was
        self.assertEqual(old(now(3, third, SEEDS[1], third)), [True, True])
        self.assertEqual(old(S.Now(3, branches(3))), [False, False])                # nobody knows, and nothing is said
        with self.assertRaisesRegex(S.SitesError, 'not seen the device'):
            a.add('z.example', S.Now(3, branches(3)), kind=S.DEVICE)

    def test_a_number_that_was_given_to_two_keys(self):
        """One made with the key that is not in use here is due, though its number is the one in use."""
        a = S.Sites()
        a.add('a.example', now(4)), a.add('b.example', now(4, SEEDS[1]))
        self.assertEqual([e['site'] for e in a.due(now(4))], ['b.example'])

    def test_what_is_said_of_seeds_is_checked(self):
        for part, bads in (('seeds', (0, 16, True, '1', None)), ('of', ('', 'ab' * 5, 'AB' * 6, 'x' * 12, None, 7))):
            for bad in bads:
                s = S.Sites()
                e = s.add('a.example', now())
                e['now'][part] = bad
                with self.assertRaises(S.SitesError, msg=bad):
                    S.Sites.carried(s.carry(branches(), 0), branches())
        for part in 'seeds', 'of':
            s = S.Sites()
            del s.add('a.example', now())['now'][part]
            with self.assertRaises(S.SitesError):
                S.Sites.carried(s.carry(branches(), 0), branches())

    def test_a_list_from_before_seeds_were_added(self):
        a = S.Sites()
        a.add('a.example', now(1))
        raw, all_of_them = a.seal(branches(1), 0, 1), branches(1, seeds=SEEDS)
        fit, found = S.fitted(all_of_them, lambda b: S.Sites.open(raw, b, 0, 1))
        self.assertEqual((fit, found.inside()), (branches(1), a.inside()))
        with self.assertRaises(S.SitesError):
            S.fitted(branches(1, seeds=SEEDS[1:]), lambda b: S.Sites.open(raw, b, 0, 1))

    def test_an_earlier_key_may_only_add(self):
        a = S.Sites()
        x, y, z = a.add('x.example', now(1)), a.add('y.example', now(), kind=S.DEVICE), a.add('z.example', now())
        b = S.Sites([dict(e) for e in a.entries.values()])
        w = a.add('w.example', now(1))
        b.entries[w['id']] = dict(w)
        for e in b.entries.values():
            e['changed'] += 1000
        b.entries[x['id']]['gone'] = True
        b.entries[y['id']]['now'] = dict(y['now'], kind=S.EVERYDAY)
        b.entries[w['id']] |= {'now': dict(w['now'], kind=S.DEVICE, number=1023), 'before': dict(w['now'], generation=0)}
        b.add('new.example', now())
        for n, more in enumerate(({'number': 1023}, {'number': 5}), 1):       # nobody can use up the numbers of a site, but a low one counts
            b.entries[str(n) * 16] = dict(w, id=str(n) * 16, login=f'{n}', now=dict(w['now'], **more), gone=n == 2)
        before = {k: dict(v) for k, v in a.entries.items()}
        a.merge(b, earlier=True)
        self.assertEqual([a.entries[i] for i in before], list(before.values()))
        # where it says that a site got another password since, that is shown beside the one here
        self.assertEqual([(e['login'], e['now']['kind']) for e in a.shown() if e['site'] == 'y.example'], [('', S.DEVICE), ('(2)', S.EVERYDAY)])
        self.assertEqual((len(a.entries), a.add('w.example', now(1), 'two')['now']['number']), (len(before) + 3, 6))
        self.assertIn('new.example', [e['site'] for e in a.shown()])
        inside = a.inside()
        self.assertEqual((a.merge(b, earlier=True), a.inside()), (0, inside))
        c = S.Sites.open(b.seal(branches(1), 0, 1), branches(1), 0, 1)     # the computer it is from has the key of now too
        c.merge(a)
        self.assertEqual([(e['login'], e['now']['kind']) for e in c.shown() if e['site'] == 'y.example'], [('', S.EVERYDAY)])
        a.merge(c)
        self.assertEqual(a.inside(), c.inside())

    def test_an_earlier_key_cannot_fill_the_list(self):
        """Not with what is never shown, and not until the device can carry it no more."""
        def planted(n, **more):
            how = S.Sites().add('a.example', now())['now']
            return {'id': os.urandom(8).hex(), 'site': f'x{n}.example', 'login': os.urandom(20).hex(), 'now': dict(how, number=100), 'before': None,
                    'changed': 1, 'gone': False, **more}
        a = S.Sites()
        a.add('a.example', now(1))
        a.merge(S.Sites([planted(n, gone=True, login='') for n in range(3000)]), earlier=True)
        self.assertEqual(len(a.entries), 1)
        self.assertEqual((a.take(S.Sites([planted(n) for n in range(20)]), earlier=True), len(a.shown())), (20, 21))
        self.assertEqual((a.take(S.Sites([planted(n) for n in range(600)]), earlier=True), len(a.shown())), (0, 21))
        self.assertEqual(a.take(S.Sites([planted(n) for n in range(600)]), earlier=False), 600)

    def test_never_more_than_can_be_read_again(self):
        a, b = S.Sites(), S.Sites()
        with unittest.mock.patch.object(S, 'SITES_MAX', 3):
            for n in range(3):
                a.add(f'a{n}.example', now())
                b.add(f'b{n}.example', now())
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
