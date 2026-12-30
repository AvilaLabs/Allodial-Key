"""Accounts moved to the keys of the device (docs/PROTOCOL.md section 5, authority_move), against the emulator: from a
seed on a computer, and from the seeds the device had to all it has after some were added.

  DEVICE=tcp:localhost:30121 python3 -m unittest tests.test_device_move

Needs a debug build: the debug setter stands for "Add seeds" (tests.test_device_setup_ui has the real screens)."""

import contextlib
import copy
import io
import itertools
import json
import os
import tempfile
import threading
import unittest

from authority import cli
from authority import keys as K
from authority import protocol as P
from authority import passwords as W
from authority import locks, screen
from authority.device import DeviceError, KeyMismatch
from authority.holder import DeviceHolder, HolderError, SoftwareHolder
from authority.message import MessageError, verify_owner_message
from authority.recognizer import Recognizer
from authority.secp import ae_host_commit
from authority.server import make_server
from tests.test_device import BAD_PARAMETERS, connect
from tests.test_device_keyset import fixed_words, pairs_of

CTX, OTHER = 'shop.example', 'bank.example'
WORDS = [fixed_words(i) for i in range(15)]
SEEDS = [K.bip39_seed(w) for w in WORDS]
HOT = b'\x41' * 64
WAS = b'\x55' * 32       # the key set of some account
PROTOCOL_ERROR = -32002


class MoveBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if cls is MoveBase:
            raise unittest.SkipTest('base class')
        try:
            cls.dev = connect()
            cls.dev.version_info()
        except (OSError, TimeoutError) as e:
            raise unittest.SkipTest(f'no device: {e}')

    @classmethod
    def tearDownClass(cls):
        cls.dev.debug_set_mnemonic(WORDS[0])
        cls.dev.close()

    def load(self, n, m, **more):
        """The device holds the first n seeds, m of which sign"""
        self.dev.debug_set_mnemonic(WORDS[0], mnemonics=WORDS[1:n], threshold=m if n > 1 else None, **more)

    def alive(self):
        self.assertIn('JADE_VERSION', self.dev.version_info())

    def refused(self, params, text=None):
        with self.assertRaises(DeviceError) as cm:
            self.dev.call('authority_move', params)
        self.assertEqual(cm.exception.code, BAD_PARAMETERS, cm.exception.message)
        if text:
            self.assertIn(text, cm.exception.message)
        self.alive()

    def holder(self, generation=0):
        return DeviceHolder(self.dev, generation, self.dev.get_everyday_branches(generation))

    @contextlib.contextmanager
    def calls(self, change=None):
        """Every call to the device, and what it says changed on the way: change(method, reply)"""
        seen, real = [], self.dev.call

        def call(method, params=None, **kw):
            seen.append((method, params))
            reply = real(method, params, **kw)
            return change(method, reply) if change else reply
        self.dev.call = call
        try:
            yield seen
        finally:
            del self.dev.call


class Request(MoveBase):
    def check(self, n, m, slots, old, r, generation, sequence, wallet=0, context=CTX):
        pairs = pairs_of(SEEDS[:n], wallet, context)
        self.assertEqual((r.keys, r.threshold), (pairs, m))
        self.assertEqual(r.key_set, K.key_set(pairs, m))
        self.assertEqual(r.everyday, K.everyday_pubkey_from_seeds(SEEDS[:n], wallet, generation, context))
        text = P.move_statement(WAS, r.key_set, r.everyday, generation, sequence)
        for who, sigs in ((slots, r.signatures), (old, r.old_signatures)):
            self.assertEqual(len(who), len(sigs))
            for slot, sig in zip(who, sigs):
                self.assertTrue(verify_owner_message(*pairs[slot - 1], context, text, *sig), slot)
                # and it says nothing about another place, or another identity's keys
                self.assertFalse(verify_owner_message(*pairs[slot - 1], OTHER, text, *sig))
                self.assertFalse(verify_owner_message(*pairs_of([SEEDS[slot - 1]], wallet + 1, context)[0], context, text, *sig))

    def test_every_choice_of_signers(self):
        for n, m in ((1, 1), (2, 2), (3, 2), (3, 1)):
            self.load(n, m)
            slots = list(itertools.combinations(range(1, n + 1), m))
            olds = [c for k in range(n + 1) for c in itertools.combinations(range(1, n + 1), k)]
            for s, o in itertools.product(slots, olds):
                with self.subTest(n=n, m=m, slots=s, old=o):
                    r = self.dev.move(CTX, WAS, 3, 7, slots=s, old_slots=o)
                    self.check(n, m, s, o, r, 3, 7)

    def test_order_limits_and_another_identity(self):
        self.load(5, 3)
        r = self.dev.move('x' * 64, WAS, 1023, 2**20, wallet=2**31 - 1 - 1, slots=(5, 2, 4), old_slots=(4, 1))
        self.check(5, 3, (5, 2, 4), (4, 1), r, 1023, 2**20, 2**31 - 2, 'x' * 64)
        self.check(5, 3, (1, 2, 3), (), self.dev.move(CTX, WAS, 0, 0), 0, 0)

    def test_fifteen_of_fifteen_and_all_the_old_ones(self):
        every = tuple(range(1, 16))
        self.load(15, 15)
        self.check(15, 15, every, every, self.dev.move(CTX, WAS, 1, 1, old_slots=every), 1, 1)
        self.load(15, 1)
        self.check(15, 1, (15,), every, self.dev.move(CTX, WAS, 1, 1, slots=(15,), old_slots=every), 1, 1)

    def params(self, count=2, **more):
        return dict({'context': CTX, 'old_key_set': WAS, 'generation': 1, 'sequence': 1, 'slots': [1, 2], 'old_slots': [],
                     'ae_host_commitments': [ae_host_commit(os.urandom(32)) for _ in range(count)]}, **more)

    def test_refusals(self):
        self.load(3, 2)
        for name, bad in (('slots', ([], [1], [1, 2, 3], [1, 1], [1, 4], [0, 1], [-1, 1], [1, 2**32 + 2], [1, 257], '12', 3,
                                     [1, '2'], [1, [2]], None, {'a': 1})),
                          ('old_slots', ([1, 1], [4], [0], [1, 2, 3, 1], list(range(1, 17)), [2**32 + 1], [257], 'x', 1,
                                         ['1'], [None], None, {'a': 1}))):
            for v in bad:
                with self.subTest(name=name, v=v):
                    self.refused(self.params(**{name: v}), f'Invalid {name}')
            p = self.params()
            del p[name]
            self.refused(p, f'Invalid {name}')
        for more in ({'generation': 1024}, {'generation': -1}, {'generation': 2**32}, {'sequence': 2**20 + 1}, {'sequence': -1},
                     {'sequence': 2**32 + 1}, {'wallet': 2**31}, {'context': 'Shop.example'}, {'context': ''},
                     {'context': 'x' * 65}, {'context': 'a\0b'}, {'generation': 'x'}, {'sequence': None},
                     {'old_key_set': None}, {'old_key_set': bytes(31)}, {'old_key_set': bytes(33)}, {'old_key_set': 'x' * 32}, {'old_key_set': 7}):
            with self.subTest(more=more):
                self.refused(self.params(**more))
        # one commitment for each that signs: slots 1 and 2, and 3 for the old keys
        for count, old in ((1, []), (3, []), (0, []), (2, [3]), (4, [3]), (4, [1, 2]), (3, [1, 2])):
            with self.subTest(count=count, old=old):
                self.refused(self.params(count, old_slots=old), 'Invalid ae_host_commitments')
        p = self.params()
        self.refused(dict(p, ae_host_commitment=p['ae_host_commitments'][0]))
        del p['ae_host_commitments']
        self.refused(dict(p, ae_host_commitment=bytes(32)))

    def test_the_host_names_no_key(self):
        """Fields of its own invention change nothing"""
        self.load(3, 2)
        extra = {'keys': [[b'\1' * 32, b'\2' * 32]], 'key_set': bytes(32), 'everyday_pubkey': b'\3' * 32, 'everyday_hash': b'\4' * 32, 'threshold': 1,
                 'signers': [3], 'old': [1]}
        r = self.dev.call('authority_move', self.params(**extra))
        self.assertEqual([tuple(k) for k in r['keys']], pairs_of(SEEDS[:3], 0, CTX))
        self.assertEqual((r['threshold'], r['key_set']), (2, K.key_set(pairs_of(SEEDS[:3], 0, CTX), 2)))
        self.assertEqual(set(r), {'signing', 'keys', 'threshold', 'key_set', 'id', 'everyday_pubkey', 'everyday_hash'})
        self.dev._abort_exchange()
        self.alive()

    def test_not_with_a_temporary_or_a_replaced_seed(self):
        self.load(3, 2, temporary=True)
        self.refused(self.params(), 'temporary')
        for n, m, slot in ((3, 2, 3), (1, 1, 1)):
            self.load(n, m, old=[(slot, fixed_words(20))])
            self.refused(self.params(m, slots=list(range(1, m + 1))), 'old seed')

    def test_the_exchange_goes_in_order(self):
        self.load(3, 2)
        rhos = [os.urandom(32) for _ in range(3)]
        p = self.params(old_slots=[3], ae_host_commitments=[ae_host_commit(r) for r in rhos])
        for entropies in (rhos[:2], [*rhos, rhos[0]], [rhos[1], rhos[0], rhos[2]], [*rhos[:2], bytes(32)]):
            self.dev.call('authority_move', p)
            with self.assertRaises(DeviceError):
                self.dev.call('authority_signature', {'ae_host_entropies': entropies})
            self.alive()
        for asked in ({'signer': 2, 'part': 0}, {'signer': 0, 'part': 1}, {'part': 0, 'signer': 3}, {'signer': 1, 'part': 0}):
            self.dev.call('authority_move', p)
            self.assertEqual(len(self.dev.call('authority_signature', {'ae_host_entropies': rhos})['signatures']), 3)
            with self.assertRaises(DeviceError):
                self.dev.call('authority_hash_signature', asked)
            self.alive()
        # the pages and the approval go before any of it, and free text cannot say the same
        with self.assertRaises(DeviceError):
            self.dev.call('authority_signature', {'ae_host_entropies': rhos})
        text = P.move_statement(WAS, bytes(32), b'\3' * 64, 1, 1)
        with self.assertRaises(DeviceError) as cm:
            self.dev.call('authority_sign', {'context': CTX, 'message': text, 'ae_host_commitments': p['ae_host_commitments'][:2]})
        self.assertIn('protocol statement', cm.exception.message)

    def test_the_client_checks_its_side_first(self):
        self.load(3, 2)
        with self.calls() as seen:
            for kw in ({'slots': (1,)}, {'slots': (1, 1)}, {'slots': (1, 4)}, {'slots': ()}, {'old_slots': (4,)},
                       {'old_slots': (1, 1)}, {'old_slots': (1,), 'old_keys': []}, {'wallet': -1}):
                with self.subTest(kw=kw), self.assertRaises(MessageError):
                    self.dev.move(CTX, WAS, 1, 1, key_set_info=(3, 2), **kw)
            for a in (('Bad', WAS, 1, 1), (CTX, WAS, 1024, 1), (CTX, WAS, 1, 2**20 + 1), (CTX, WAS, -1, 1), (CTX, WAS[1:], 1, 1), (CTX, None, 1, 1)):
                with self.subTest(a=a), self.assertRaises(MessageError):
                    self.dev.move(*a, key_set_info=(3, 2))
        self.assertEqual(seen, [])

    def test_a_device_that_lies_is_caught(self):
        self.load(3, 2)
        good = pairs_of(SEEDS[:3], 0, CTX)
        evil = pairs_of([HOT], 0, CTX)[0]

        def lie(where, **change):
            return lambda method, reply: dict(reply, **change) if method == where else reply
        first = {'keys': [list(p) for p in [good[0], evil, good[2]]]}
        for name, change in {
                'a key': first, 'a key and its set': dict(first, key_set=K.key_set([good[0], evil, good[2]], 2)),
                'the order': {'keys': [list(p) for p in good[::-1]]}, 'fewer': {'keys': [list(p) for p in good[:2]]},
                'the threshold': {'threshold': 1}, 'the set': {'key_set': bytes(32)}, 'the everyday key': {'everyday_pubkey': evil[0]},
                'its other half': {'everyday_hash': evil[1]}, 'no other half': {'everyday_hash': None},
                'no key': {'everyday_pubkey': None}, 'the id': {'id': bytes(32)}, 'nothing': {'keys': None}}.items():
            with self.subTest(name), self.calls(lie('authority_move', **change)) as seen:
                with self.assertRaises(DeviceError):
                    self.dev.move(CTX, WAS, 1, 1, old_slots=(1,))
                self.assertNotIn('authority_signature', [m for m, _ in seen])    # our entropy was not given away
            self.alive()
        with self.calls(lambda method, r: {k: v for k, v in r.items() if k != 'key_set'} if method == 'authority_move' else r):
            with self.assertRaises(DeviceError):
                self.dev.move(CTX, WAS, 1, 1)
        # signatures that are not the ones
        with self.calls(lambda method, r: dict(r, signatures=r['signatures'][::-1]) if method == 'authority_signature' else r):
            with self.assertRaises(DeviceError):
                self.dev.move(CTX, WAS, 1, 1)
        with self.calls(lambda method, r: r[:-1] + bytes([r[-1] ^ 1]) if method == 'authority_hash_signature' else r):
            with self.assertRaises(DeviceError):
                self.dev.move(CTX, WAS, 1, 1)
        self.alive()

    def test_old_keys_that_are_not_the_devices(self):
        self.load(3, 2)
        good, evil = pairs_of(SEEDS[:3], 0, CTX), pairs_of([HOT], 0, CTX)[0]
        with self.calls() as seen:
            with self.assertRaises(KeyMismatch) as cm:
                self.dev.move(CTX, WAS, 1, 1, slots=(1, 2), old_slots=(3, 1), old_keys=[evil, good[0]])
            self.assertEqual(cm.exception.signers, [0])
            with self.assertRaises(KeyMismatch) as cm:      # the hash-based key alone
                self.dev.move(CTX, WAS, 1, 1, slots=(1, 2), old_slots=(3, 1), old_keys=[good[2], (good[0][0], evil[1])])
            self.assertEqual(cm.exception.signers, [1])
        self.assertNotIn('authority_signature', [m for m, _ in seen])
        self.alive()


class Accounts(MoveBase):
    def test_from_a_computer_to_the_device(self):
        for n, m in ((1, 1), (3, 2)):
            with self.subTest(n=n):
                self.load(n, m)
                rec, hot = Recognizer(CTX), SoftwareHolder(HOT)
                self.assertTrue(rec.signup(hot.signup(rec.info(), CTX))['ok'])
                account = hot._account_id(CTX)
                h = self.holder()
                body = hot.move(rec.info(), CTX, h)
                self.assertEqual((len(body['sigs']), len(body['new_sigs']), len(body['keys'])), (1, m, n))
                self.assertEqual(rec.move(body), {'ok': True})
                h.moved(CTX, body)
                self.assertEqual(h._account_id(CTX), account)
                self.assertTrue(rec.signin(h.signin(rec.info(), CTX))['ok'])
                self.assertTrue(rec.contact(h.set_contact(rec.info(), CTX, 'a@example.org', 1))['ok'])
                self.assertTrue(rec.replace(h.replace(rec.info(), CTX, 9))['ok'])
                self.assertFalse(rec.signin(hot.signin(rec.info(), CTX))['ok'])
                self.assertFalse(rec.move(body)['ok'])       # not twice

    def test_the_everyday_key_must_be_the_one_this_computer_has(self):
        self.load(3, 2)
        h, rec, hot = self.holder(), Recognizer(CTX), SoftwareHolder(HOT)
        self.assertTrue(rec.signup(hot.signup(rec.info(), CTX))['ok'])
        h.kept[1] = [K.everyday_branch(HOT, 0, 1)] * 3
        with self.assertRaisesRegex(HolderError, 'everyday key is not'):
            hot.move(rec.info(), CTX, h)
        # seeds were added since this computer got its everyday key
        h = self.holder()
        self.load(5, 3)
        with self.assertRaisesRegex(HolderError, 'new everyday key first'):
            hot.move(rec.info(), CTX, h)

    def test_one_seed_grows_and_accounts_follow_one_by_one(self):
        self.stories(1, 1, 3, 2)

    def test_a_set_grows(self):
        self.stories(3, 2, 5, 3)

    def test_a_set_grows_and_keeps_its_threshold(self):
        # here the device would sign as before, and nobody would notice that the account lacks the new seeds
        self.stories(3, 2, 4, 2)

    def stories(self, n, m, n2, m2):
        self.load(n, m)
        h = self.holder()
        recs = {c: Recognizer(c) for c in ('a.example', 'b.example', 'c.example')}
        for c, rec in recs.items():
            self.assertTrue(rec.signup(h.signup(rec.info(), c))['ok'])
        self.assertTrue(recs['b.example'].replace(h.replace(recs['b.example'].info(), 'b.example', 1))['ok'])
        self.assertFalse(any(h.grown(c) for c in recs))
        old_branches = copy.deepcopy(h.kept)
        self.load(n2, m2)

        def again(old):
            """The holder made from what the computer keeps, as cli.open_holder does"""
            new = DeviceHolder(self.dev, old.generation, old.kept[old.generation])
            new.kept.update(copy.deepcopy(old.kept))
            new.known = json.loads(json.dumps(old.known))
            return new
        h = again(h)
        info = recs['a.example'].info()
        for act in (lambda: h.set_contact(info, 'a.example', 'a@example.org', 1), lambda: h.replace(info, 'a.example', 4),
                    lambda: h.approve(info, 'a.example', 'hello'),
                    lambda: h.swap(info, 'a.example', 1)):
            with self.calls() as seen, self.assertRaisesRegex(HolderError, 'has to be moved'):
                act()
            self.assertLessEqual({x for x, _ in seen}, {'authority_get_keyset'})     # and nobody was asked to approve
        with self.assertRaisesRegex(HolderError, 'new everyday key first'):
            h.signup(Recognizer('d.example').info(), 'd.example')
        for i, (c, rec) in enumerate(recs.items()):
            self.assertEqual([h.grown(x) for x in recs], [j >= i for j in range(3)])
            with self.calls() as seen:
                body = h.grow(rec.info(), c)
            asked = [x for x, _ in seen if x in ('authority_move', 'authority_get_everyday', 'authority_get_pubkey')]
            self.assertEqual(asked, ['authority_move'] + ['authority_get_everyday'] * (i == 0))      # one approval each
            self.assertEqual((len(body['sigs']), len(body['new_sigs']), body['threshold']), (m, m2, m2))
            h = again(h)
            for x, r in recs.items():
                self.assertTrue(r.signin(h.signin(r.info(), x))['ok'], x)
            self.assertEqual(rec.move(body), {'ok': True})
            h.moved(c, body)
            h = again(h)
            for x, r in recs.items():
                self.assertTrue(r.signin(h.signin(r.info(), x))['ok'], x)
            self.assertTrue(rec.contact(h.set_contact(rec.info(), c, 'a@example.org', 1))['ok'])
        self.assertEqual({len(b) for b in h.kept.values()}, {n2})
        self.assertEqual(h.known['a.example']['keys'], [{'curve': a.hex(), 'hash': b.hex()} for a, b in pairs_of(SEEDS[:n2], 0, 'a.example')])
        rec = Recognizer('d.example')
        self.assertTrue(rec.signup(h.signup(rec.info(), 'd.example'))['ok'])
        # what the computer had for the smaller set is the start of what the device gives now
        for g, b in old_branches.items():
            self.assertEqual(self.dev.get_everyday_branches(g)[:n], b)

    def test_another_device_is_noticed_before_it_signs(self):
        self.load(1, 1)
        rec, h = Recognizer(CTX), self.holder()
        self.assertTrue(rec.signup(h.signup(rec.info(), CTX))['ok'])
        self.dev.debug_set_mnemonic(fixed_words(30), mnemonics=[fixed_words(31), fixed_words(32)], threshold=2)
        new = DeviceHolder(self.dev, 0, h.kept[0])
        new.known = copy.deepcopy(h.known)
        with self.calls() as seen, self.assertRaises(HolderError):
            new.grow(rec.info(), CTX)
        self.assertNotIn('authority_signature', [x for x, _ in seen])
        self.assertNotIn('authority_get_everyday', [x for x, _ in seen])
        self.assertEqual((new.generation, new.kept, new.slot_count), (0, h.kept, 1))      # nothing of the other was taken
        self.assertTrue(rec.signin(new.signin(rec.info(), CTX))['ok'])

    def test_a_slot_the_site_has_another_key_for_is_passed_over(self):
        self.load(3, 2)
        rec, h = Recognizer(CTX), self.holder()
        self.assertTrue(rec.signup(h.signup(rec.info(), CTX))['ok'])
        strange = pairs_of([HOT], 0, CTX)[0]
        for keys in (h.known[CTX]['keys'], rec.accounts[h._account_id(CTX)]['keys']):
            keys[0] = {'curve': strange[0].hex(), 'hash': strange[1].hex()}
        self.load(4, 3)
        new = DeviceHolder(self.dev, 0, h.kept[0])
        new.known = copy.deepcopy(h.known)
        body = new.grow(rec.info(), CTX)
        self.assertEqual([s['slot'] for s in body['sigs']], [2, 3])
        self.assertEqual(rec.move(body), {'ok': True})

    def test_what_one_approval_is_good_for(self):
        """The signatures of a move serve one account, of these seeds and this identity, at one site, and only to give it
        the keys of this device: whoever holds them can do nothing else, and an older one is dead once a later is in."""
        self.load(1, 1)
        recs, h = {c: Recognizer(c) for c in (CTX, OTHER)}, self.holder()
        for c, rec in recs.items():
            self.assertTrue(rec.signup(h.signup(rec.info(), c))['ok'])
        self.load(3, 2)
        first = h.grow(recs[CTX].info(), CTX)                # approved, not delivered
        self.assertFalse(recs[OTHER].move(dict(first, account=h._account_id(OTHER)))['ok'])
        other = DeviceHolder(self.dev, 0, self.dev.get_everyday_branches(0, 1), wallet=1)
        self.assertTrue(recs[CTX].signup(other.signup(recs[CTX].info(), CTX))['ok'])
        self.assertFalse(recs[CTX].move(dict(first, account=other._account_id(CTX)))['ok'])
        for name in ('generation', 'sequence', 'threshold'):
            self.assertFalse(recs[CTX].move(dict(first, **{name: first[name] + 1}))['ok'])
        for req in ('replace', 'swap', 'contact'):      # as another request
            self.assertFalse(getattr(recs[CTX], req)(dict(first, slot=1, address='x@y.example', curve=first['keys'][1]['curve'],
                                                          hash=first['keys'][1]['hash']))['ok'])
        second = h.grow(recs[CTX].info(), CTX)
        self.assertTrue(recs[CTX].move(second)['ok'])
        self.assertFalse(recs[CTX].move(first)['ok'])
        # asked with no old_slots, the device still signs with the keys it had: an account of slot 1 alone takes that
        # as its own yes.  The pages said that the account goes to this device's keys, and it can go nowhere else.
        was = K.key_set_of(h.known[OTHER])
        r = self.dev.move(OTHER, was, 1, 1)
        body = {'account': h._account_id(OTHER), 'keys': [{'curve': a.hex(), 'hash': b.hex()} for a, b in r.keys],
                'threshold': 2, 'everyday': r.everyday[:32].hex(), 'everyday_hash': r.everyday[32:].hex(), 'generation': 1, 'sequence': 1,
                'sigs': h._sigs(h._each((1,), r.signatures[:1])), 'new_sigs': h._sigs(h._each((1, 2), r.signatures))}
        body = h.prove(OTHER, self.dev.get_everyday_branches(1), body, was)
        self.assertEqual(recs[OTHER].move(body), {'ok': True})


class MadeOfAllSeeds(MoveBase):
    """What the device makes from all its seeds together, after some were added: a site's password is another one then"""

    def test_a_password_from_before(self):
        self.load(1, 1)
        one = self.dev.get_password_key(CTX, 2)
        self.load(3, 2)
        three = self.dev.get_password_key(CTX, 2)
        self.load(5, 3)
        five = self.dev.get_password_key(CTX, 2)
        self.assertEqual([one, three, five], [W.device_key(SEEDS[:n], 0, CTX, 2) for n in (1, 3, 5)])
        self.assertEqual(len({one, three, five}), 3)
        # ... and each can still be had, by how many seeds there were
        for n, key in ((1, one), (3, three), (5, five), (None, five)):
            self.assertEqual(self.dev.get_password_key(CTX, 2, seeds=n), key)
        self.assertEqual(self.dev.get_password_key(CTX, 2, 4, seeds=2), W.device_key(SEEDS[:2], 4, CTX, 2))

    def test_how_many_seeds(self):
        good = {'site': CTX, 'number': 0}
        for n in (1, 3):
            self.load(n, 1)
            for bad in (0, n + 1, 16, 257, 2**32 + 1, -1, '1', [1], b'\1', True):
                with self.subTest(n=n, bad=bad), self.assertRaises(DeviceError) as cm:
                    self.dev.call('authority_get_password', dict(good, seeds=bad))
                self.assertEqual((cm.exception.code, cm.exception.message), (BAD_PARAMETERS, 'Invalid seeds'))
        for bad in (0, 16, -1, '1'):
            with self.assertRaises(MessageError):
                self.dev.get_password_key(CTX, seeds=bad)

    def test_with_a_seed_replaced_after_others_were_added(self):
        spare = fixed_words(20)
        now = [K.bip39_seed(spare), *SEEDS[1:3]]
        self.dev.debug_set_mnemonic(spare, mnemonics=WORDS[1:3], threshold=2, old=[(1, WORDS[0])])
        for old, seeds in ((True, SEEDS), (False, now)):
            for n in (1, 2, 3):
                self.assertEqual(self.dev.get_password_key(CTX, 0, old=old, seeds=n), W.device_key(seeds[:n], 0, CTX))
        # the old seed is not among the first
        self.load(3, 2, old=[(3, spare)])
        with self.assertRaises(DeviceError) as cm:
            self.dev.get_password_key(CTX, old=True, seeds=2)
        self.assertEqual(cm.exception.message, 'Invalid old')

    def test_the_key_of_a_locked_file(self):
        file = 'program:allodial-suite', bytes(range(16)), 'Taxes 2026.pdf'
        self.load(3, 2)
        for n in (1, 2, 3):
            self.assertEqual(self.dev.get_lock_key(*file, seeds=n), locks.file_key(SEEDS[:n], 0, *file))
        self.assertEqual(self.dev.get_lock_key(*file), locks.file_key(SEEDS[:3], 0, *file))
        for bad in (0, 4, 257, 2**32 + 1, '1', True):
            with self.subTest(bad=bad), self.assertRaises(DeviceError) as cm:
                self.dev.call('authority_get_lock', dict(zip(('name', 'id', 'label'), file), seeds=bad))
            self.assertEqual((cm.exception.code, cm.exception.message), (BAD_PARAMETERS, 'Invalid seeds'))
        spare = fixed_words(20)
        self.dev.debug_set_mnemonic(spare, mnemonics=WORDS[1:3], threshold=2, old=[(1, WORDS[0])])
        now = [K.bip39_seed(spare), *SEEDS[1:3]]
        for n in (1, 3):
            self.assertEqual(self.dev.get_lock_key(*file, old=True, seeds=n), locks.file_key(SEEDS[:n], 0, *file))
            self.assertEqual(self.dev.get_lock_key(*file, seeds=n), locks.file_key(now[:n], 0, *file))

    def test_the_rest_goes_seed_by_seed(self):
        """Everyday branches, marks and watch-only keys of the seeds there were come first and are the same"""
        def seen(n):
            return (self.dev.get_everyday_branches(3, 1), self.dev.seed_marks()[0],
                    [self.dev.get_watchonly(1, s) for s in range(1, n + 1)], [self.dev.get_owner_keys(CTX, 1, s) for s in range(1, n + 1)])
        self.load(2, 2)
        before = seen(2)
        self.load(5, 3)
        after = seen(5)
        self.assertEqual(tuple(x[:2] for x in after), before)
        self.assertEqual({len(x) for x in after}, {5})
        # an everyday password from before is made of the first branches of that generation
        self.assertEqual(W.everyday_key(after[0][:2], CTX), W.everyday_key(before[0], CTX))
        self.assertNotEqual(W.everyday_key(after[0], CTX), W.everyday_key(before[0], CTX))


class CommandLine(MoveBase):
    def run_cli(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = cli.main(list(argv))
        return code, out.getvalue()

    def serve(self, context):
        rec = Recognizer(context)
        srv = make_server(rec, 0)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return rec, f'http://127.0.0.1:{srv.server_address[1]}'

    def test_move_then_grow(self):
        self.dev.close()        # the emulator serves one connection at a time
        type(self).dev = None
        self.addCleanup(self.reconnect)
        recs = {c: self.serve(c) for c in ('a.example', 'b.example', 'c.example')}
        with tempfile.TemporaryDirectory() as home:
            base = ['--home', home, '--store', 'files', '--unproved', '--device', os.environ.get('DEVICE', 'tcp:localhost:30121')]
            hot = ['--software-seed', fixed_words(40)]
            self.setter(1, 1)
            self.assertEqual(self.run_cli(*base, 'everyday', '0')[0], 0)
            code, out = self.run_cli(*base, *hot, '--url', recs['a.example'][1], 'signup', 'a.example')
            self.assertEqual(code, 0, out)
            code, out = self.run_cli(*base, *hot, '--url', recs['a.example'][1], 'move', 'a.example')
            self.assertEqual(code, 0, out)
            self.assertNotIn('a.example', self.run_cli(*base, *hot, 'recognizers')[1])
            for c in ('b.example', 'c.example'):
                self.assertEqual(self.run_cli(*base, '--url', recs[c][1], 'signup', c)[0], 0)
            self.assertIn('0 of 0', self.run_cli(*base, 'grow-all')[1])
            self.setter(3, 2)
            code, out = self.run_cli(*base, '--url', recs['b.example'][1], 'contact', 'b.example', 'x@y.example', '1')
            self.assertEqual(code, 1)
            self.assertIn('moved', out)
            code, out = self.run_cli(*base, '--url', recs['b.example'][1], 'grow', 'b.example')
            self.assertEqual(code, 0, out)
            for c, (rec, url) in recs.items():
                self.assertEqual(self.run_cli(*base, '--url', url, 'signin', c)[0], 0, c)
            code, out = self.run_cli(*base, 'grow-all')
            self.assertEqual(code, 0, out)
            self.assertIn('2 of 2', out)
            for c, (rec, url) in recs.items():
                self.assertEqual(self.run_cli(*base, '--url', url, 'signin', c)[0], 0, c)
                self.assertEqual([len(a['keys']) for a in rec.accounts.values()], [3])
            # a computer that kept nothing, and an account that is not moved yet
            self.setter(5, 3)
            fresh = ['--home', os.path.join(home, 'fresh'), *base[2:]]
            self.assertEqual(self.run_cli(*fresh, 'everyday', '0')[0], 0)
            code, out = self.run_cli(*fresh, '--url', recs['c.example'][1], 'find', 'c.example')
            self.assertEqual(code, 0, out)
            self.assertEqual(self.run_cli(*fresh, '--url', recs['c.example'][1], 'signin', 'c.example')[0], 0)
            code, out = self.run_cli(*fresh, 'grow-all')
            self.assertEqual(code, 0, out)
            self.assertEqual([len(a['keys']) for a in recs['c.example'][0].accounts.values()], [5])

    def setter(self, n, m):
        with connect() as dev:
            type(self).dev = dev
            self.load(n, m)

    def reconnect(self):
        type(self).dev = connect()


class Pages(unittest.TestCase):
    def test_the_longest_fit(self):
        every = tuple(range(1, 16))
        pages = screen.pages(screen.MOVE, wallet=2**31 - 1, generation=1023, sequence=2**20, context='w' * 64, slots=15,
                             threshold=15, signers=every, old=every)
        self.assertIn(('Signing', 'Seeds signing for\nthe old keys:\n1 2 3 4 5\n6 7 8 9 10\n11 12 13 14 15'), pages)


if __name__ == '__main__':
    unittest.main()
