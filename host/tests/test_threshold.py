"""m of n seeds (docs/PROTOCOL.md sections 2, 3, 5, 8): key sets, the everyday key from all seeds, the
threshold checks of the recognizer, swapping a seed, and whole stories with software seeds, for 1 of 1,
2 of 2, 2 of 3 and 3 of 5.  Also the CLI over HTTP and the three-seed browser flow's secret storage.

  python3 -m unittest tests.test_threshold
"""

import contextlib
import copy
import hashlib
import io
import itertools
import json
import os
import tempfile
import threading
import unittest

from authority import cli, hashsig, web
from authority import keys as K
from authority import protocol as P
from authority.holder import HolderError, SoftwareHolder, NotSure
from authority.recognizer import Recognizer
from authority.secp import N, xonly_pubkey
from authority.server import Client, make_server
from inbox import server as inbox_server

CTX = 'shop.example'
CASES = [(1, 1), (2, 2), (3, 2), (5, 3)]       # (n seeds, m that sign)
MNEMONICS = ['abandon ' * 11 + 'about',
             'legal winner thank year wave sausage worth useful legal winner thank yellow',
             'letter advice cage absurd amount doctor acoustic avoid letter advice cage above']


class Clock:
    def __call__(self):
        return 1000.0


def new_seed():
    return K.bip39_seed(K.new_mnemonic())


def flip(hexstr):
    return ('0' if hexstr[0] != '0' else '1') + hexstr[1:]


class Vectors(unittest.TestCase):
    """Known answers, generated once and checked in."""

    def test_key_set(self):
        want = {(1, 1): '1710129b6932112fd4f5d58b4e83897b3b83f621c0e6abd1f3d8581d396aaf2b',
                (2, 2): '22e301ab24aee2d21d0132e5db4cbdd5bb231c88784a24c6b17b3717959293a3',
                (3, 2): '587009e26f2710ddaa7686b6f4efa71a25dee70c07cbf4c483bcd554e0aa6c04',
                (5, 3): '6841db73f7ca5746332ead9d540b0633650d628e266c5c08e2578bdf46809e71',
                (15, 8): '38d1177ec2bc3925b5a4fc191fd844847c86597edfaad1449183ca9cc5dbb89d'}
        for (n, m), hexv in want.items():
            pairs = [(bytes([0x10 + i]) * 32, bytes([0x20 + i]) * 32) for i in range(n)]
            self.assertEqual(K.key_set(pairs, m).hex(), hexv, (n, m))
            # the definition, spelled out: TH(tag, m || n || curve_1 || hash_1 || ...)
            data = bytes([m, n]) + b''.join(c + h for c, h in pairs)
            t = hashlib.sha256(b'authority/v0/keyset').digest()
            self.assertEqual(hashlib.sha256(t + t + data).hexdigest(), hexv)

    def test_key_set_commits_to_threshold_order_and_every_key(self):
        pairs = [(bytes([0x10 + i]) * 32, bytes([0x20 + i]) * 32) for i in range(3)]
        base = K.key_set(pairs, 2)
        self.assertNotEqual(base, K.key_set(pairs, 3))
        self.assertNotEqual(base, K.key_set(pairs, 1))
        self.assertNotEqual(base, K.key_set(pairs[::-1], 2))
        self.assertNotEqual(base, K.key_set(pairs[:2], 2))
        for i, j in itertools.product(range(3), range(2)):
            p = [list(x) for x in pairs]
            p[i][j] = b'\x99' * 32
            self.assertNotEqual(base, K.key_set(p, 2))

    def test_key_set_refuses(self):
        pair = (bytes(32), bytes(32))
        for pairs, m in (([], 1), ([pair] * 16, 1), ([pair], 0), ([pair], 2), ([pair] * 3, 4), ([pair], True),
                         ([pair], '1'), ([(bytes(31), bytes(32))], 1), ([(bytes(32), bytes(33))], 1)):
            with self.assertRaises(ValueError, msg=(len(pairs), m)):
                K.key_set(pairs, m)
        K.key_set([pair] * 15, 15)

    def test_everyday_combine(self):
        want = {2: '9bd41374af733fb10e83047a3d0a3aebe7209b242565166179e54f9be30d49be',
                3: 'dbeefad777238e9089987fee9949c103d0507e59cb25bf32b839662d2c0703af',
                5: '46c6a184deda585d6a2db9b71de9e677f6527b799a20b44d7bd4d5a5d9ed7976',
                15: '3ef84ba2e317d84f67ea927d273ae1d4cbfdbaee38d48089b481724554f78103'}
        for n, hexv in want.items():
            ks = [bytes([i + 1]) * 32 for i in range(n)]
            self.assertEqual(K.everyday_combine(ks).hex(), hexv, n)
            t = hashlib.sha256(b'authority/v0/everyday-multi').digest()
            h = hashlib.sha256(t + t + b''.join(ks)).digest()
            self.assertEqual((int.from_bytes(h, 'big') % N).to_bytes(32, 'big').hex(), hexv)
        k = bytes([7]) * 32
        self.assertEqual(K.everyday_combine([k]), k)            # one seed: k1, unchanged

    def test_everyday_combine_depends_on_every_seed_and_order(self):
        ks = [bytes([i + 1]) * 32 for i in range(3)]
        base = K.everyday_combine(ks)
        for i in range(3):
            other = list(ks)
            other[i] = b'\x77' * 32
            self.assertNotEqual(K.everyday_combine(other), base)
        self.assertNotEqual(K.everyday_combine(ks[::-1]), base)
        for bad in ([], [bytes(31)], [bytes(32)] * 16):
            with self.assertRaises(ValueError):
                K.everyday_combine(bad)

    def test_three_seeds_end_to_end(self):
        """Keys derived from three fixed mnemonics: the keys, the key set and the combined everyday key."""
        seeds = [K.bip39_seed(m) for m in MNEMONICS]
        curves = ['9010efa4bd4b895a833584a85f022daccf3ebb98db627ab4100aa78a5fabeff9',
                  'b3fe4f8768052287c9e12ba639c552ceca08189d87759e2ae0d8adebdd0e3e9e',
                  '00c65570fee3edbd84b8edbc3486c027722a33c2699831a0978e0ac3820d2c4f']
        hashes = ['63b9541e78083324d5a4c34ef275347ae0f322ed278dfb94b2310966309d533d',
                  'e3dd804183641d5d4eb81b5299fa873805dd5327da0417d4a6c36dc8e634f79d',
                  'b494034ccebfaa4d56e20f0a9cc4ac8a10858dfa49e773c93d272cbadc2bf245']
        pairs = [(K.owner_pubkey(s, 0, CTX), K.owner_hash_key(s, 0, CTX).public) for s in seeds]
        self.assertEqual([c.hex() for c, _ in pairs], curves)
        self.assertEqual([h.hex() for _, h in pairs], hashes)
        self.assertEqual(K.key_set(pairs, 2).hex(), 'c77dadc82bb1e9b87987a517339429e020f3d029d22358499486c459138d6d4b')
        self.assertEqual(K.everyday_pubkey_from_seeds(seeds, 0, 0, CTX).hex(),
                         '3d90b3931cece3499b9fb6606c58ca2b99d8b6d9eb9ca941a908e3abc21b1459')
        self.assertEqual(K.everyday_pubkey_from_seeds(seeds, 0, 1, CTX).hex(),
                         '644e4170d0fa732c489bbad81941829d6eb2d8876b0a2a6e93c0bfa01e16d6ce')
        # one seed: the everyday key is that seed's, as before
        self.assertEqual(K.everyday_pubkey_from_seeds(seeds[:1], 0, 0, CTX), K.everyday_pubkey(seeds[0], 0, 0, CTX))
        self.assertEqual(K.everyday_pubkey(seeds[0], 0, 0, CTX).hex(),
                         'f8f9d2b977a513ac2a034b934bd96dab2ea806bc3552376ba38503d002a00fcd')
        # the holder's key is the combination of the three branches
        h = SoftwareHolder(seeds)
        self.assertEqual(xonly_pubkey(h._everyday_seckey(CTX)), K.everyday_pubkey_from_seeds(seeds, 0, 0, CTX))

    def test_swap_statement(self):
        c, h = bytes([0x11]) * 32, bytes([0x21]) * 32
        self.assertEqual(P.swap_statement(2, c, h, 7), f'swap slot 2 curve {c.hex()} hash {h.hex()} sequence 7')
        for args in ((0, c, h, 1), (16, c, h, 1), (1, c[:31], h, 1), (1, c, h + b'0', 1), (1, c, h, -1),
                     (True, c, h, 1), ('1', c, h, 1)):
            with self.assertRaises(P.ProtocolError):
                P.swap_statement(*args)
        for m in ('swap', 'swap slot 1', 'swap x'):
            self.assertTrue(P.statement_start(m), m)
        for m in ('swapped', 'Swap slot 1', 'swaps'):
            self.assertFalse(P.statement_start(m), m)
        self.assertIn('swap', P.REQUESTS)

    def test_default_threshold(self):
        self.assertEqual([P.default_threshold(n) for n in (1, 2, 3, 4, 5)], [1, 2, 2, 3, 3])


class Base(unittest.TestCase):
    def make(self, n, m, seeds=None):
        self.rec = Recognizer(CTX, now=Clock())
        self.h = SoftwareHolder(seeds or [new_seed() for _ in range(n)], threshold=m)
        self.n, self.m = n, m
        self.assertEqual(self.rec.signup(self.h.signup(self.rec.info(), CTX)),
                         {'ok': True, 'account': self.h._account_id(CTX)})
        self.account = self.h._account_id(CTX)
        return self.rec, self.h

    def info(self):
        return self.rec.info()

    def acct(self):
        return self.rec.accounts[self.account]

    def refused(self, r, reason=None):
        self.assertFalse(r['ok'], r)
        if reason:
            self.assertIn(reason, r['error'])

    def contact_body(self, slots, sequence, address='a@example.org', h=None):
        """A contact body signed by exactly these slots (1-based), whatever the holder would pick."""
        h = h or self.h
        sigs = h._sigs(h._owner_sign(CTX, slots, P.contact_statement(address, sequence)))
        return {'account': self.account, 'address': address, 'sequence': sequence, 'sigs': sigs}

    def swap_body(self, slot, slots, sequence, h=None, keys=None):
        h = h or self.h
        curve, hash_pk = keys or h._slot_keys(CTX, slot)
        sigs = h._sigs(h._owner_sign(CTX, slots, P.swap_statement(slot, curve, hash_pk, sequence)))
        return {'account': self.account, 'slot': slot, 'curve': curve.hex(), 'hash': hash_pk.hex(),
                'sequence': sequence, 'sigs': sigs}


class Threshold(Base):
    def test_signup_records_threshold_and_keys(self):
        for n, m in CASES:
            with self.subTest(n=n, m=m):
                rec, h = self.make(n, m)
                a = self.acct()
                self.assertEqual((len(a['keys']), a['threshold'], a['swap_sequence']), (n, m, 0))
                self.assertEqual(self.account, K.key_set([(bytes.fromhex(k['curve']), bytes.fromhex(k['hash']))
                                                           for k in a['keys']], m).hex())
                self.assertEqual(len(a['signup']['sigs']), m)
                self.assertEqual(a['everyday'], xonly_pubkey(h._everyday_seckey(CTX)).hex())
                self.assertTrue(rec.signin(h.signin(rec.info(), CTX))['ok'])

    def test_every_set_of_m_slots_signs(self):
        for n, m in CASES:
            with self.subTest(n=n, m=m):
                self.make(n, m)
                for seq, slots in enumerate(itertools.combinations(range(1, n + 1), m), 1):
                    self.assertTrue(self.rec.contact(self.contact_body(list(slots), seq))['ok'], slots)
                self.assertEqual(self.acct()['sequence'], len(list(itertools.combinations(range(n), m))))

    def test_a_signature_on_the_curve_alone_is_worth_nothing(self):
        """The device can stop after it has sent those of every signer, if a hash-based one comes out wrong the second time."""
        def without(body, field='sigs'):
            for left in range(len(body[field])):        # all of them, or only the last ones
                for none in (None, '', '00' * hashsig.SIG_LEN, 'gone'):
                    sigs = [dict(s, hash_sig=none) if i >= left else s for i, s in enumerate(body[field])]
                    if none == 'gone':
                        sigs = [{k: v for k, v in s.items() if v != 'gone'} for s in sigs]
                    yield dict(body, **{field: sigs})
        for n, m in CASES:
            with self.subTest(n=n, m=m):
                rec, h = self.make(n, m)
                before = copy.deepcopy(rec.accounts)
                asked = [(rec.contact, h.set_contact(self.info(), CTX, 'me@example.org', 1)),
                         (rec.chain, h.register_chain(self.info(), CTX, 1, 3)), (rec.replace, h.replace(self.info(), CTX, 1))]
                for ask, good in asked:
                    for body in without(good):
                        self.refused(ask(body), 'signature')
                        rec.answered.clear()        # so that each is refused for its own fault
                self.assertEqual(rec.accounts, before)
                fresh = SoftwareHolder([new_seed() for _ in range(n)], threshold=m)
                for body in without(fresh.signup(self.info(), CTX)):
                    self.refused(rec.signup(body), 'signature')
                    rec.answered.clear()
                self.assertEqual(rec.accounts, before)

    def test_refusals(self):
        for n, m in CASES:
            with self.subTest(n=n, m=m):
                self.make(n, m)
                allsigs = self.contact_body(list(range(1, n + 1)), 1)['sigs']
                body = lambda sigs: dict(self.contact_body([1], 1), sigs=sigs)       # noqa: E731
                self.refused(self.rec.contact(body(allsigs[:m - 1])), 'needs signatures')       # one short (none if m = 1)
                if n > m:
                    self.refused(self.rec.contact(body(allsigs[:m + 1])), 'needs signatures')   # one over
                self.refused(self.rec.contact(body(allsigs[:m] + allsigs[:1])), 'needs signatures')
                if m > 1:
                    self.refused(self.rec.contact(body([allsigs[0]] * m)), 'duplicate slot')    # one slot, m times
                    # right count, one slot repeated in place of another
                    self.refused(self.rec.contact(body(allsigs[:m - 1] + [allsigs[0]])), 'duplicate slot')
                for bad in (0, n + 1, 16, -1):
                    self.refused(self.rec.contact(body([dict(allsigs[0], slot=bad)] + allsigs[1:m])), 'slot')
                # a slot's signatures under another slot's number
                if n > m:
                    s = [dict(allsigs[0], slot=m + 1)] + allsigs[1:m]
                    self.refused(self.rec.contact(body(s)), 'bad owner signature')
                # both halves are needed from every slot
                for field in ('sig', 'hash_sig'):
                    s = [dict(allsigs[0], **{field: flip(allsigs[0][field])})] + allsigs[1:m]
                    self.refused(self.rec.contact(body(s)), 'bad owner signature')
                # m valid signatures but one from a slot that signed another statement
                other = self.contact_body(list(range(1, n + 1)), 1, 'other@example.org')['sigs']
                self.refused(self.rec.contact(body(allsigs[:m - 1] + [other[m - 1]] if m > 1 else other[:1])),
                             'bad owner signature')
                self.assertIsNone(self.acct()['contact'])
                self.assertEqual(self.acct()['sequence'], 0)
                self.assertTrue(self.rec.contact(body(allsigs[:m]))['ok'])

    def test_one_slot_of_two_of_three_is_not_enough(self):
        self.make(3, 2)
        for s in (1, 2, 3):
            self.refused(self.rec.contact(self.contact_body([s], 1)), 'needs signatures')
            self.refused(self.rec.contact(self.contact_body([s, s], 1)), 'duplicate slot')

    def test_replace_and_chain_need_m_slots_too(self):
        for n, m in CASES:
            with self.subTest(n=n, m=m):
                rec, h = self.make(n, m)
                body = h.replace(self.info(), CTX, 1)
                self.assertEqual(len(body['sigs']), m)
                if m > 1:
                    self.refused(rec.replace(dict(body, sigs=body['sigs'][:1])), 'needs signatures')
                    self.refused(rec.replace(dict(body, sigs=[body['sigs'][0]] * m)), 'duplicate slot')
                self.assertTrue(rec.replace(body)['ok'])
                cbody = h.register_chain(self.info(), CTX, 1, 3)
                self.assertEqual(len(cbody['sigs']), m)
                if m > 1:
                    self.refused(rec.chain(dict(cbody, sigs=cbody['sigs'][:1])), 'needs signatures')
                self.assertTrue(rec.chain(cbody)['ok'])
                self.assertTrue(rec.signin_chain(h.signin_chain(self.info(), CTX))['ok'])

    def test_signup_refusals(self):
        rec = Recognizer(CTX, now=Clock())
        h = SoftwareHolder([new_seed(), new_seed(), new_seed()], threshold=2)
        entry = h.signup(rec.info(), CTX)['keys'][0]
        for name, fields, drop in (
                ('m = 0', {'threshold': 0}, None), ('m > n', {'threshold': 4}, None),
                ('m = true', {'threshold': True}, None), ('m = text', {'threshold': '2'}, None),
                ('no threshold', {}, 'threshold'), ('n = 0', {'keys': []}, None),
                ('n = 16', {'keys': [entry] * 16}, None), ('keys not a list', {'keys': 5}, None),
                ('key not a dict', {'keys': [None, entry, entry]}, None),
                ('another m', {'threshold': 3}, None),
                ('m - 1 sigs', None, 1), ('m + 1 sigs', None, 3),
                ('duplicate slot', None, 'dup'), ('unknown slot', None, 'unknown')):
            body = h.signup(rec.info(), CTX)
            if drop == 'threshold':
                del body['threshold']
            elif fields is None:
                sigs = body['sigs']
                body['sigs'] = (sigs[:1] if drop == 1 else sigs + sigs[:1] if drop == 3
                                else [sigs[0]] * 2 if drop == 'dup' else [dict(sigs[0], slot=4), sigs[1]])
            else:
                body.update(fields)
            with self.subTest(name):
                self.refused(rec.signup(body))
        self.assertEqual(rec.accounts, {})
        self.assertTrue(rec.signup(h.signup(rec.info(), CTX))['ok'])
        # the same seed in two slots is one seed: refused even when validly signed
        s = new_seed()
        for seeds in ([s, s, new_seed()], [s, new_seed(), s]):
            dup = SoftwareHolder(seeds, threshold=2)
            self.refused(rec.signup(dup.signup(rec.info(), CTX)), 'different keys')
        # a fifteen-seed account is fine, sixteen is not
        h15 = SoftwareHolder([new_seed() for _ in range(15)], threshold=8)
        body = h15.signup(rec.info(), CTX)
        self.assertEqual(len(body['sigs']), 8)
        self.assertTrue(rec.signup(body)['ok'])
        body = h15.signup(rec.info(), CTX)
        body['keys'] = body['keys'] + body['keys'][:1]
        self.refused(rec.signup(body), '15 key pairs')

    def test_signup_threshold_is_part_of_the_account(self):
        """The same keys as 2 of 3 and as 3 of 3 are two accounts, and signatures do not carry over."""
        rec = Recognizer(CTX, now=Clock())
        seeds = [new_seed() for _ in range(3)]
        h2, h3 = SoftwareHolder(seeds, threshold=2), SoftwareHolder(seeds, threshold=3)
        self.assertNotEqual(h2._account_id(CTX), h3._account_id(CTX))
        self.refused(rec.signup(dict(h2.signup(rec.info(), CTX), threshold=3)))
        self.refused(rec.signup(dict(h3.signup(rec.info(), CTX), threshold=2)))
        self.assertEqual(rec.accounts, {})
        self.assertTrue(rec.signup(h2.signup(rec.info(), CTX))['ok'])
        # and no two accounts at one site share an everyday key, which the same seeds would make for both
        self.refused(rec.signup(h3.signup(rec.info(), CTX)), 'has that everyday key')
        rec = Recognizer(CTX, now=Clock())
        self.assertTrue(rec.signup(h3.signup(rec.info(), CTX))['ok'])

    def test_swap_signers(self):
        """A swap is signed by any m current slots, the replaced one included; swap works for any n, even 1."""
        for n, m in CASES:
            for include_replaced in (True, False):
                if not include_replaced and n == m:
                    continue
                with self.subTest(n=n, m=m, include_replaced=include_replaced):
                    rec, h = self.make(n, m)
                    h.set_seed(1, new_seed(), keep_old=True)
                    others = list(range(2, n + 1))
                    slots = ([1] + others[:m - 1]) if include_replaced else others[:m]
                    self.assertEqual(len(slots), m)
                    body = self.swap_body(1, slots, 1)
                    self.assertEqual(rec.swap(body), {'ok': True})
                    a = self.acct()
                    self.assertEqual(a['swap_sequence'], 1)
                    self.assertEqual(a['keys'][0], {'curve': body['curve'], 'hash': body['hash']})
                    self.assertEqual(self.rec.accounts.keys(), {self.account})      # the account keeps its name

    def test_a_retired_seed_signs_every_owner_action_until_the_swap(self):
        """The replaced seed (kept for the purpose) signs for its slot at a recognizer that has not had the swap:
        the same for every owner action, and the swap itself prefers the seeds that are not retired."""
        for n, m in CASES:
            with self.subTest(n=n, m=m):
                rec, h = self.make(n, m)
                h.set_seed(1, new_seed(), keep_old=True)
                self.assertEqual(h._signers(CTX), list(range(1, m + 1)))      # slot 1 still counts
                self.assertTrue(rec.contact(h.set_contact(rec.info(), CTX, 'a@example.org', 1))['ok'])
                self.assertTrue(rec.chain(h.register_chain(rec.info(), CTX, 1, 5))['ok'])
                self.assertTrue(rec.replace(h.replace(rec.info(), CTX, 1))['ok'])
                body = h.swap(rec.info(), CTX, 1)
                signers = [x['slot'] for x in body['sigs']]
                self.assertEqual(signers, list(range(2, m + 2)) if n > m else list(range(1, m + 1)))
                self.assertTrue(rec.swap(body)['ok'])
                h.swap_applied(CTX, body)
                # the swap is in: the current seed signs, and the retired one is no longer used
                self.assertTrue(rec.contact(h.set_contact(rec.info(), CTX, 'b@example.org', 2))['ok'])
                self.assertIsNot(h._seed_to_sign(CTX, 1), h.retired[1])

    # -- find the account (PROTOCOL.md section 5) -------------------------------------------------------------------

    def find_reply(self, key, rec=None):
        return (rec or self.rec).find({'curve': key.hex()})

    def test_find_returns_the_public_record_and_nothing_more(self):
        for n, m in CASES:
            with self.subTest(n=n, m=m):
                rec, h = self.make(n, m)
                self.assertTrue(rec.contact(h.set_contact(rec.info(), CTX, 'me@example.org', 1))['ok'])
                self.assertTrue(rec.chain(h.register_chain(rec.info(), CTX, 4, 9))['ok'])
                r = self.find_reply(h._slot_keys(CTX, n)[0])
                self.assertTrue(r['ok'])
                (found,) = r['accounts']
                a = self.acct()
                self.assertEqual(found, {'account': self.account, 'threshold': m, 'keys': a['keys'], 'generation': 0,
                                         'everyday': a['everyday'], 'sequence': 1, 'swap_sequence': 0,
                                         'chain': {'generation': 0, 'series': 4, 'position': 9}})
                text = json.dumps(r)
                self.assertNotIn('me@example.org', text)
                self.assertNotIn('sig', text.replace('swap_sequence', ''))
                self.assertNotIn('contact', text)
                # nothing for a key no account holds, whatever its shape
                self.assertEqual(self.find_reply(bytes(32)), {'ok': True, 'accounts': []})
                self.assertEqual(self.find_reply(os.urandom(32)), {'ok': True, 'accounts': []})

    def test_find_without_a_chain(self):
        rec, h = self.make(1, 1)
        (found,) = self.find_reply(h._slot_keys(CTX, 1)[0])['accounts']
        self.assertIsNone(found['chain'])

    def test_find_is_refused_for_a_malformed_body_and_changes_nothing(self):
        rec, h = self.make(2, 2)
        before = copy.deepcopy(rec.accounts)
        for body in (None, [], 'x', 7, {}, {'curve': None}, {'curve': 5}, {'curve': 'zz' * 32}, {'curve': '00' * 31},
                     {'curve': '00' * 33}, {'curve': {}}, {'curve': [h._slot_keys(CTX, 1)[0].hex()]}):
            self.assertFalse(rec.find(body)['ok'], body)
            self.assertFalse(rec.handle('find', body)['ok'])
        self.assertEqual(rec.accounts, before)

    def test_find_after_a_swap_asks_with_the_new_key(self):
        rec, h = self.make(3, 2)
        old = h._slot_keys(CTX, 1)[0]
        h.set_seed(1, new_seed(), keep_old=True)
        body = h.swap(rec.info(), CTX, 1)
        self.assertTrue(rec.swap(body)['ok'])
        self.assertEqual(self.find_reply(old)['accounts'], [])           # the old key is no one's now
        (found,) = self.find_reply(h._slot_keys(CTX, 1)[0])['accounts']
        self.assertEqual(found['account'], self.account)                 # the account kept its first name
        self.assertEqual(found['swap_sequence'], 1)

    def lost_computer(self, h):
        """A holder with the same seeds and no record of the account"""
        return SoftwareHolder(h.seeds, threshold=h.threshold)

    def find_adopt(self, h, rec=None, account=None):
        rec = rec or self.rec
        accounts = []
        for old in (False, True):
            for key in h.find_keys(CTX, old):
                accounts += [c for c in rec.find({'curve': key.hex()})['accounts'] if c not in accounts]
        return h.adopt(rec.info(), CTX, accounts, account)

    def test_adopt_takes_the_account_a_new_computer_can_derive(self):
        for n, m in CASES:
            with self.subTest(n=n, m=m):
                rec, h = self.make(n, m)
                self.assertTrue(rec.contact(h.set_contact(rec.info(), CTX, 'me@example.org', 1))['ok'])
                self.assertTrue(rec.chain(h.register_chain(rec.info(), CTX, 4, 9))['ok'])
                self.assertTrue(rec.signin_chain(h.signin_chain(rec.info(), CTX))['ok'])
                new = self.lost_computer(h)
                got = self.find_adopt(new)
                self.assertEqual(got, h.known[CTX])
                self.assertEqual(new.chains[CTX], {'series': 4, 'generation': 0, 'position': 8})
                # and it works: owner actions at the recognizer, and the chain goes on
                self.assertTrue(rec.contact(new.set_contact(rec.info(), CTX, 'b@example.org', 2))['ok'])
                self.assertTrue(rec.signin(new.signin(rec.info(), CTX))['ok'])
                self.assertTrue(rec.signin_chain(new.signin_chain(rec.info(), CTX))['ok'])

    def test_adopt_with_a_replaced_seed_from_its_old_seed(self):
        """The recognizer has not had the swap: the new computer holds the new seed and keeps the old one"""
        for n, m in CASES:
            with self.subTest(n=n, m=m):
                rec, h = self.make(n, m)
                slot = n
                fresh = new_seed()
                seeds = list(h.seeds)
                seeds[slot - 1] = fresh
                new = SoftwareHolder(seeds, threshold=m)
                new.retired[slot] = h.seeds[slot - 1]
                got = self.find_adopt(new)
                self.assertEqual(got['account'], self.account)
                self.assertTrue(rec.contact(new.set_contact(rec.info(), CTX, 'a@example.org', 1))['ok'])

    def test_adopt_refuses_an_account_with_a_slot_it_cannot_derive(self):
        rec, h = self.make(2, 2)
        other = SoftwareHolder([h.seeds[0], new_seed()], threshold=2)     # slot 2 is someone else's
        with self.assertRaises(HolderError) as cm:
            self.find_adopt(other)
        self.assertIn(self.account, str(cm.exception))
        self.assertIn('some slot is not yours', str(cm.exception))
        self.assertNotIn(CTX, other.known)
        # the person picks it by its id: taken, though not every slot is theirs
        got = self.find_adopt(other, account=self.account)
        self.assertEqual(got['account'], self.account)

    def test_adopt_refuses_someone_elses_account_that_names_the_holders_key(self):
        """An account of another person naming this holder's public key in one slot is not adopted, even when it is
        the only one found; the holder's own account is, when there is one."""
        rec, mine = self.make(2, 2)
        # the stranger's account: slot 1 is the holder's key pair (public, so anyone can name it), slot 2 theirs
        theirs = SoftwareHolder([new_seed(), new_seed()], threshold=2)
        stranger = {'keys': [{'curve': mine._slot_keys(CTX, 1)[0].hex(), 'hash': mine._slot_keys(CTX, 1)[1].hex()},
                             {'curve': theirs._slot_keys(CTX, 2)[0].hex(), 'hash': theirs._slot_keys(CTX, 2)[1].hex()}],
                    'threshold': 2, 'swap_sequence': 0, 'everyday': '00' * 32, 'generation': 0, 'contact': None,
                    'sequence': 0, 'chain': None, 'signup': None}
        rec.accounts.pop(self.account)
        rec.accounts['ab' * 32] = stranger
        new = self.lost_computer(mine)
        with self.assertRaises(HolderError) as cm:
            self.find_adopt(new, rec=rec)
        self.assertIn('ab' * 32, str(cm.exception))
        self.assertIn('some slot is not yours', str(cm.exception))
        self.assertNotIn(CTX, new.known)
        # both exist: only the holder's own is taken, by itself
        rec2, mine2 = self.make(2, 2, seeds=mine.seeds)
        rec2.accounts['ab' * 32] = stranger
        new2 = self.lost_computer(mine)
        self.assertEqual(self.find_adopt(new2, rec=rec2)['account'], self.account)

    def test_adopt_needs_the_same_number_of_seeds_and_threshold(self):
        rec, h = self.make(3, 2)
        for seeds, m in ((h.seeds[:2], 2), (h.seeds, 3), (h.seeds[:1], 1), ([new_seed()] + h.seeds, 2)):
            with self.subTest(n=len(seeds), m=m):
                other = SoftwareHolder(seeds, threshold=m)
                with self.assertRaises(HolderError):
                    self.find_adopt(other)
                with self.assertRaises(HolderError):     # nor by its id
                    self.find_adopt(other, account=self.account)

    def test_adopt_with_two_matching_accounts_asks_the_person(self):
        rec, h = self.make(1, 1)
        # two accounts that both have all of this holder's keys, as after a swap to a seed that has an account there already
        # (the everyday key would be another one there): the person has to choose
        rec.accounts['cd' * 32] = copy.deepcopy(self.acct())
        new = self.lost_computer(h)
        with self.assertRaises(HolderError) as cm:
            self.find_adopt(new)
        self.assertIn(self.account, str(cm.exception))
        self.assertIn('cd' * 32, str(cm.exception))
        self.assertEqual(self.find_adopt(new, account='cd' * 32)['account'], 'cd' * 32)

    def swapped_in(self, rec, thief, victim, slots, everyday=0):
        """A stranger signs up and then swaps the keys of somebody else into these slots, which those don't sign"""
        thief.generation = everyday
        account = rec.signup(thief.signup(rec.info(), CTX))['account']
        for n, slot in enumerate(slots, 1):
            curve, hash_pk = victim._slot_keys(CTX, slot)
            signers = [i for i in range(thief.slot_count, 0, -1) if i not in slots[:n - 1]][:thief.threshold]
            r = rec.swap({'account': account, 'slot': slot, 'curve': curve.hex(), 'hash': hash_pk.hex(), 'sequence': n,
                          'sigs': thief._sigs(thief._owner_sign(CTX, signers, P.swap_statement(slot, curve, hash_pk, n)))})
            if not r['ok']:
                return account, n - 1
        return account, len(slots)

    def test_adopt_leaves_out_an_account_that_a_stranger_swapped_the_keys_into(self):
        for n, m in CASES:
            with self.subTest(n=n, m=m):
                rec, h = self.make(n, m)
                theirs, got = self.swapped_in(rec, SoftwareHolder([new_seed() for _ in range(n)], threshold=m), h,
                                              list(range(1, n + 1)))
                self.assertEqual(got, n - m + 1)        # with a threshold above 1, a slot stays theirs
                new = self.lost_computer(h)
                self.assertEqual(self.find_adopt(new)['account'], self.account)
                self.assertTrue(new.sure)
                self.assertEqual(new.left_out, 1)
                self.assertTrue(rec.signin(new.signin(rec.info(), CTX))['ok'])
                # and when it is the only one, it is not taken either
                del rec.accounts[self.account]
                new = self.lost_computer(h)
                with self.assertRaises(HolderError) as cm:
                    self.find_adopt(new)
                self.assertIn('no account here is certainly yours', str(cm.exception))
                self.assertIn(theirs, str(cm.exception))
                self.assertNotIn(CTX, new.known)

    def test_adopt_leaves_out_a_strangers_account_with_fewer_seeds(self):
        """It looks like one from before the other seeds were added."""
        rec, h = self.make(3, 2)
        self.swapped_in(rec, SoftwareHolder(new_seed()), h, [1])
        self.assertEqual(self.find_adopt(self.lost_computer(h))['account'], self.account)

    def test_adopt_leaves_out_a_sign_up_that_names_a_key_beside_the_strangers(self):
        rec, h = self.make(2, 1)
        thief = SoftwareHolder([new_seed(), new_seed()], threshold=1)
        own = thief._slot_keys
        thief._slot_keys = lambda context, slot: own(context, 1) if slot == 1 else h._slot_keys(context, 2)
        self.assertTrue(rec.signup(thief.signup(rec.info(), CTX))['ok'])        # one signature is enough, so nobody else is asked
        self.assertEqual(len(rec.find({'curve': h._slot_keys(CTX, 2)[0].hex()})['accounts']), 2)
        new = self.lost_computer(h)
        self.assertEqual(self.find_adopt(new)['account'], self.account)
        self.assertEqual(new.left_out, 1)

    def test_nobody_can_sign_up_with_the_keys_of_somebody_else_alone(self):
        """The name of an account is made of its key pairs and its threshold, and as many of those keys have to sign.  So
        an account whose name fits the keys it holds was made with them."""
        rec, thief = Recognizer(CTX, now=Clock()), SoftwareHolder(new_seed())
        h = SoftwareHolder([new_seed() for _ in range(3)], threshold=2)
        pairs = h._all_keys(CTX)
        keys = [{'curve': c.hex(), 'hash': k.hex()} for c, k in pairs]
        everyday = xonly_pubkey(thief._everyday_seckey(CTX))
        for threshold, slots in ((2, []), (2, [1]), (2, [1, 1]), (2, [1, 2]), (1, [1]), (3, [1, 2, 3]), (1, []), (0, [])):
            with self.subTest(threshold=threshold, slots=slots):
                challenge = bytes.fromhex(rec.info()['challenge'])
                st = P.signup_statement(K.key_set(pairs, threshold), everyday, 0, challenge) if threshold else 'none'
                sigs = [dict(s, slot=n) for n in slots for s in thief._sigs(thief._owner_sign(CTX, [1], st))]
                if len(slots) == 2 and slots[0] != slots[1]:       # one of them is even real
                    sigs[0] = h._sigs(h._owner_sign(CTX, [1], st))[0]
                body = {'keys': keys, 'threshold': threshold, 'everyday': everyday.hex(), 'generation': 0,
                        'challenge': challenge.hex(), 'sigs': sigs}
                if threshold:
                    body = thief.prove(CTX, thief._everyday_branches(), body)
                self.refused(rec.signup(body))
        self.assertEqual(rec.accounts, {})
        # and one that a recognizer shows with another threshold than its name has isn't taken by its name
        rec, h = self.make(3, 2)
        found = rec.find({'curve': h._slot_keys(CTX, 1)[0].hex()})['accounts'][0]
        for change in ({'threshold': 1}, {'threshold': 3}, {'keys': found['keys'][::-1]}):
            with self.assertRaises(HolderError):
                self.lost_computer(h).adopt(rec.info(), CTX, [dict(found, everyday='11' * 32, **change)])

    def test_adopt_takes_an_account_after_a_swap_by_its_everyday_key(self):
        for n, m in CASES:
            with self.subTest(n=n, m=m):
                rec, h = self.make(n, m)
                h.set_seed(n, new_seed(), keep_old=True)
                body = h.swap(rec.info(), CTX, n)
                self.assertTrue(rec.swap(body)['ok'])
                h.swap_applied(CTX, body)
                self.assertNotEqual(K.key_set_of(self.acct()).hex(), self.account)
                self.swapped_in(rec, SoftwareHolder([new_seed() for _ in range(n)], threshold=m), h, list(range(1, n + 1)), 5)
                # its everyday key is still that of the seeds before: nothing tells it from a stranger's, so the person does
                new = self.lost_computer(h)
                with self.assertRaises(NotSure) as cm:
                    self.find_adopt(new)
                self.assertIn(self.account, cm.exception.whole)
                self.assertIn('replaced a seed', str(cm.exception))
                self.assertEqual(self.find_adopt(new, account=self.account)['account'], self.account)
                self.assertFalse(new.sure)
                self.assertTrue(rec.replace(new.replace(rec.info(), CTX, 1))['ok'])      # nobody is locked out
                self.assertTrue(rec.signin(new.signin(rec.info(), CTX))['ok'])
                # with that new key it is certain, also on a computer that is at an earlier one
                new = self.lost_computer(h)
                self.assertEqual(self.find_adopt(new)['account'], self.account)
                self.assertTrue(new.sure)
                self.assertTrue(rec.signin(new.signin(rec.info(), CTX))['ok'])

    def test_adopt_takes_an_account_after_a_move_and_after_a_replacement_elsewhere(self):
        rec, h = self.make(1, 1)
        self.assertTrue(rec.replace(h.replace(rec.info(), CTX, 7))['ok'])
        self.assertEqual(self.find_adopt(self.lost_computer(h))['generation'], 7)
        h.add_seeds([new_seed(), new_seed()], 2)
        self.assertTrue(rec.move(h.grow(rec.info(), CTX))['ok'])
        new = self.lost_computer(h)
        self.assertEqual(self.find_adopt(new)['account'], self.account)
        self.assertTrue(rec.signin(new.signin(rec.info(), CTX))['ok'])

    def test_adopt_says_first_that_too_few_seeds_can_still_sign(self):
        for lost, safe in (([3], True), ([2, 3], False)):
            with self.subTest(lost=lost):
                rec, h = self.make(3, 2)
                for slot in lost:
                    h.set_seed(slot, new_seed())        # and the old one is gone
                new = self.lost_computer(h)
                with self.assertRaises(NotSure) as cm:
                    self.find_adopt(new)
                self.assertIn(self.account, str(cm.exception))
                self.assertEqual('cannot be made safe' in str(cm.exception), not safe)
                if not safe:
                    self.assertIn('2 of your seeds have to sign there to replace the everyday key, and only 1 can', str(cm.exception))
                self.find_adopt(new, account=self.account)
                self.assertFalse(new.sure)
                if safe:
                    self.assertTrue(rec.replace(new.replace(rec.info(), CTX, 1))['ok'])
                else:
                    with self.assertRaises(HolderError):
                        new.replace(rec.info(), CTX, 1)

    def test_adopt_works_with_a_recognizer_that_names_no_everyday_key(self):
        rec, h = self.make(1, 1)
        accounts = rec.find({'curve': h._slot_keys(CTX, 1)[0].hex()})['accounts']
        del accounts[0]['everyday']
        self.assertEqual(self.lost_computer(h).adopt(rec.info(), CTX, accounts)['account'], self.account)

    def test_the_device_is_only_asked_for_an_everyday_key_if_that_decides(self):
        rec, h = self.make(1, 1)
        self.assertTrue(rec.replace(h.replace(rec.info(), CTX, 7))['ok'])
        h.set_seed(1, new_seed(), keep_old=True)
        body = h.swap(rec.info(), CTX, 1)
        self.assertTrue(rec.swap(body)['ok'])
        h.swap_applied(CTX, body)
        h.kept.clear()
        self.assertTrue(rec.replace(h.replace(rec.info(), CTX, 8))['ok'])
        for g in (3, 20, 30, 40, 50):           # strangers' accounts, each at another generation
            self.swapped_in(rec, SoftwareHolder(new_seed()), h, [1], g)
        accounts = rec.find({'curve': h._slot_keys(CTX, 1)[0].hex()})['accounts']

        def new():
            n = self.lost_computer(h)
            n.kept = {0: n._everyday_branches(0)}
            n._at_hand = lambda g: g in n.kept
            return n
        for ask, account, asked in ((False, None, []), (True, None, [30, 40, 50]), (True, self.account, [8])):
            with self.subTest(asked=asked):
                n, got = new(), []
                if account:
                    self.assertEqual(n.adopt(rec.info(), CTX, accounts, account, got.append)['account'], account)
                    self.assertTrue(n.sure)
                else:
                    with self.assertRaises(NotSure):
                        n.adopt(rec.info(), CTX, accounts, ask=got.append if ask else None)
                    self.assertEqual(set(n.kept), {0})          # and keeps none that it has no use for
                self.assertEqual(sorted(got), asked)
        n, got = new(), []
        mine = [a for a in accounts if a['account'] == self.account or a['generation'] == 3]
        self.assertEqual(n.adopt(rec.info(), CTX, mine, ask=got.append)['account'], self.account)
        self.assertEqual(sorted(got), [3, 8])

    def test_adopt_is_not_fooled_by_a_malformed_find_reply(self):
        rec, h = self.make(1, 1)
        new = self.lost_computer(h)
        good = rec.find({'curve': h._slot_keys(CTX, 1)[0].hex()})['accounts'][0]
        for bad in (None, 'x', {}, [None], [3], [{}], [dict(good, keys=5)], [dict(good, keys=[{}])],
                    [dict(good, threshold='1')], [dict(good, threshold=True)], [dict(good, account='zz')],
                    [dict(good, generation=-1)], [dict(good, chain={'series': 1})],
                    [dict(good, keys=[dict(good['keys'][0], curve='00')])]):
            with self.subTest(bad=bad):
                with self.assertRaises(HolderError):
                    new.adopt(rec.info(), CTX, bad)
                self.assertNotIn(CTX, new.known)
        with self.assertRaises(HolderError):
            new.adopt(rec.info(), 'other.example', [good])        # the context is the one expected

    def test_swap_old_pair_stops_and_new_pair_counts(self):
        for n, m in CASES:
            with self.subTest(n=n, m=m):
                rec, h = self.make(n, m)
                old = copy.deepcopy(h)
                h.set_seed(1, new_seed(), keep_old=True)
                body = self.swap_body(1, list(range(1, m + 1)), 1)
                self.assertTrue(rec.swap(body)['ok'])
                h.swap_applied(CTX, body)
                # the old pair signs nothing now, with the other slots it signed with before
                self.refused(rec.contact(self.contact_body(list(range(1, m + 1)), 1, h=old)), 'bad owner signature')
                # the new pair does
                self.assertTrue(rec.contact(h.set_contact(rec.info(), CTX, 'me@example.org', 1))['ok'])
                self.assertEqual(h._signers(CTX), list(range(1, m + 1)))

    def test_swap_new_pair_with_other_slots_old_pair_with_others_fails(self):
        """2 of 3 as in the story: after slot 1 is swapped, new 1 + 3 signs, old 1 + 2 does not."""
        rec, h = self.make(3, 2)
        old = copy.deepcopy(h)
        h.set_seed(1, new_seed())
        body = h.swap(rec.info(), CTX, 1)
        self.assertEqual([s['slot'] for s in body['sigs']], [2, 3])     # the seed in slot 1 is not there to sign
        self.assertTrue(rec.swap(body)['ok'])
        h.swap_applied(CTX, body)
        self.assertTrue(rec.contact(self.contact_body([1, 3], 1, h=h))['ok'])
        self.refused(rec.contact(self.contact_body([1, 2], 2, h=old)), 'bad owner signature')
        self.assertTrue(rec.contact(self.contact_body([2, 3], 2, h=h))['ok'])      # unaffected slots still pair
        self.assertEqual(self.acct()['sequence'], 2)

    def test_swap_replay_and_sequence(self):
        for n, m in CASES:
            with self.subTest(n=n, m=m):
                rec, h = self.make(n, m)
                slots = list(range(1, m + 1))
                h.set_seed(1, new_seed(), keep_old=True)
                body = self.swap_body(1, slots, 1)
                self.assertTrue(rec.swap(body)['ok'])
                h.swap_applied(CTX, body)
                before = copy.deepcopy(self.rec.accounts)
                self.refused(rec.swap(body), 'sequence must grow')                      # replayed
                self.assertEqual(self.rec.accounts, before)
                h.set_seed(1, new_seed(), keep_old=True)                                 # another seed for slot 1
                for seq in (1, 0):
                    self.refused(rec.swap(self.swap_body(1, slots, seq)), 'sequence must grow')
                # stored 1: 1 + 1025 is out of range, 1 + 1024 is the most
                self.refused(rec.swap(self.swap_body(1, slots, 1 + 1025)), 'at most 1024')
                self.assertEqual(self.acct()['swap_sequence'], 1)
                self.assertTrue(rec.swap(self.swap_body(1, slots, 1 + 1024))['ok'])
                self.assertEqual(self.acct()['swap_sequence'], 1025)

    def test_swap_refusals(self):
        rec, h = self.make(3, 2)
        h.set_seed(1, new_seed())
        good = self.swap_body(1, [2, 3], 1)
        c2, h2 = h._slot_keys(CTX, 2)
        c3, h3 = h._slot_keys(CTX, 3)
        cases = {
            'one slot': dict(good, sigs=good['sigs'][:1]),
            'same slot twice': dict(good, sigs=[good['sigs'][0]] * 2),
            'wrong slot field': dict(good, slot=2),
            'slot 4': dict(good, slot=4),
            'slot 0': dict(good, slot=0),
            'other sequence': dict(good, sequence=2),
            'other curve key': dict(good, curve=flip(good['curve'])),
            'other hash key': dict(good, hash=flip(good['hash'])),
            'no sigs': {k: v for k, v in good.items() if k != 'sigs'},
            'another slot\'s curve key': self.swap_body(1, [2, 3], 1, keys=(c2, h._slot_keys(CTX, 1)[1])),
            'another slot\'s hash key': self.swap_body(1, [2, 3], 1, keys=(h._slot_keys(CTX, 1)[0], h3)),
            'unknown account': dict(good, account='00' * 32),
            'text sequence': dict(good, sequence='1'),
        }
        for name, body in cases.items():
            with self.subTest(name):
                before = copy.deepcopy(self.rec.accounts)
                self.refused(rec.swap(body))
                self.assertEqual(self.rec.accounts, before)
        self.assertTrue(rec.swap(good)['ok'])
        # a replaced slot cannot be swapped to the pair another slot has, even signed by two valid slots
        again = self.swap_body(1, [2, 3], 2, keys=(c2, h3))
        self.refused(rec.swap(again), 'another slot')

class OneSeed(Base):
    """One of one stays what it was: the keys, the everyday key and the owner actions, and it can swap its seed."""

    def test_story(self):
        seed = K.bip39_seed(MNEMONICS[0])
        rec, h = self.make(1, 1, [seed])
        self.assertEqual(h.slot_count, 1)
        self.assertEqual(h._everyday_seckey(CTX), K.everyday_seckey_from_branch(*K.everyday_branch(seed, 0, 0), CTX))
        self.assertEqual(self.acct()['everyday'], K.everyday_pubkey(seed, 0, 0, CTX).hex())
        self.assertEqual(self.acct()['keys'], [{'curve': K.owner_pubkey(seed, 0, CTX).hex(),
                                                'hash': K.owner_hash_key(seed, 0, CTX).public.hex()}])
        self.assertTrue(rec.signin(h.signin(rec.info(), CTX))['ok'])
        self.assertTrue(rec.contact(h.set_contact(rec.info(), CTX, 'me@example.org', 1))['ok'])
        self.assertTrue(rec.chain(h.register_chain(rec.info(), CTX, 1, 3))['ok'])
        self.assertTrue(rec.signin_chain(h.signin_chain(rec.info(), CTX))['ok'])
        self.assertTrue(rec.replace(h.replace(rec.info(), CTX, 1))['ok'])
        self.assertTrue(rec.signin(h.signin(rec.info(), CTX))['ok'])
        # the seed is swapped for another, signed by the seed being retired
        h.set_seed(1, new_seed(), keep_old=True)
        self.assertTrue(rec.signin(h.signin(rec.info(), CTX))['ok'])        # the kept everyday branches are not owner secrets
        body = h.swap(rec.info(), CTX, 1)
        self.assertEqual([s['slot'] for s in body['sigs']], [1])
        self.assertTrue(rec.swap(body)['ok'])
        h.swap_applied(CTX, body)
        self.assertTrue(rec.replace(h.replace(rec.info(), CTX, 2))['ok'])
        self.assertTrue(rec.signin(h.signin(rec.info(), CTX))['ok'])
        self.assertTrue(rec.contact(h.set_contact(rec.info(), CTX, 'new@example.org', 2))['ok'])
        self.assertEqual(self.acct()['keys'][0]['curve'], K.owner_pubkey(h.seeds[0], 0, CTX).hex())

    def test_swap_of_a_lone_seed_needs_that_seed(self):
        rec, h = self.make(1, 1)
        h.set_seed(1, new_seed())                       # the old seed is gone: nobody can sign the swap
        with self.assertRaises(HolderError):
            h.swap(rec.info(), CTX, 1)
        # and a swap signed by the new seed itself is refused by the recognizer
        body = self.swap_body(1, [1], 1)
        self.refused(rec.swap(body), 'bad owner signature')

    def test_one_seed_everyday_is_k1(self):
        seed = new_seed()
        self.assertEqual(K.everyday_pubkey_from_seeds([seed], 0, 3, CTX), K.everyday_pubkey(seed, 0, 3, CTX))


class Story(Base):
    """The whole story for several seeds: sign up, sign in, replace everyday, contact, chain, swap slot 1,
    owner actions after it, and the everyday key replaced after the swap."""

    def run_story(self, n, m):
        rec, h = self.make(n, m)
        seeds = list(h.seeds)
        old = SoftwareHolder(seeds, threshold=m)
        old.known = copy.deepcopy(h.known)
        self.assertEqual(self.acct()['everyday'], xonly_pubkey(h._everyday_seckey(CTX)).hex())
        self.assertTrue(rec.signin(h.signin(rec.info(), CTX))['ok'])
        self.assertTrue(rec.replace(h.replace(rec.info(), CTX, 1))['ok'])
        self.assertTrue(rec.signin(h.signin(rec.info(), CTX))['ok'])
        self.assertTrue(rec.contact(h.set_contact(rec.info(), CTX, 'me@example.org', 1))['ok'])
        self.assertTrue(rec.chain(h.register_chain(rec.info(), CTX, 1, 4))['ok'])
        self.assertTrue(rec.signin_chain(h.signin_chain(rec.info(), CTX))['ok'])
        # seed 1 is lost or stolen: it is replaced; if every seed is needed (m = n) the old one must still sign
        h.set_seed(1, new_seed(), keep_old=(m == n))
        if n > 1:
            # until a recognizer has the swap, the slots that still match sign there
            self.assertTrue(rec.contact(h.set_contact(rec.info(), CTX, 'still@example.org', 2))['ok'])
            self.assertTrue(rec.signin(h.signin(rec.info(), CTX))['ok'])       # sign-in goes on with the kept branches
        body = h.swap(rec.info(), CTX, 1)
        self.assertTrue(rec.swap(body)['ok'])
        h.swap_applied(CTX, body)
        self.assertEqual(self.acct()['keys'][0]['curve'], K.owner_pubkey(h.seeds[0], 0, CTX).hex())
        # an owner action by the new slot 1 and another slot; by the old pair and others it fails
        others = [s for s in range(2, n + 1)][:m - 1]
        before = self.acct()['sequence']
        self.assertTrue(rec.contact(self.contact_body([1] + others, before + 1, 'new@example.org'))['ok'])
        self.refused(rec.contact(self.contact_body([1] + others, before + 2, 'old@example.org', h=old)),
                     'bad owner signature')
        # the everyday key now comes from other seeds: replaced, as the protocol says, before a new chain
        self.assertTrue(rec.signin(h.signin(rec.info(), CTX))['ok'])        # until then the kept branches still sign in
        self.assertTrue(rec.replace(h.replace(rec.info(), CTX, 2))['ok'])
        self.assertTrue(rec.signin(h.signin(rec.info(), CTX))['ok'])
        self.refused(rec.signin(old.signin(rec.info(), CTX)), 'bad signature')
        self.assertTrue(rec.chain(h.register_chain(rec.info(), CTX, 2, 3))['ok'])
        self.assertTrue(rec.signin_chain(h.signin_chain(rec.info(), CTX))['ok'])
        self.assertEqual(self.acct()['everyday'], xonly_pubkey(h._everyday_seckey(CTX)).hex())

    def test_one_of_one(self):
        self.run_story(1, 1)

    def test_two_of_two(self):
        self.run_story(2, 2)

    def test_two_of_three(self):
        self.run_story(3, 2)

    def test_three_of_five(self):
        self.run_story(5, 3)

    def test_stolen_seed_alone_does_nothing(self):
        for n, m in ((2, 2), (3, 2), (5, 3)):
            with self.subTest(n=n, m=m):
                rec, h = self.make(n, m)
                thief = SoftwareHolder(h.seeds[:1] + [new_seed() for _ in range(n - 1)], threshold=m)
                thief.known = copy.deepcopy(h.known)
                # the thief signs with the one slot it has and fills the rest with its own: refused
                for slots in ([1] + list(range(2, m + 1)),):
                    self.refused(rec.contact(self.contact_body(slots, 1, h=thief)), 'bad owner signature')
                if m > 1:
                    self.refused(rec.contact(self.contact_body([1], 1, h=thief)), 'needs signatures')
                self.refused(rec.signin(thief.signin(rec.info(), CTX)), 'bad signature')     # not the everyday key

    def test_everyday_needs_every_seed(self):
        seeds = [new_seed() for _ in range(3)]
        full = SoftwareHolder(seeds, threshold=2)
        for i in range(3):
            partial = SoftwareHolder([seeds[j] if j != i else new_seed() for j in range(3)], threshold=2)
            self.assertNotEqual(partial._everyday_seckey(CTX), full._everyday_seckey(CTX))


class KeptEveryday(Base):
    """A replaced seed does not take the everyday branches in use with it: sign-in goes on at every recognizer
    that has not had the swap, each at the generation its own record says."""

    def test_sign_in_at_unswapped_recognizers_after_a_seed_is_replaced(self):
        x, y = Recognizer('x.example', now=Clock()), Recognizer('y.example', now=Clock())
        h = SoftwareHolder([new_seed() for _ in range(3)])
        old = SoftwareHolder(h.seeds[:])
        for r in (x, y):
            self.assertTrue(r.signup(h.signup(r.info(), r.context))['ok'])
        self.assertEqual(sorted(h.kept), [0])
        h.set_seed(1, new_seed())                               # lost or stolen: no old seed to sign with
        # swap and everyday replacement at X only
        sx = h.swap(x.info(), 'x.example', 1)
        self.assertEqual([s['slot'] for s in sx['sigs']], [2, 3])
        self.assertTrue(x.swap(sx)['ok'])
        h.swap_applied('x.example', sx)
        self.assertTrue(x.replace(h.replace(x.info(), 'x.example', 1))['ok'])
        self.assertEqual((h.known['x.example']['generation'], h.known['y.example']['generation']), (1, 0))
        self.assertEqual(sorted(h.kept), [0, 1])                # Y is still at generation 0
        # Y, unswapped and at the old generation: sign-in works, and so does an owner action by slots 2 + 3
        self.assertTrue(y.signin(h.signin(y.info(), 'y.example'))['ok'])
        self.assertTrue(x.signin(h.signin(x.info(), 'x.example'))['ok'])
        self.assertEqual(h._signers('y.example'), [2, 3])
        self.assertTrue(y.contact(h.set_contact(y.info(), 'y.example', 'me@example.org', 1))['ok'])
        self.assertTrue(x.contact(h.set_contact(x.info(), 'x.example', 'me@example.org', 1))['ok'])
        self.assertEqual([s['slot'] for s in h.set_contact(x.info(), 'x.example', 'a@b.example', 2)['sigs']], [1, 2])
        # the old holder's key at X no longer signs in; the chain follows the recognizer's own generation
        self.assertFalse(x.signin(old.signin(x.info(), 'x.example'))['ok'])
        self.assertTrue(y.chain(h.register_chain(y.info(), 'y.example', 1, 3))['ok'])
        self.assertEqual(h.chains['y.example']['generation'], 0)
        self.assertTrue(y.signin_chain(h.signin_chain(y.info(), 'y.example'))['ok'])
        # a generation still kept for Y cannot be reused for a different key
        with self.assertRaises(HolderError):
            h.replace(x.info(), 'x.example', 0)
        # now Y: swap, then the everyday replacement, and the old generation's branches are dropped
        sy = h.swap(y.info(), 'y.example', 1)
        self.assertTrue(y.swap(sy)['ok'])
        h.swap_applied('y.example', sy)
        self.assertTrue(y.signin(h.signin(y.info(), 'y.example'))['ok'])       # swapped, not yet replaced
        self.assertEqual(sorted(h.kept), [0, 1])
        self.assertTrue(y.replace(h.replace(y.info(), 'y.example', 1))['ok'])
        self.assertEqual(sorted(h.kept), [1])                    # no recognizer is at generation 0 any more
        self.assertTrue(y.signin(h.signin(y.info(), 'y.example'))['ok'])
        self.assertTrue(x.signin(h.signin(x.info(), 'x.example'))['ok'])

    def test_kept_branches_are_what_the_old_seeds_gave(self):
        h = SoftwareHolder([new_seed() for _ in range(3)])
        before = h._everyday_branches(0)
        h.set_seed(2, new_seed())
        self.assertEqual(h._everyday_branches(0), before)
        self.assertNotEqual(h._everyday_branches(1), before)

    def test_one_seed_holder_without_a_record_is_as_before(self):
        seed = new_seed()
        h = SoftwareHolder(seed, generation=3)
        self.assertEqual(h._everyday_seckey(CTX), K.everyday_seckey_from_branch(*K.everyday_branch(seed, 0, 3), CTX))


class Grow(Base):
    """Seeds are added to a holder: each account moves to all of them on its own, and until then its everyday key goes
    on working and nothing else."""

    def grown_holder(self, n=1, m=1, more=2, threshold=None):
        rec, h = self.make(n, m)
        self.assertFalse(h.grown(CTX))
        h.add_seeds([new_seed() for _ in range(more)], threshold)
        self.assertTrue(h.grown(CTX))
        return rec, h

    def test_from_one_and_from_a_set(self):
        for n, m, more, threshold in ((1, 1, 2, None), (3, 2, 2, None), (3, 2, 1, 1), (2, 2, 13, 15), (1, 1, 1, 1)):
            with self.subTest(n=n, m=m, more=more):
                rec, h = self.grown_holder(n, m, more, threshold)
                body = h.grow(rec.info(), CTX)
                self.assertEqual((len(body['sigs']), len(body['new_sigs'])), (m, h.threshold))
                self.assertEqual((len(body['keys']), body['threshold']), (n + more, h.threshold))
                self.assertEqual(rec.move(body), {'ok': True})
                h.moved(CTX, body)
                self.assertFalse(h.grown(CTX))
                self.assertEqual(h._account_id(CTX), self.account)
                self.assertEqual({g: len(b) for g, b in h.kept.items()}, {1: n + more})
                self.assertTrue(rec.signin(h.signin(rec.info(), CTX))['ok'])
                self.assertTrue(rec.contact(h.set_contact(rec.info(), CTX, 'a@example.org', 1))['ok'])
                with self.assertRaisesRegex(HolderError, 'no seeds were added'):
                    h.grow(rec.info(), CTX)

    def test_only_signing_in_until_it_is_moved(self):
        rec, h = self.grown_holder()
        for act in (lambda: h.set_contact(rec.info(), CTX, 'a@example.org', 1), lambda: h.replace(rec.info(), CTX, 5),
                    lambda: h.register_chain(rec.info(), CTX, 1, 5), lambda: h.approve(rec.info(), CTX, 'hello'),
                    lambda: h.swap(rec.info(), CTX, 1), lambda: h.swap(rec.info(), CTX, 3),
                    lambda: h.move(rec.info(), CTX, SoftwareHolder(new_seed()))):
            with self.assertRaisesRegex(HolderError, 'has to be moved'):
                act()
        self.assertTrue(rec.signin(h.signin(rec.info(), CTX))['ok'])
        # a chain registered before goes on too
        rec, h = self.make(1, 1)
        self.assertTrue(rec.chain(h.register_chain(rec.info(), CTX, 1, 5))['ok'])
        h.add_seeds([new_seed()] * 1)
        self.assertTrue(rec.signin_chain(h.signin_chain(rec.info(), CTX))['ok'])

    def test_half_way_over_several_sites(self):
        """Three accounts at different everyday generations are moved one by one, the holder being made again from what
        is kept in between; those not moved yet sign in all the way."""
        first, added = new_seed(), [new_seed(), new_seed()]
        h = SoftwareHolder(first)
        recs = {c: Recognizer(c) for c in ('a.example', 'b.example', 'c.example')}
        for c, rec in recs.items():
            self.assertTrue(rec.signup(h.signup(rec.info(), c))['ok'])
        for c, g in (('b.example', 5), ('c.example', 5), ('c.example', 20)):
            self.assertTrue(recs[c].replace(h.replace(recs[c].info(), c, g))['ok'])
        self.assertEqual(sorted(h.kept), [0, 5, 20])

        def again(old):
            new = SoftwareHolder([first, *added], generation=old.generation)
            new.known, new.kept = copy.deepcopy(old.known), copy.deepcopy(old.kept)
            return new
        h = again(h)            # (with no word of the added seeds but the seeds themselves: as after a restart)
        for i, c in enumerate(recs):
            self.assertEqual([h.grown(x) for x in recs], [j >= i for j in range(3)])
            body = h.grow(recs[c].info(), c)
            self.assertNotIn(body['generation'], (0, 5, 20))
            h = again(h)        # between making it and its being accepted, too
            self.assertEqual(recs[c].move(body), {'ok': True}, c)
            h.moved(c, body)
            h = again(h)
            for x, rec in recs.items():
                self.assertTrue(rec.signin(h.signin(rec.info(), x))['ok'], x)
        self.assertTrue(all(len(b) == 3 for b in h.kept.values()))
        # and a new account gets all the seeds
        rec = Recognizer('d.example')
        self.assertTrue(rec.signup(h.signup(rec.info(), 'd.example'))['ok'])

    def test_everyday_branches_of_the_smaller_set_are_the_first(self):
        seeds = [new_seed() for _ in range(5)]
        old, new = SoftwareHolder(seeds[:3], generation=2), SoftwareHolder(seeds, generation=2)
        self.assertEqual(new._everyday_branches()[:3], old._everyday_branches())
        # so a computer that lost the old ones, and has all of them again, still finds the account's key
        rec = Recognizer(CTX)
        self.assertTrue(rec.signup(old.signup(rec.info(), CTX))['ok'])
        new.known = copy.deepcopy(old.known)
        self.assertTrue(rec.signin(new.signin(rec.info(), CTX))['ok'])
        self.assertEqual(new.everyday_seckey(CTX), old.everyday_seckey(CTX))
        self.assertEqual(new.everyday_seckey(CTX, 2), old.everyday_seckey(CTX))

    def test_generations(self):
        rec, h = self.make(1, 1)
        h.kept[3] = h._everyday_branches(3)
        h.add_seeds([new_seed(), new_seed()])
        for g in (0, 3, 65, -1):           # not above, made of fewer seeds, too far
            with self.assertRaisesRegex(HolderError, 'too far'):
                h.grow(rec.info(), CTX, g)
        body = h.grow(rec.info(), CTX, 64)
        self.assertEqual(body['generation'], 64)
        self.assertTrue(rec.move(body)['ok'])

    def test_other_seeds_do_not_count_as_added(self):
        rec, h = self.make(1, 1)
        other = SoftwareHolder([new_seed() for _ in range(3)])
        other.known = copy.deepcopy(h.known)
        self.assertFalse(other.grown(CTX))
        with self.assertRaises(HolderError):
            other.grow(rec.info(), CTX)

    def test_a_slot_that_does_not_match_is_left_out(self):
        """2 of 3, one seed lost and replaced and never swapped here, then seeds added: the other two still sign"""
        rec, h = self.make(3, 2)
        h.set_seed(2, new_seed())
        h.add_seeds([new_seed()])
        self.assertTrue(h.grown(CTX))
        body = h.grow(rec.info(), CTX)
        self.assertEqual([s['slot'] for s in body['sigs']], [1, 3])
        self.assertEqual(rec.move(body), {'ok': True})

    def test_the_body_is_good_once_and_here_only(self):
        rec, h = self.grown_holder()
        body = h.grow(rec.info(), CTX)
        for change in ({'sigs': body['new_sigs'][1:2]}, {'new_sigs': body['new_sigs'][:1]}, {'new_sigs': body['sigs'] * 2},
                       {'threshold': 1}, {'keys': body['keys'][:2]}, {'sequence': 2}, {'generation': 2}):
            self.refused(rec.move(dict(body, **change)))
        other = Recognizer('other.example')
        self.assertTrue(other.signup(SoftwareHolder(h.seeds[0]).signup(other.info(), 'other.example'))['ok'])
        self.refused(other.move(dict(body, account=next(iter(other.accounts)))))
        self.assertTrue(rec.move(body)['ok'])
        self.refused(rec.move(body), 'grow')
        with self.assertRaises(HolderError):
            h.grow({'context': 'evil.example', 'challenge': '00' * 16}, CTX)

    def test_a_new_computer_takes_an_account_not_moved_yet(self):
        rec, h = self.grown_holder(2, 2, 1)
        new = SoftwareHolder(h.seeds)
        found = rec.find({'curve': h._slot_keys(CTX, 1)[0].hex()})['accounts']
        new.adopt(rec.info(), CTX, found)
        self.assertTrue(new.grown(CTX))
        self.assertTrue(rec.signin(new.signin(rec.info(), CTX))['ok'])
        self.assertTrue(rec.move(new.grow(rec.info(), CTX))['ok'])
        # not one with a slot that is somebody else's, even by its name
        stranger = [dict(found[0], keys=[found[0]['keys'][0], {'curve': '11' * 32, 'hash': '22' * 32}])]
        for account in (None, found[0]['account']):
            with self.assertRaises(HolderError):
                SoftwareHolder(h.seeds).adopt(rec.info(), CTX, stranger, account)

    def test_a_move_does_not_bury_an_account_the_new_keys_have(self):
        rec, h = self.make(1, 1)
        to = SoftwareHolder([new_seed(), new_seed()])
        self.assertTrue(rec.signup(to.signup(rec.info(), CTX))['ok'])
        with self.assertRaisesRegex(HolderError, 'already'):
            h.move(rec.info(), CTX, to)


class HolderRules(Base):
    def test_threshold_must_fit(self):
        seeds = [new_seed() for _ in range(3)]
        for m in (0, 4, True, '2', 1.5):
            with self.assertRaises(HolderError):
                SoftwareHolder(seeds, threshold=m)
        with self.assertRaises(HolderError):
            SoftwareHolder([new_seed()] * 16)
        with self.assertRaises(HolderError):
            SoftwareHolder([])
        self.assertEqual(SoftwareHolder(seeds).threshold, 2)

    def test_swap_needs_a_record_and_a_change(self):
        rec, h = self.make(3, 2)
        fresh = SoftwareHolder(h.seeds[:], threshold=2)
        with self.assertRaises(HolderError):
            fresh.swap(rec.info(), CTX, 1)                  # no record: the account's name is not derivable
        with self.assertRaises(HolderError):
            h.swap(rec.info(), CTX, 1)                      # the recognizer already holds this seed's keys
        for slot in (0, 4, True, '1'):
            with self.assertRaises(HolderError):
                h.swap(rec.info(), CTX, slot)
        h.set_seed(1, new_seed())
        for seq in (0, 1025, 2**20 + 1, True):
            with self.assertRaises(HolderError):
                h.swap(rec.info(), CTX, 1, seq)
        with self.assertRaises(HolderError):
            h.swap({'context': 'evil.example', 'challenge': '00' * 16}, CTX, 1)

    def test_too_few_seeds_that_match_is_an_error(self):
        rec, h = self.make(3, 2)
        h.set_seed(1, new_seed())
        h.set_seed(2, new_seed())
        with self.assertRaises(HolderError):
            h.set_contact(rec.info(), CTX, 'a@b.example', 1)

    def test_device_swap_needs_a_change_and_a_record(self):
        from authority.holder import DeviceHolder
        class Device:                      # the keys it has are the ones the recognizer holds
            def get_owner_keys(self, context, wallet, slot):
                return b'\x11' * 32, b'\x22' * 32
        h = DeviceHolder(Device(), 0, (bytes(32), bytes(32)), threshold=1)
        h.known[CTX] = {'account': '00' * 32, 'threshold': 1, 'swap_sequence': 0,
                        'keys': [{'curve': '11' * 32, 'hash': '22' * 32}]}
        with self.assertRaises(HolderError):
            h.swap({'context': CTX, 'challenge': '00' * 16}, CTX, 1)
        with self.assertRaises(HolderError):                  # a slot the device does not have
            h.swap({'context': CTX, 'challenge': '00' * 16}, CTX, 2)
        with self.assertRaises(HolderError):                  # no record of an account there
            h.swap({'context': 'other.example', 'challenge': '00' * 16}, 'other.example', 1)

    def test_replace_refuses_a_generation_kept_for_an_older_seed_set(self):
        """A kept generation whose branches are not the current seeds' is refused (the fuzz scenario once reused a
        holder whose kept map was stale); a generation above every kept one is accepted."""
        seeds = [bytes([i]) * 64 for i in (1, 2, 3)]
        h = SoftwareHolder(seeds)
        rec = Recognizer(CTX)
        h.kept[16] = [(bytes(32), bytes(32))] * 3      # branches no current seed gives
        with self.assertRaisesRegex(HolderError, 'still kept'):
            h.replace(rec.info(), CTX, 16)
        h.kept.clear()
        self.assertTrue(h.replace(rec.info(), CTX, 16))

    def test_device_client_takes_slots_it_has(self):
        from authority.device import Device, signing_slots
        from authority.message import MessageError
        self.assertEqual(signing_slots((1,)), (1,))
        self.assertEqual(signing_slots([1]), (1,))
        self.assertEqual(signing_slots((3, 1)), (3, 1))
        self.assertEqual(signing_slots(range(15, 0, -1) if False else tuple(range(15, 0, -1))), tuple(range(15, 0, -1)))
        for bad in ((), None, 1, (1, 1), (0,), (16,), (True,), 'a', (1.0,), (-1,), tuple(range(1, 17))):
            with self.assertRaises(MessageError):
                signing_slots(bad)
        dev = Device.__new__(Device)
        for call in (lambda: dev.contact(CTX, 'a@b.example', 1, slots=(1, 1)),
                     lambda: dev.replace(CTX, 1, slots=(2, 2)),
                     lambda: dev.chain(CTX, 0, 1, 3, slots=(0,)),
                     lambda: dev.signup(CTX, 0, bytes(16), slots=(3, 3), key_set_info=(3, 2)),
                     lambda: dev.sign(CTX, 'hello', slots=(1, 17))):
            with self.assertRaises(MessageError):
                call()


class Http(unittest.TestCase):
    def test_three_seeds_over_http(self):
        rec = Recognizer(CTX)
        srv = make_server(rec, 0)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        c = Client(f'http://127.0.0.1:{srv.server_address[1]}')
        h = SoftwareHolder([new_seed() for _ in range(3)])
        body = h.signup(c.info(), CTX)
        self.assertEqual(sorted(body), ['challenge', 'everyday', 'everyday_sig', 'generation', 'keys', 'sigs', 'threshold'])
        self.assertEqual(c.post('signup', body), {'ok': True, 'account': h._account_id(CTX)})
        self.assertTrue(c.post('signin', h.signin(c.info(), CTX))['ok'])
        self.assertEqual(c.post('contact', h.set_contact(c.info(), CTX, 'me@example.org', 1)), {'ok': True})
        h.set_seed(2, new_seed())
        swap = h.swap(c.info(), CTX, 2)
        self.assertEqual(c.post('swap', swap), {'ok': True})
        self.assertFalse(c.post('swap', swap)['ok'])
        h.swap_applied(CTX, swap)
        self.assertEqual(c.post('replace', h.replace(c.info(), CTX, 1)), {'ok': True})
        self.assertTrue(c.post('signin', h.signin(c.info(), CTX))['ok'])

    def test_the_largest_request(self):
        """15 seeds that are all needed move to 15 others, with a hash-based signature from each of the 30."""
        h = SoftwareHolder([new_seed() for _ in range(15)], threshold=15)
        new = SoftwareHolder([new_seed() for _ in range(15)], threshold=15)
        rec = Recognizer(CTX)
        self.assertTrue(rec.signup(h.signup(rec.info(), CTX))['ok'])
        body = h.move(rec.info(), CTX, new)
        size = len(json.dumps(body))
        self.assertGreater(size, 30 * 2 * hashsig.SIG_LEN)
        self.assertLessEqual(size + 2 * hashsig.SIG_LEN + 100, inbox_server.BODY_MAX)       # room for one by the everyday key too
        srv, site = web.make_site_server(context=CTX)
        site.rec.accounts.update(copy.deepcopy(rec.accounts))
        for srv in (srv, make_server(rec, 0)):
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            self.addCleanup(srv.server_close)
            self.addCleanup(srv.shutdown)
            c = Client(f'http://127.0.0.1:{srv.server_address[1]}')
            changed = dict(body, new_sigs=[*body['new_sigs'][:-1], dict(body['new_sigs'][-1], hash_sig='00' * hashsig.SIG_LEN)])
            self.assertEqual(c.post('move', changed), {'ok': False, 'error': 'bad owner signature'})
            self.assertEqual(c.post('move', body), {'ok': True})


class Persistence(Base):
    def test_store_round_trip_keeps_keys_threshold_and_swaps(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, 'store.json')
            self.rec = Recognizer(CTX, path, now=Clock())
            h = SoftwareHolder([new_seed() for _ in range(3)])
            self.assertTrue(self.rec.signup(h.signup(self.rec.info(), CTX))['ok'])
            h.set_seed(3, new_seed())
            self.account = h._account_id(CTX)
            body = h.swap(self.rec.info(), CTX, 3)
            self.assertTrue(self.rec.swap(body)['ok'])
            again = Recognizer(CTX, path, now=Clock())
            self.assertEqual(again.accounts, self.rec.accounts)
            a = again.accounts[self.account]
            self.assertEqual((a['threshold'], a['swap_sequence'], a['keys'][2]['curve']), (2, 1, body['curve']))
            self.refused(again.swap(body), 'sequence must grow')
            secrets = [s.hex() for s in h.seeds] + [K.owner_seckey(s, 0, CTX).hex() for s in h.seeds]
            with open(path) as f:
                text = f.read()
            for s in secrets:
                self.assertNotIn(s, text)


class Cli(unittest.TestCase):
    """The command line over HTTP: sign up at two recognizers with three software seeds, replace a seed, and
    swap it at every recognizer in the list."""

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(list(argv))
        return code, out.getvalue()

    def serve(self, context):
        rec = Recognizer(context)
        srv = make_server(rec, 0)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return rec, f'http://127.0.0.1:{srv.server_address[1]}'

    def test_signup_and_swap_all(self):
        with tempfile.TemporaryDirectory() as home:
            ra, ua = self.serve('a.example')
            rb, ub = self.serve('b.example')
            m = [K.new_mnemonic() for _ in range(3)]
            seeds = [x for mm in m for x in ('--software-seed', mm)]
            label = hashlib.sha256(b''.join(K.bip39_seed(x) for x in m)).hexdigest()[:8]
            base = ['--home', home, '--store', 'files']
            for ctx, url, r in (('a.example', ua, ra), ('b.example', ub, rb)):
                code, out = self.run_cli(*base, *seeds, '--url', url, 'signup', ctx)
                self.assertEqual(code, 0, out)
                self.assertEqual(len(r.accounts), 1)
            code, out = self.run_cli(*base, *seeds, '--url', ua, 'signin', 'a.example')
            self.assertEqual(code, 0, out)
            code, out = self.run_cli(*base, *seeds, 'recognizers')
            self.assertIn('a.example', out)
            self.assertIn('b.example', out)
            # seed 2 is replaced
            new = K.new_mnemonic()
            seeds2 = ['--software-seed', m[0], '--software-seed', new, '--software-seed', m[2], '--name', label]
            code, out = self.run_cli(*base, *seeds2, '--url', ua, 'signin', 'a.example')
            self.assertEqual(code, 0, out)                       # the kept everyday branches still sign in
            self.assertTrue(os.path.exists(os.path.join(home, 'everyday-0-0.json')))
            code, out = self.run_cli(*base, *seeds2, 'swap-all', '2')
            self.assertEqual(code, 0, out)
            self.assertEqual(sorted(f for f in os.listdir(home) if f.startswith('everyday-')), ['everyday-0-1.json'])
            for r in (ra, rb):
                (a,) = r.accounts.values()
                self.assertEqual(a['swap_sequence'], 1)
                self.assertEqual(a['generation'], 1)
                self.assertEqual(a['keys'][1]['curve'], K.owner_pubkey(K.bip39_seed(new), 0, r.context).hex())
            code, out = self.run_cli(*base, *seeds2, '--url', ub, 'signin', 'b.example')
            self.assertEqual(code, 0, out)
            code, out = self.run_cli(*base, *seeds2, '--url', ub, 'contact', 'b.example', 'me@example.org', '1')
            self.assertEqual(code, 0, out)
            # a second swap of the same seed has nothing to change: nothing lacks it
            code, out = self.run_cli(*base, *seeds2, 'swap-all', '2')
            self.assertEqual(code, 0, out)
            self.assertIn('a.example already has the swap', out)
            self.assertIn('every recognizer in the list (2) has the swap of seed 2', out)

    def test_find_replaces_a_key_that_is_not_certainly_ones_own(self):
        rec, url = self.serve('a.example')
        me, thief = K.new_mnemonic(), SoftwareHolder(new_seed())
        account = rec.signup(thief.signup(rec.info(), 'a.example'))['account']
        curve, hash_pk = SoftwareHolder(K.bip39_seed(me))._slot_keys('a.example', 1)
        st = P.swap_statement(1, curve, hash_pk, 1)
        self.assertTrue(rec.swap({'account': account, 'slot': 1, 'curve': curve.hex(), 'hash': hash_pk.hex(), 'sequence': 1,
                                  'sigs': thief._sigs(thief._owner_sign('a.example', [1], st))})['ok'])
        with tempfile.TemporaryDirectory() as home:
            base = ['--home', home, '--store', 'files', '--software-seed', me, '--url', url]
            err = io.StringIO()
            with contextlib.redirect_stdout(err), contextlib.redirect_stderr(err):
                self.assertEqual(cli.main([*base, 'find', 'a.example']), 1)
            self.assertIn('the everyday key is not from your seeds', err.getvalue())
            self.assertIn(account, err.getvalue())
            real = rec.replace
            rec.replace = lambda body: {'ok': False, 'error': 'not now'}
            code, out = self.run_cli(*base, 'find', 'a.example', '--account', account)
            self.assertEqual(code, 1, out)
            self.assertNotIn(account, self.run_cli(*base[:-2], 'recognizers')[1])       # nothing is kept of it
            rec.replace = real
            code, out = self.run_cli(*base, 'find', 'a.example', '--account', account)
            self.assertEqual(code, 0, out)
            self.assertIn('It is replaced now', out)
            self.assertEqual(self.run_cli(*base, 'signin', 'a.example')[0], 0)
        self.assertFalse(rec.signin(thief.signin(rec.info(), 'a.example'))['ok'])

    def test_find_on_a_new_computer(self):
        with tempfile.TemporaryDirectory() as home, tempfile.TemporaryDirectory() as home2:
            ra, ua = self.serve('a.example')
            m = [K.new_mnemonic() for _ in range(3)]
            seeds = [x for mm in m for x in ('--software-seed', mm)]
            self.assertEqual(self.run_cli('--home', home, '--store', 'files', *seeds, '--url', ua, 'signup',
                                          'a.example')[0], 0)
            (account,) = ra.accounts
            base = ['--home', home2, '--store', 'files']
            code, out = self.run_cli(*base, *seeds, '--url', ua, 'find', 'a.example')
            self.assertEqual(code, 0, out)
            self.assertIn(f'found account {account}: 3 seeds, 2 needed', out)
            code, out = self.run_cli(*base, *seeds, 'recognizers')
            self.assertIn('a.example', out)
            # the new computer works at once
            code, out = self.run_cli(*base, *seeds, '--url', ua, 'contact', 'a.example', 'me@example.org', '1')
            self.assertEqual(code, 0, out)
            self.assertEqual(ra.accounts[account]['contact'], 'me@example.org')
            # a seed replaced there later goes above the everyday generation the account is at, not this computer's
            ra.accounts[account]['generation'] = 5
            home3 = tempfile.mkdtemp()
            base3 = ['--home', home3, '--store', 'files', '--name', 'n']
            self.assertEqual(self.run_cli(*base3, *seeds, '--url', ua, 'find', 'a.example')[0], 0)
            changed = [*seeds[:-1], K.new_mnemonic()]
            code, out = self.run_cli(*base3, *changed, 'swap-all', '3')
            self.assertEqual(code, 0, out)
            self.assertEqual(ra.accounts[account]['generation'], 6)
            # another account with this holder's key in a slot, and no other: not taken, and the list is shown
            rb, ub = self.serve('b.example')
            theirs = [K.new_mnemonic() for _ in range(2)]
            self.assertEqual(self.run_cli('--home', tempfile.mkdtemp(), '--store', 'files',
                                          '--software-seed', m[0], '--software-seed', theirs[0],
                                          '--software-seed', theirs[1], '--url', ub, 'signup', 'b.example')[0], 0)
            (theirs_id,) = rb.accounts
            # the stranger's account names this holder's slot 1 key (public) in its slot 1: so it is found by it
            code, out = self.run_cli(*base, *seeds, '--url', ub, 'find', 'b.example')
            self.assertEqual(code, 1, out)
            self.assertIn(theirs_id, out)
            self.assertNotIn('b.example', self.run_cli(*base, *seeds, 'recognizers')[1])
            # a context the server is not: refused before anything is asked
            code, out = self.run_cli(*base, *seeds, '--url', ub, 'find', 'a.example')
            self.assertEqual(code, 1, out)

    def test_swap_all_names_every_recognizer_that_still_lacks_the_swap(self):
        with tempfile.TemporaryDirectory() as home:
            ra, ua = self.serve('a.example')
            rb, ub = self.serve('b.example')
            rc, uc = self.serve('c.example')
            m = [K.new_mnemonic() for _ in range(3)]
            seeds = [x for mm in m for x in ('--software-seed', mm)]
            label = hashlib.sha256(b''.join(K.bip39_seed(x) for x in m)).hexdigest()[:8]
            base = ['--home', home, '--store', 'files']
            for ctx, url in (('a.example', ua), ('b.example', ub), ('c.example', uc)):
                self.assertEqual(self.run_cli(*base, *seeds, '--url', url, 'signup', ctx)[0], 0)
            # b is not in the list by url, c is out of reach
            name = os.path.join(home, f'protocol-software-0-{label}.json')
            with open(name) as f:
                state = json.load(f)
            del state['recognizers']['b.example']['url']
            state['recognizers']['c.example']['url'] = 'http://127.0.0.1:9'
            with open(name, 'w') as f:
                json.dump(state, f)
            new = K.new_mnemonic()
            seeds2 = ['--software-seed', m[0], '--software-seed', new, '--software-seed', m[2], '--name', label]
            code, out = self.run_cli(*base, *seeds2, 'swap-all', '2')
            self.assertEqual(code, 1, out)
            self.assertIn('2 of 3 recognizers in the list still lack the swap of seed 2', out)
            self.assertRegex(out, r'  b\.example  \(not tried: no url\)')
            self.assertRegex(out, r'  c\.example  \(not done\)')
            self.assertNotIn('  a.example  (', out)
            self.assertIn('Keep the old seed of slot 2', out)
            self.assertNotIn('can be removed', out)
            self.assertNotIn('safe', out.lower())
            (a,) = ra.accounts.values()
            self.assertEqual(a['swap_sequence'], 1)
            # all reachable now: nothing lacks it, and the old seed can go
            with open(name) as f:
                state = json.load(f)
            state['recognizers']['b.example']['url'] = ub
            state['recognizers']['c.example']['url'] = uc
            with open(name, 'w') as f:
                json.dump(state, f)
            code, out = self.run_cli(*base, *seeds2, 'swap-all', '2')
            self.assertEqual(code, 0, out)
            self.assertIn('every recognizer in the list (3) has the swap of seed 2', out)
            self.assertIn('can be removed on the device', out)
            self.assertNotIn('still lack', out)

    def test_grow_all(self):
        with tempfile.TemporaryDirectory() as home:
            recs = {c: self.serve(c) for c in ('a.example', 'b.example', 'c.example')}
            m = [K.new_mnemonic() for _ in range(3)]
            base = ['--home', home, '--store', 'files', '--name', 'g']
            one, three = ['--software-seed', m[0]], [x for mm in m for x in ('--software-seed', mm)]
            for c, (_, url) in recs.items():
                self.assertEqual(self.run_cli(*base, *one, '--url', url, 'signup', c)[0], 0)
            self.assertIn('0 of 0', self.run_cli(*base, *one, 'grow-all')[1])
            name = os.path.join(home, 'protocol-software-0-g.json')
            with open(name) as f:
                state = json.load(f)
            state['recognizers']['b.example']['url'] = 'http://127.0.0.1:9'      # out of reach at first
            with open(name, 'w') as f:
                json.dump(state, f)
            self.assertEqual(self.run_cli(*base, *three, '--url', recs['a.example'][1], 'grow', 'a.example')[0], 0)
            code, out = self.run_cli(*base, *three, 'grow-all')
            self.assertEqual(code, 1, out)
            self.assertIn('1 of 2 accounts moved', out)
            self.assertRegex(out, r'still to move: b\.example  \(not done\)')
            for c, (rec, url) in recs.items():
                self.assertEqual(self.run_cli(*base, *three, '--url', url, 'signin', c)[0], 0, c)
                (acct,) = rec.accounts.values()
                self.assertEqual(len(acct['keys']), 1 if c == 'b.example' else 3)
            code, out = self.run_cli(*base, *three, '--url', recs['b.example'][1], 'contact', 'b.example', 'x@y.example', '1')
            self.assertEqual(code, 1, out)
            self.assertIn('moved', out)
            self.assertEqual(self.run_cli(*base, *three, '--url', recs['b.example'][1], 'grow', 'b.example')[0], 0)
            self.assertEqual(self.run_cli(*base, *three, 'grow-all')[0], 0)
            with open(name) as f:
                self.assertEqual({c: r['url'].rpartition(':')[0] for c, r in json.load(f)['recognizers'].items()},
                                 dict.fromkeys(recs, 'http://127.0.0.1'))
            with self.assertRaises(SystemExit):        # a move from the device: not possible
                self.run_cli(*base, '--url', recs['a.example'][1], 'move', 'a.example')

    def test_swap_and_swap_all_for_one_seed_and_n_of_n(self):
        for count in (1, 2):
            with self.subTest(seeds=count), tempfile.TemporaryDirectory() as home:
                ra, ua = self.serve('a.example')
                m = [K.new_mnemonic() for _ in range(count)]
                seeds = [x for mm in m for x in ('--software-seed', mm)]
                label = hashlib.sha256(b''.join(K.bip39_seed(x) for x in m)).hexdigest()[:8]
                base = ['--home', home, '--store', 'files']
                self.assertEqual(self.run_cli(*base, *seeds, '--url', ua, 'signup', 'a.example')[0], 0)
                new = K.new_mnemonic()
                seeds2 = ['--software-seed', new] + [x for mm in m[1:] for x in ('--software-seed', mm)]
                seeds2 += ['--name', label]
                # the replaced seed is a signer: without it (not kept) nothing can sign
                code, out = self.run_cli(*base, *seeds2, 'swap-all', '1')
                self.assertEqual(code, 1, out)
                self.assertIn('a.example  (not done)', out)
                code, out = self.run_cli(*base, *seeds2, '--old-seed', f'1={m[0]}', 'swap-all', '1')
                self.assertEqual(code, 0, out)
                self.assertIn('has the swap of seed 1', out)
                (a,) = ra.accounts.values()
                self.assertEqual(a['keys'][0]['curve'], K.owner_pubkey(K.bip39_seed(new), 0, 'a.example').hex())

    def test_swap_one_context_and_failures_are_reported(self):
        with tempfile.TemporaryDirectory() as home:
            ra, ua = self.serve('a.example')
            m = [K.new_mnemonic() for _ in range(2)]
            seeds = [x for mm in m for x in ('--software-seed', mm)]
            base = ['--home', home, '--store', 'files']
            self.assertEqual(self.run_cli(*base, *seeds, '--url', ua, 'signup', 'a.example')[0], 0)
            label = hashlib.sha256(b''.join(K.bip39_seed(x) for x in m)).hexdigest()[:8]
            new = K.new_mnemonic()
            old = f'1={m[0]}'
            seeds2 = ['--software-seed', new, '--software-seed', m[1], '--name', label]
            # 2 of 2: the replaced seed is needed to sign its own swap
            code, out = self.run_cli(*base, *seeds2, '--url', ua, 'swap', 'a.example', '1')
            self.assertEqual(code, 1, out)
            self.assertIn('refused', out)
            code, out = self.run_cli(*base, *seeds2, '--old-seed', old, '--url', ua, 'swap', 'a.example', '1')
            self.assertEqual(code, 0, out)
            (a,) = ra.accounts.values()
            self.assertEqual(a['swap_sequence'], 1)
            code, out = self.run_cli(*base, *seeds2, '--url', ua, 'signin', 'a.example')
            self.assertEqual(code, 0, out)
            # one seed, one recognizer, no list entry: swap-all has nothing to do
            with self.assertRaises(SystemExit):
                self.run_cli('--home', tempfile.mkdtemp(), '--store', 'files', '--software-seed', K.new_mnemonic(),
                             'swap-all', '1')


if __name__ == '__main__':
    unittest.main()
