"""The recognizer protocol (docs/PROTOCOL.md): stories with a software holder against
the reference recognizer, over HTTP too, and with a device when DEVICE is set.

  python3 -m unittest tests.test_protocol
  DEVICE=tcp:localhost:30121 python3 -m unittest tests.test_protocol    (adds the device story; debug build)
"""

import copy
import hashlib
import http.server
import json
import os
import tempfile
import threading
import time
import unittest
from unittest import mock
from unittest.mock import patch

from authority import hashsig
from authority import keys as K
from authority import protocol as P
from authority import recognizer as R
from authority import transport
from authority.holder import DeviceHolder, HolderError, SoftwareHolder
from authority.recognizer import Recognizer
from authority.message import message_hash
from authority.secp import schnorr_sign, schnorr_verify, xonly_pubkey
from authority.server import Client, make_server

CTX = 'shop.example'
MNEMONIC = 'abandon ' * 11 + 'about'
SEED = K.bip39_seed(MNEMONIC)


class Clock:
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t


def with_sig(body, **fields):
    """The body with the first signature's fields changed (a field set to None is dropped)."""
    sig = {k: v for k, v in dict(body['sigs'][0], **fields).items() if v is not None}
    return dict(body, sigs=[sig] + body['sigs'][1:])


def flip(hexstr):
    """Corrupt one byte, keep the length."""
    return ('0' if hexstr[0] != '0' else '1') + hexstr[1:]


class Base(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.rec = Recognizer(CTX, now=self.clock)
        self.h = SoftwareHolder(SEED)

    def info(self):
        return self.rec.info()

    def signup(self, h=None):
        r = self.rec.signup((h or self.h).signup(self.info(), CTX))
        self.assertEqual(r, {'ok': True, 'account': (h or self.h)._account_id(CTX)})

    def refused(self, r, reason=None):
        self.assertFalse(r['ok'], r)
        if reason:
            self.assertIn(reason, r['error'])

    def acct(self, h=None):
        return self.rec.accounts[(h or self.h)._account_id(CTX)]


class Basics(Base):
    def test_a_disk_that_is_full(self):
        """What could not be written down did not happen, whatever is written after it."""
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, 'accounts.json')
            rec = Recognizer(CTX, path, now=self.clock)
            with patch('os.replace', side_effect=OSError(28, 'full')):
                self.refused(rec.signup(self.h.signup(rec.info(), CTX)))
            self.assertEqual(rec.accounts, {})
            self.assertTrue(rec.signup(self.h.signup(rec.info(), CTX))['ok'])
            before = json.loads(json.dumps(rec.accounts))
            body = self.h.replace(rec.info(), CTX, 1)
            with patch('os.replace', side_effect=OSError(28, 'full')):
                self.refused(rec.replace(body))
            self.assertEqual(rec.accounts, before)
            self.assertTrue(rec.replace(body)['ok'])
            self.assertEqual(Recognizer(CTX, path).accounts, rec.accounts)

    def test_signup_then_signin(self):
        self.signup()
        a = self.acct()
        self.assertEqual(a['everyday'], K.everyday_pubkey(SEED, 0, 0, CTX).hex())
        self.assertEqual(self.rec.signin(self.h.signin(self.info(), CTX)),
                         {'ok': True, 'account': self.h._account_id(CTX), 'generation': 0})

    def test_random_mnemonic(self):
        m = K.new_mnemonic()
        self.assertTrue(K.mnemonic_valid(m))
        h = SoftwareHolder(K.bip39_seed(m))
        self.signup(h)
        self.assertTrue(self.rec.signin(h.signin(self.info(), CTX))['ok'])

    def test_duplicate_signup(self):
        self.signup()
        self.refused(self.rec.signup(self.h.signup(self.info(), CTX)), 'exists')

    def test_two_accounts(self):
        other = SoftwareHolder(K.bip39_seed(K.new_mnemonic()))
        self.signup()
        self.signup(other)
        self.assertEqual(len(self.rec.accounts), 2)

    def test_signin_unknown_account(self):
        self.refused(self.rec.signin(self.h.signin(self.info(), CTX)), 'unknown account')

    def test_the_challenge_comes_first(self):
        """Without a good one nobody learns whether an account exists, and a refused request has used it up"""
        body = self.h.signin(self.info(), CTX)
        self.refused(self.rec.signin(dict(body, challenge='00' * 16)), 'unknown challenge')
        self.refused(self.rec.signin(body), 'unknown account')
        self.refused(self.rec.signin(body), 'unknown challenge')
        up = self.h.signup(self.info(), CTX)
        self.refused(self.rec.signup(dict(up, keys=None)), '1 to 15 key pairs')
        self.refused(self.rec.signup(up), 'unknown challenge')

    def test_what_a_body_may_be(self):
        deep = lambda n: '[' * n + ']' * n
        for good in ('{}', '{"a":1}', ' {"a" : [ 1 , "x" , null, true ] }\n', '{"a":"\\ud83d\\ude00"}', deep(16), json.dumps([0] * 999),
                     json.dumps({str(i): 0 for i in range(64)}), '{"a":18446744073709551615}'):
            self.assertEqual(P.read_body(good), json.loads(good), good[:60])
            self.assertEqual(P.read_body(good.encode()), json.loads(good), good[:60])
        for bad in ('', '{', '{"a":1,"a":1}', '{"a":1,"\\u0061":2}', '{"x":{"a":1,"a":1}}', '{"a":NaN}', '{"a":Infinity}', '{"a":-Infinity}',
                    '{"a":01}', '{"a":+1}', "{'a':1}", '{"a":1,}', '{"a":"\\ud800"}', '{"\\udc00":1}', '\ufeff{}', '{"a":"\n"}', '{} {}',
                    deep(17), deep(100000), json.dumps([0] * 1000), json.dumps({str(i): 0 for i in range(65)})):
            self.assertIsNone(P.read_body(bad), bad[:60])
        for bad in (b'\xff', b'{"a":"\xc3"}', '{}'.encode('utf-16')):
            self.assertIsNone(P.read_body(bad), bad)
        for other in ('-0', '-1', '1.0', '1e0', '1E2', '99999999999999999999999', '9' * 5000):
            n = P.read_body('{"n":%s}' % other)['n']
            with self.assertRaises(P.ProtocolError, msg=other[:30]):
                P.int_field(n, -10, 2**63)

    def test_challenge_single_use(self):
        self.signup()
        body = self.h.signin(self.info(), CTX)
        self.assertTrue(self.rec.signin(body)['ok'])
        self.refused(self.rec.signin(body), 'unknown challenge')

    def test_challenge_expires(self):
        self.signup()
        body = self.h.signin(self.info(), CTX)
        self.clock.t += P.CHALLENGE_TTL + 1
        self.refused(self.rec.signin(body), 'expired')
        body = self.h.signin(self.info(), CTX)
        self.clock.t += P.CHALLENGE_TTL
        self.assertTrue(self.rec.signin(body)['ok'])

    def test_unknown_challenge(self):
        self.signup()
        body = self.h.signin(self.info(), CTX)
        given = bytes.fromhex(body['challenge'])
        for made_up in (os.urandom(16), bytes(16), *(bytes(x ^ (i == n) for i, x in enumerate(given)) for n in range(16))):
            self.refused(self.rec.signin(dict(body, challenge=made_up.hex())), 'unknown challenge')
        other = Recognizer(CTX, now=self.clock).info()['challenge']         # another program's, or this one's before it began again
        self.refused(self.rec.signin(dict(body, challenge=other)), 'unknown challenge')
        self.assertTrue(self.rec.signin(body)['ok'])

    def test_a_flood_of_requests_pushes_nobody_out(self):
        self.signup()
        body = self.h.signin(self.info(), CTX)
        given = {self.rec.info()['challenge'] for _ in range(20000)}
        self.assertGreater(len(given), 19990)
        self.assertEqual(len(self.rec.answered), 1)                 # the sign-up's: only what came back is kept
        self.assertTrue(self.rec.signin(body)['ok'])
        self.clock.t += P.CHALLENGE_TTL + R.BACK_MAX + 2
        self.rec.signin(self.h.signin(self.info(), CTX))
        self.assertEqual(len(self.rec.answered), 1)                 # and that only while it could be sent again

    def test_challenge_single_use_when_the_clock_is_set_back(self):
        """Whatever the clock does, an answer counts once, and people can go on signing in."""
        self.signup()
        for moves in ((400, -400), (300, -300), (300, -301), (601, -601), (700, -300), (900, -600), (10 ** 6, -10 ** 6), (400, -200, -200),
                      (250, -150, 100, -150, -150), (400, -300, 400, -500), (2, -2), (-400,), (-300, 300), (-301, 301)):
            with self.subTest(moves=moves):
                self.clock.t += 10 ** 7
                first = self.h.signin(self.info(), CTX)
                self.assertTrue(self.rec.signin(first)['ok'])
                for by in (*moves, *[100] * 8):         # and on, past the time it was at
                    self.clock.t += by
                    self.assertTrue(self.rec.signin(self.h.signin(self.info(), CTX))['ok'])
                    self.refused(self.rec.signin(first))

    def test_the_clock_is_set_back_a_little(self):
        """As a time server does it: nobody has to begin again for that."""
        self.signup()
        body = self.h.signin(self.info(), CTX)
        self.clock.t += 60
        self.info()
        self.clock.t -= 30
        self.assertTrue(self.rec.signin(body)['ok'])

    def test_challenges_of_one_second(self):
        """The random part is short, and two visitors never get the same one."""
        with mock.patch.object(R.os, 'urandom', side_effect=[b'aaaa', b'aaaa', b'aaaa', b'bbbb', b'aaaa', b'aaaa']), \
                mock.patch.object(R, 'SECOND_MAX', 2):
            given = [self.info()['challenge'] for _ in range(2)]
            self.assertNotEqual(*given)
            self.assertTrue(self.info()['challenge'])       # more than are remembered: nobody is refused
            self.clock.t += 1
            self.assertNotIn(self.info()['challenge'], given)

    def test_signup_challenge_single_use(self):
        body = self.h.signup(self.info(), CTX)
        self.assertTrue(self.rec.signup(body)['ok'])
        self.refused(self.rec.signup(body))

    def test_wrong_context_refused_by_holder(self):
        other = Recognizer('evil.example', now=self.clock)
        with self.assertRaises(HolderError):
            self.h.signup(other.info(), CTX)
        with self.assertRaises(HolderError):
            self.h.signin({'context': CTX, 'challenge': '00' * 16}, 'shop.example.evil')
        with self.assertRaises(HolderError):
            self.h.signup({'challenge': '00' * 16}, CTX)
        with self.assertRaises(HolderError):
            self.h.signup({'context': 'Bad Context', 'challenge': '00' * 16}, 'Bad Context')
        self.assertEqual(self.h.chains, {})

    def test_other_context_signature_refused(self):
        # a signature made for another context does not verify here
        other = Recognizer('evil.example', now=self.clock)
        body = self.h.signup(other.info(), 'evil.example')
        body['challenge'] = self.info()['challenge']
        self.refused(self.rec.signup(body))

    def test_tampered_signup(self):
        info = self.info()
        good = self.h.signup(info, CTX)
        bad_keys = lambda f: [dict(good['keys'][0], **{f: flip(good['keys'][0][f])})]      # noqa: E731
        for field, bad in (('everyday', flip(good['everyday'])), ('generation', 1),
                           ('keys', bad_keys('curve')), ('keys', bad_keys('hash'))):
            body = dict(good, **{field: bad})
            body['challenge'] = self.rec.info()['challenge']
            self.refused(self.rec.signup(body))
        self.assertEqual(self.rec.accounts, {})

    def test_each_owner_half_alone_is_not_enough(self):
        good = self.h.signup(self.info(), CTX)
        other = SoftwareHolder(K.bip39_seed(K.new_mnemonic()))
        info = self.info()
        mine = self.h.signup(info, CTX)
        theirs = other.signup(info, CTX)
        for name, body in (
                ('bad curve sig', with_sig(mine, sig=flip(mine['sigs'][0]['sig']))),
                ('bad hash sig', with_sig(mine, hash_sig=flip(mine['sigs'][0]['hash_sig']))),
                ('other curve sig', with_sig(mine, sig=theirs['sigs'][0]['sig'])),
                ('other hash sig', with_sig(mine, hash_sig=theirs['sigs'][0]['hash_sig'])),
                ('missing curve sig', with_sig(mine, sig=None)),
                ('missing hash sig', with_sig(mine, hash_sig=None)),
                ('empty hash sig', with_sig(mine, hash_sig='')),
                ('zero curve sig', with_sig(mine, sig='00' * 64)),
                ('no sigs', dict(mine, sigs=[])),
                ('no slot', with_sig(mine, slot=None))):
            with self.subTest(name):
                self.refused(self.rec.signup(dict(body, challenge=mine['challenge'])))
                self.rec.answered.clear()       # so that each is refused for its own fault
        self.assertEqual(self.rec.accounts, {})
        self.assertTrue(self.rec.signup(mine)['ok'])
        self.assertEqual(good['keys'], mine['keys'])

    def test_relayed_signup_cannot_swap_the_hash_key(self):
        """Someone relaying a sign-up keeps the curve signature and attaches
        their own hash key, with a valid hash signature over the same text."""
        mine = self.h.signup(self.info(), CTX)
        theirs = K.owner_hash_key(K.bip39_seed(K.new_mnemonic()), 0, CTX)
        statement = P.signup_statement(K.key_set([(bytes.fromhex(mine['keys'][0]['curve']), theirs.public)], 1),
                                       bytes.fromhex(mine['everyday']), mine['generation'],
                                       bytes.fromhex(mine['challenge']))
        forged = hashsig.sign(theirs, message_hash(CTX, statement), os.urandom(16))
        # their key set and their hash signature, with my curve signature (made over my key set's statement)
        self.refused(self.rec.signup(dict(mine, keys=[dict(mine['keys'][0], hash=theirs.public.hex())],
                                          sigs=[dict(mine['sigs'][0], hash_sig=forged.hex())])))
        self.assertEqual(self.rec.accounts, {})

    def test_malformed_never_raises(self):
        self.signup()
        for name in P.REQUESTS:
            for body in (None, [], 'x', 7, {}, {'account': 5}, {'account': 'zz' * 32}, {'account': None, 'value': {}},
                         {'keys': 5}, {'keys': [None]}, {'account': '00' * 32, 'sigs': 5}):
                self.refused(self.rec.handle(name, body))
        self.refused(self.rec.handle('nope', {}))
        good = self.h.signin(self.info(), CTX)
        for field in good:
            for bad in (None, 3, [], {}, True, '', 'G' * 64):
                self.refused(self.rec.signin(dict(good, **{field: bad})))
        sbody = self.h.set_contact(self.info(), CTX, 'a@b.example', 1)
        for bad in (None, 3, {}, True, '', [None], [3], [{}], [{'slot': 'x'}], [dict(sbody['sigs'][0], slot=True)],
                    [dict(sbody['sigs'][0], sig=None)], [dict(sbody['sigs'][0], hash_sig=3)]):
            self.refused(self.rec.contact(dict(sbody, sigs=bad)))
        body = self.h.set_contact(self.info(), CTX, 'a@b.example', 1)
        for bad in ('has space', '', 7, None, 'x' * 600, 'ü'):
            self.refused(self.rec.contact(dict(body, address=bad)))
        for bad in (True, -1, 1.5, '1', 2**70):
            self.refused(self.rec.contact(dict(body, sequence=bad)))

    def test_bad_context_for_recognizer(self):
        with self.assertRaises(ValueError):
            Recognizer('Bad Context')


class ByEverydayKey(Base):
    """Sign-in from a computer or phone that never saw the account made."""

    def test_names_no_account(self):
        self.signup()
        body = SoftwareHolder(SEED).signin(self.info(), CTX)
        self.assertEqual(sorted(body), ['challenge', 'everyday', 'sig'])
        self.assertEqual(self.rec.signin(body)['account'], self.h._account_id(CTX))
        self.refused(self.rec.signin(body), 'unknown challenge')        # once only

    def test_somebody_elses(self):
        self.signup()
        other = SoftwareHolder(b'\x07' * 32)
        self.refused(self.rec.signin(other.signin(self.info(), CTX)), 'unknown account')
        self.refused(self.rec.signin(dict(other.signin(self.info(), CTX), everyday=self.acct()['everyday'])), 'bad signature')
        for bad in (None, 5, '', 'zz' * 32, 'ab' * 31):
            self.refused(self.rec.signin({'everyday': bad, 'challenge': self.info()['challenge'], 'sig': '00' * 64}))

    def test_no_two_accounts_with_one_key(self):
        """Or a sign-in could end in an account that somebody else made with the key."""
        self.signup()
        thief = SoftwareHolder(b'\x07' * 32)
        taken = self.acct()['everyday']
        with patch.object(thief, '_everyday_branches', self.h._everyday_branches):
            self.refused(self.rec.signup(thief.signup(self.info(), CTX)), 'has that everyday key')
        self.assertTrue(self.rec.signup(thief.signup(self.info(), CTX))['ok'])
        sigs = thief._sign_hash(CTX, [1], K.replace_hash(CTX, 1, bytes.fromhex(taken)))
        body = {'account': thief._account_id(CTX), 'generation': 1, 'everyday': taken, 'sigs': thief._sigs(sigs)}
        self.refused(self.rec.replace(thief.prove(CTX, self.h._everyday_branches(), body)), 'has that everyday key')
        self.assertEqual(len(self.rec.accounts), 2)


def everyday_secret(generation: int = 0, context: str = CTX) -> bytes:
    return K.everyday_seckey_from_branches([K.everyday_branch(SEED, 0, generation)], context)


class EverydayKey(Base):
    """A new everyday key is registered only by somebody who has it (docs/PROTOCOL.md section 5)."""
    OTHER = 'other.example'

    def setUp(self):
        super().setUp()
        self.stranger = SoftwareHolder(b'\x07' * 32)
        self.everyday = everyday_secret()

    def taken(self, h=None, ctx=CTX, rec=None, to=None, generation=0):
        """What the stranger can make for themselves with an everyday key of which they only saw the public half: a sign-up,
        without the proof."""
        s, info = self.stranger, (rec or self.rec).info()
        public, challenge = to or xonly_pubkey(self.everyday), bytes.fromhex(info['challenge'])
        pairs = s._all_keys(ctx)
        keys = K.key_set(pairs, 1)
        sigs = s._owner_sign(ctx, [1], P.signup_statement(keys, public, generation, challenge))
        return {'keys': [{'curve': c.hex(), 'hash': k.hex()} for c, k in pairs], 'threshold': 1, 'everyday': public.hex(),
                'generation': generation, 'challenge': info['challenge'], 'sigs': s._sigs(sigs)}

    def test_a_stranger_comes_first(self):
        """They saw somebody's public everyday key, in a log say, and sign up with it before that person does."""
        self.refused(self.rec.signup(self.taken()))
        self.assertEqual(self.rec.accounts, {})
        self.signup()                                               # and the person whose key it is gets their account
        body = self.h.signin(self.info(), CTX)
        r = self.rec.signin({'everyday': self.acct()['everyday'], **{k: body[k] for k in ('challenge', 'sig')}})
        self.assertEqual((r['ok'], r.get('account')), (True, self.h._account_id(CTX)))

    def test_a_stranger_who_has_an_account(self):
        """The same with a replacement and with a move."""
        s = self.stranger
        self.signup(s)
        taken, account = xonly_pubkey(self.everyday), s._account_id(CTX)
        sigs = s._sigs(s._sign_hash(CTX, [1], K.replace_hash(CTX, 1, taken)))
        self.refused(self.rec.replace({'account': account, 'generation': 1, 'everyday': taken.hex(), 'sigs': sigs}))
        to = SoftwareHolder(b'\x08' * 32)
        old, pairs = K.key_set_of(self.acct(s)), to._all_keys(CTX)
        statement = P.move_statement(old, K.key_set(pairs, 1), taken, 1, 1)
        self.refused(self.rec.move({
            'account': account, 'keys': [{'curve': c.hex(), 'hash': k.hex()} for c, k in pairs], 'threshold': 1, 'everyday': taken.hex(),
            'generation': 1, 'sequence': 1, 'sigs': s._sigs(s._owner_sign(CTX, [1], statement)),
            'new_sigs': to._sigs(to._owner_sign(CTX, [1], statement))}))
        self.assertEqual(self.acct(s)['generation'], 0)
        self.signup()

    def requests(self, h=None):
        """{name: (a good body, the everyday private key that has to prove itself, the account, what the owner keys sign)}, for
        an account that is there and the same generation in all."""
        h = h or SoftwareHolder(SEED)
        up = h.signup(self.info(), CTX)
        account = bytes.fromhex(h._account_id(CTX))
        old = K.key_set_of(up)
        replace = h.replace(self.info(), CTX, 1)
        h2 = SoftwareHolder(SEED)
        h2.known[CTX] = dict(h.known[CTX], generation=0)
        to = SoftwareHolder([SEED, b'\x08' * 32], threshold=2)
        move = h2.move(self.info(), CTX, to, 1)
        return {
            'signup': (up, self.everyday, account, message_hash(CTX, P.signup_statement(
                old, bytes.fromhex(up['everyday']), 0, bytes.fromhex(up['challenge'])))),
            'replace': (replace, everyday_secret(1), account, K.replace_hash(CTX, 1, bytes.fromhex(replace['everyday']))),
            'move': (move, K.everyday_seckey_from_branches(to._everyday_branches(1), CTX), account, message_hash(CTX, P.move_statement(
                old, K.key_set_of(move), bytes.fromhex(move['everyday']), 1, move['sequence']))),
        }

    def test_what_is_signed(self):
        """The bytes, by the document."""
        for name, (body, key, account, h) in self.requests().items():
            with self.subTest(name):
                tag = hashlib.sha256(b'authority/v0/everyday-proof').digest()
                proof = hashlib.sha256(tag + tag + account + h).digest()
                self.assertTrue(schnorr_verify(proof, xonly_pubkey(key), bytes.fromhex(body['everyday_sig'])))
                self.assertEqual(xonly_pubkey(key).hex(), body['everyday'])

    def test_no_two_of_them_are_the_same(self):
        """What the owner keys sign is another hash in each request and at each site, for the same account, key and number."""
        key, account, n = xonly_pubkey(self.everyday), self.h._account_id(CTX), bytes(16)
        account = bytes.fromhex(account)
        for generation in (0, 1, 5):
            hashes = [h for ctx in (CTX, self.OTHER) for h in (
                message_hash(ctx, P.signup_statement(account, key, generation, n)), K.replace_hash(ctx, generation, key),
                message_hash(ctx, P.move_statement(account, account, key, generation, 1)), message_hash(ctx, P.signin_statement(n)))]
            self.assertEqual(len(set(hashes)), 8)
            self.assertEqual(len({K.proof_hash(account, h) for h in hashes} | set(hashes)), 16)

    def test_every_other_signature_is_refused(self):
        kinds = ('signup', 'replace', 'move')
        good = self.requests()
        elsewhere = everyday_secret(0, self.OTHER)
        for name in kinds:
            body, key, account, h = good[name]
            other_site = {
                'signup': lambda b: message_hash(self.OTHER, P.signup_statement(account, bytes.fromhex(b['everyday']), 0,
                                                                                bytes.fromhex(b['challenge']))),
                'replace': lambda b: K.replace_hash(self.OTHER, 1, bytes.fromhex(b['everyday'])),
                'move': lambda b: message_hash(self.OTHER, P.move_statement(account, K.key_set_of(b), bytes.fromhex(b['everyday']), 1,
                                                                            b['sequence']))}[name](body)

            def by(k, digest):
                return schnorr_sign(digest, k, os.urandom(32)).hex()
            wrong = {
                'another key': by(b'\x09' * 32, K.proof_hash(account, h)),
                'the owner key': by(K.owner_seckey(SEED, 0, CTX), K.proof_hash(account, h)),
                'the key at another site': by(elsewhere, K.proof_hash(account, h)),
                'another account': by(key, K.proof_hash(bytes(32), h)),
                'another site': by(key, K.proof_hash(account, other_site)),
                'a sign-in': by(key, message_hash(CTX, P.signin_statement(bytes.fromhex(self.info()['challenge'])))),
                'what the owner keys sign': by(key, h),
                **{f'a {k}': by(key, K.proof_hash(account, good[k][3])) for k in kinds if k != name},
            }
            if name != 'signup':
                wrong['the old everyday key'] = by(self.everyday, K.proof_hash(account, h))
            for why, sig in wrong.items():
                with self.subTest(name, by=why):
                    before = copy.deepcopy(self.rec.accounts)
                    self.rec.answered.clear()                       # so that each is refused for its own fault
                    self.refused(self.rec.handle(name, dict(body, everyday_sig=sig)), 'bad everyday signature')
                    self.assertEqual(self.rec.accounts, before)
            for sig in ('', '00', 'zz' * 64, 5, [], {}, '00' * 64):
                self.rec.answered.clear()
                self.refused(self.rec.handle(name, dict(body, everyday_sig=sig)))
            for old in ({k: v for k, v in body.items() if k != 'everyday_sig'}, dict(body, everyday_sig=None)):
                self.rec.answered.clear()
                r = self.rec.handle(name, old)
                self.refused(r, 'update')                           # and says what to do
                for word in ('unknown', 'malformed', 'bad'):
                    self.assertNotIn(word, r['error'])
            self.rec.answered.clear()
            if name == 'signup':
                self.assertTrue(self.rec.signup(body)['ok'])        # the account the other two are for
        for name in ('replace', 'move'):                            # and the good ones are good, each on the account as it was
            rec = Recognizer(CTX, now=self.clock)
            rec.accounts = copy.deepcopy(self.rec.accounts)
            self.assertTrue(rec.handle(name, good[name][0])['ok'], name)

    def test_the_proof_of_another_account(self):
        """The hash of a replacement names no account: the same person's proof would else fit somebody else's request."""
        s = self.stranger
        self.signup(s)
        mine = self.requests()['replace'][0]
        taken = bytes.fromhex(mine['everyday'])
        sigs = s._sigs(s._sign_hash(CTX, [1], K.replace_hash(CTX, 1, taken)))
        self.refused(self.rec.replace(dict(mine, account=s._account_id(CTX), sigs=sigs)), 'bad everyday signature')

    def test_a_record_from_before(self):
        """An account that signed up without the proof stays, and signs in, replaces and moves."""
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, 'accounts.json')
            rec = Recognizer(CTX, path, now=self.clock)
            self.assertTrue(rec.signup(self.h.signup(rec.info(), CTX))['ok'])
            with open(path) as f:
                kept = json.load(f)
            (a,) = kept['accounts'].values()
            self.assertRegex(a['signup'].pop('everyday_sig'), r'\A[0-9a-f]{128}\Z')
            with open(path, 'w') as f:
                json.dump(kept, f)
            rec = Recognizer(CTX, path, now=self.clock)
            self.assertTrue(rec.signin(self.h.signin(rec.info(), CTX))['ok'])
            self.assertTrue(rec.replace(self.h.replace(rec.info(), CTX, 1))['ok'])
            self.assertTrue(rec.signin(self.h.signin(rec.info(), CTX))['ok'])


class Move(Base):
    """An account goes to other keys, and another number of them."""
    SEEDS = [bytes([i]) * 64 for i in (11, 12, 13)]

    def body(self, to, **more):
        return self.h.move(self.info(), CTX, to, **more)

    def test_from_one_seed_to_three(self):
        self.signup()
        to = SoftwareHolder(self.SEEDS, threshold=2)
        account = self.h._account_id(CTX)
        self.assertTrue(self.rec.chain(self.h.register_chain(self.info(), CTX, 1, 10))['ok'])
        body = self.body(to)
        self.assertEqual(len(body['sigs']), 1)
        self.assertEqual(len(body['new_sigs']), 2)
        self.assertEqual(self.rec.move(body), {'ok': True})
        to.moved(CTX, body)
        self.assertEqual(list(self.rec.accounts), [account])
        self.assertEqual((self.acct()['threshold'], len(self.acct()['keys']), self.acct()['generation']), (2, 3, 1))
        # the new keys do everything, under the old name, and the old ones nothing
        self.assertEqual(self.rec.signin(to.signin(self.info(), CTX))['account'], account)
        self.assertTrue(self.rec.contact(to.set_contact(self.info(), CTX, 'me@mail.example', 1))['ok'])
        self.assertTrue(self.rec.chain(to.register_chain(self.info(), CTX, 2, 10))['ok'])
        self.refused(self.rec.signin(self.h.signin(self.info(), CTX)), 'bad signature')
        self.refused(self.rec.contact(self.h.set_contact(self.info(), CTX, 'thief@mail.example', 2)))
        self.refused(self.rec.signin_chain(self.h.signin_chain(self.info(), CTX)))
        self.refused(self.rec.move(body), 'grow')
        # and one set can move to the next, here with a seed that stays
        third = SoftwareHolder([self.SEEDS[0], b'\x21' * 64], threshold=1)
        body = to.move(self.info(), CTX, third)
        self.assertEqual(self.rec.move(body), {'ok': True})
        third.moved(CTX, body)
        self.assertTrue(self.rec.signin(third.signin(self.info(), CTX))['ok'])

    def test_both_sides_sign(self):
        self.signup()
        to, other = SoftwareHolder(self.SEEDS, threshold=2), SoftwareHolder(b'\x31' * 64)
        good = self.body(to)
        before = copy.deepcopy(self.rec.accounts)
        for change in ({'sigs': []}, {'new_sigs': []}, {'sigs': good['new_sigs']}, {'new_sigs': good['sigs'] * 2},
                       {'new_sigs': good['new_sigs'][:1]}, {'new_sigs': good['new_sigs'][:1] * 2}, {'threshold': 1}, {'threshold': 4},
                       {'threshold': 3}, {'keys': good['keys'][:2]}, {'keys': good['keys'][::-1]}, {'keys': good['keys'][:1] * 3},
                       {'keys': []}, {'everyday': good['keys'][0]['curve']}, {'everyday': '00' * 32}, {'generation': 2}, {'sequence': 2},
                       {'generation': 0}, {'generation': 17}, {'sequence': 0}, {'sequence': 1025}, {'account': '00' * 32}):
            self.refused(self.rec.move(dict(good, **change)))
        self.assertEqual(self.rec.accounts, before)
        for f in good:
            self.refused(self.rec.move({k: v for k, v in good.items() if k != f}))
        # somebody else's account does not take it, nor keys that sign nothing
        self.assertTrue(self.rec.signup(other.signup(self.info(), CTX))['ok'])
        self.refused(self.rec.move(dict(good, account=other._account_id(CTX))), 'bad owner signature')
        with patch.object(to, '_owner_sign', SoftwareHolder([bytes([i]) * 64 for i in (41, 42, 43)])._owner_sign):
            self.refused(self.rec.move(self.body(to)), 'bad owner signature')
        self.assertTrue(self.rec.move(good)['ok'])

    def test_one_that_was_held_back(self):
        """Signed with more of the old keys than were needed, it would else pass for their word once more are needed, and
        bring back a set that fewer open."""
        five = [bytes([i]) * 64 for i in range(21, 26)]
        self.h = SoftwareHolder(five[:3], threshold=2)
        self.signup()
        account = self.h._account_id(CTX)
        old = K.key_set_of(self.rec.accounts[account])
        pairs, everyday, sigs = self.h._move_signed(CTX, old, 5, 9, [1, 2, 3])
        held = {'account': account, 'keys': [{'curve': c.hex(), 'hash': h.hex()} for c, h in pairs], 'threshold': 2,
                'everyday': everyday.hex(), 'generation': 5, 'sequence': 9, 'sigs': self.h._sigs(sigs), 'new_sigs': self.h._sigs(sigs[:2])}
        more = SoftwareHolder(five, threshold=3)
        self.assertTrue(self.rec.move(self.body(more))['ok'])
        self.refused(self.rec.move(held), 'bad owner signature')
        self.assertEqual((len(self.rec.accounts[account]['keys']), self.rec.accounts[account]['threshold']), (5, 3))

    def test_an_everyday_key_in_use(self):
        self.signup()
        to = SoftwareHolder(self.SEEDS[0])
        body = self.body(to)
        to.generation = body['generation']
        self.assertTrue(self.rec.signup(to.signup(self.info(), CTX))['ok'])
        self.refused(self.rec.move(body), 'has that everyday key')

    def test_a_replaced_everyday_key_is_never_free_again(self):
        self.signup()
        thief = SoftwareHolder(bytes(range(64)))
        thief._everyday_branches = SoftwareHolder(SEED)._everyday_branches  # stolen while it was in use
        self.assertTrue(self.rec.replace(self.h.replace(self.info(), CTX, 1))['ok'])
        self.assertTrue(self.rec.replace(self.h.replace(self.info(), CTX, 2))['ok'])
        self.refused(self.rec.signup(thief.signup(self.info(), CTX)), 'has that everyday key')
        # also after the site was started again
        acct = self.acct()
        self.assertEqual(len(acct['past']), 2)
        del acct['past']            # an account from before this was written down
        self.assertTrue(self.rec.replace(self.h.replace(self.info(), CTX, 3))['ok'])
        self.assertEqual(len(self.acct()['past']), 1)


class Replace(Base):
    def test_everyday_leak(self):
        self.signup()
        old = SoftwareHolder(SEED)                  # what the thief has: generation 0
        body = self.h.replace(self.info(), CTX, 1)  # the owner moves to generation 1
        self.assertTrue(self.rec.signin(old.signin(self.info(), CTX))['ok'])
        self.assertEqual(self.rec.replace(body), {'ok': True})
        self.refused(self.rec.signin(old.signin(self.info(), CTX)), 'unknown account')
        self.refused(self.rec.signin(dict(old.signin(self.info(), CTX), account=self.h._account_id(CTX))), 'bad signature')
        self.assertTrue(self.rec.signin(self.h.signin(self.info(), CTX))['ok'])
        self.assertEqual(self.acct()['generation'], 1)
        before = copy.deepcopy(self.rec.accounts)
        self.refused(self.rec.replace(body), 'grow')   # the old replacement replayed
        self.assertEqual(self.rec.accounts, before)
        self.assertTrue(self.rec.signin(self.h.signin(self.info(), CTX))['ok'])

    def test_replace_must_grow_and_must_be_owner_signed(self):
        self.signup()
        self.h.generation = 0
        h2 = SoftwareHolder(SEED)
        self.refused(self.rec.replace(h2.replace(self.info(), CTX, 0)), 'grow')
        h2 = SoftwareHolder(SEED)
        body = h2.replace(self.info(), CTX, 5)
        for bad in (dict(body, generation=6), dict(body, everyday=flip(body['everyday'])),
                    with_sig(body, sig=flip(body['sigs'][0]['sig'])),
                    with_sig(body, hash_sig=flip(body['sigs'][0]['hash_sig'])),
                    with_sig(body, hash_sig=None), {k: v for k, v in body.items() if k != 'sigs'}):
            self.refused(self.rec.replace(bad))
        self.assertTrue(self.rec.replace(body)['ok'])
        self.assertEqual(self.acct()['generation'], 5)
        # a leaked everyday key cannot do it: an everyday signature is not an owner signature
        thief = SoftwareHolder(SEED, generation=5)
        forged = dict(body, generation=9, everyday=xonly_pubkey(os.urandom(32)[:31] + b'\x01').hex())
        self.refused(self.rec.replace(forged))
        self.assertEqual(thief.generation, 5)


class Contact(Base):
    def test_contact_story(self):
        self.signup()
        self.assertTrue(self.rec.contact(self.h.set_contact(self.info(), CTX, 'me@example.org', 1))['ok'])
        self.assertEqual(self.acct()['contact'], 'me@example.org')
        stale = self.h.set_contact(self.info(), CTX, 'old@example.org', 1)
        self.refused(self.rec.contact(stale), 'grow')
        self.assertTrue(self.rec.contact(self.h.set_contact(self.info(), CTX, 'new@example.org', 5))['ok'])
        self.refused(self.rec.contact(self.h.set_contact(self.info(), CTX, 'x@example.org', 4)), 'grow')
        self.assertTrue(self.rec.contact(self.h.set_contact(self.info(), CTX, 'none', 6))['ok'])
        self.assertIsNone(self.acct()['contact'])
        self.assertEqual(self.acct()['sequence'], 6)

    def test_tampered_contact(self):
        self.signup()
        body = self.h.set_contact(self.info(), CTX, 'me@example.org', 1)
        for bad in (dict(body, address='thief@example.org'), dict(body, sequence=2),
                    with_sig(body, sig=flip(body['sigs'][0]['sig'])),
                    with_sig(body, hash_sig=flip(body['sigs'][0]['hash_sig']))):
            self.refused(self.rec.contact(bad))
        self.assertIsNone(self.acct()['contact'])

    def test_everyday_signed_contact_refused(self):
        self.signup()
        h = self.h
        sk = h._everyday_seckey(CTX)
        from authority.message import message_hash
        from authority.secp import schnorr_sign
        body = h.set_contact(self.info(), CTX, 'me@example.org', 1)
        everyday_sig = schnorr_sign(message_hash(CTX, P.contact_statement('thief@example.org', 2)), sk, os.urandom(32))
        thief = dict(with_sig(body, sig=everyday_sig.hex()), address='thief@example.org', sequence=2)
        self.refused(self.rec.contact(thief))
        self.assertIsNone(self.acct()['contact'])


class Chain(Base):
    def test_chain_story(self):
        self.signup()
        self.assertTrue(self.rec.chain(self.h.register_chain(self.info(), CTX, 1, 5))['ok'])
        self.assertEqual(self.acct()['chain']['position'], 5)
        used = []
        for pos in (4, 3, 2):
            body = self.h.signin_chain(self.info(), CTX)
            used.append(body)
            self.assertEqual(self.rec.signin_chain(body), {'ok': True, 'position': pos})
        self.refused(self.rec.signin_chain(used[0]), 'wrong value')          # replayed
        self.refused(self.rec.signin_chain(used[1]), 'wrong value')
        # the anchor itself, and a value that belongs nowhere
        x0 = self.h._chain_seed(CTX, 1)
        owner = used[0]['account']
        self.refused(self.rec.signin_chain({'account': owner, 'value': bytes(32).hex()}), 'wrong value')
        self.refused(self.rec.signin_chain({'account': owner, 'value': P.chain_value(x0, 5).hex()}), 'wrong value')
        self.assertEqual(self.acct()['chain']['position'], 2)
        self.assertEqual(self.rec.signin_chain(self.h.signin_chain(self.info(), CTX)), {'ok': True, 'position': 1})
        self.assertEqual(self.rec.signin_chain(self.h.signin_chain(self.info(), CTX)), {'ok': True, 'position': 0})
        with self.assertRaises(HolderError):
            self.h.signin_chain(self.info(), CTX)
        self.refused(self.rec.signin_chain({'account': owner, 'value': P.chain_value(x0, 0).hex()}), 'used up')

    def test_sign_ins_lost_on_the_way(self):
        self.signup()
        self.rec.chain(self.h.register_chain(self.info(), CTX, 1, 60))
        lost = [self.h.signin_chain(self.info(), CTX) for _ in range(P.CHAIN_SKIP - 1)]
        self.assertEqual(self.rec.signin_chain(self.h.signin_chain(self.info(), CTX)), {'ok': True, 'position': 60 - P.CHAIN_SKIP})
        for body in lost:                                           # whoever kept them has nothing
            self.refused(self.rec.signin_chain(body), 'wrong value')
        for _ in range(P.CHAIN_SKIP):
            self.h.signin_chain(self.info(), CTX)
        self.refused(self.rec.signin_chain(self.h.signin_chain(self.info(), CTX)), 'wrong value')       # one too many

    def test_chain_ended_by_replace_and_new_series(self):
        self.signup()
        self.assertTrue(self.rec.chain(self.h.register_chain(self.info(), CTX, 1, 4))['ok'])
        old_chain = copy.deepcopy(self.h.chains)
        self.assertTrue(self.rec.signin_chain(self.h.signin_chain(self.info(), CTX))['ok'])
        stale = self.h.signin_chain(self.info(), CTX)   # built but not yet sent
        self.assertTrue(self.rec.replace(self.h.replace(self.info(), CTX, 1))['ok'])
        self.refused(self.rec.signin_chain(stale), 'ended')
        with self.assertRaises(HolderError):
            self.h.signin_chain(self.info(), CTX)
        # the old series can't be registered again, for any generation; a new one can, for the current
        old = SoftwareHolder(SEED)
        self.refused(self.rec.chain(old.register_chain(self.info(), CTX, 1, 4)), 'current generation')
        self.refused(self.rec.chain(self.h.register_chain(self.info(), CTX, 1, 4)), 'series must grow')
        self.assertTrue(self.rec.chain(self.h.register_chain(self.info(), CTX, 2, 3))['ok'])
        self.assertTrue(self.rec.signin_chain(self.h.signin_chain(self.info(), CTX))['ok'])
        self.assertEqual(old_chain[CTX]['series'], 1)
        # the old series' values are worthless now
        self.assertTrue(self.rec.chain(self.h.register_chain(self.info(), CTX, 3, 2))['ok'])

    def test_chain_needs_owner(self):
        self.signup()
        body = self.h.register_chain(self.info(), CTX, 1, 3)
        for bad in (dict(body, anchor=flip(body['anchor'])), dict(body, length=4), dict(body, series=2),
                    dict(body, generation=1), with_sig(body, sig=flip(body['sigs'][0]['sig'])),
                    with_sig(body, hash_sig=flip(body['sigs'][0]['hash_sig'])), dict(body, length=0),
                    dict(body, length=P.CHAIN_LENGTH_MAX + 1)):
            self.refused(self.rec.chain(bad))
        self.assertIsNone(self.acct()['chain'])

    def test_a_chain_tells_nothing_to_who_can_break_the_curve(self):
        # with the everyday private key alone there is no telling where it starts
        branches, leaf = self.h._everyday_branches(), self.h._everyday_seckey(CTX)
        x0 = self.h._chain_seed(CTX, 1)
        self.assertEqual(x0, P.chain_seed([K.everyday_leaf(*branches[0], CTX)[1]], 1))
        self.assertNotIn(x0, [P.tagged_hash('authority/v0/chain/seed', b + (1).to_bytes(4, 'big'))
                              for b in (leaf, bytes.fromhex(self.h.signup(self.info(), CTX)['everyday']))])

    def test_chain_functions(self):
        x0 = P.chain_seed([b'\x01' * 32, b'\x02' * 32], 7)
        self.assertEqual(x0, P.tagged_hash('authority/v0/chain/seed', b'\x01' * 32 + b'\x02' * 32 + (7).to_bytes(4, 'big')))
        x1 = P.chain_step(1, x0)
        self.assertEqual(x1, P.tagged_hash('authority/v0/chain', (1).to_bytes(4, 'big') + x0))
        self.assertEqual(P.chain_anchor(x0, 3), P.chain_step(3, P.chain_step(2, x1)))
        self.assertTrue(P.chain_accepts(P.chain_anchor(x0, 3), 3, P.chain_value(x0, 2)))
        self.assertFalse(P.chain_accepts(P.chain_anchor(x0, 3), 2, P.chain_value(x0, 2)))   # position is in the hash
        self.assertFalse(P.chain_accepts(x0, 0, x0))

    def test_statements(self):
        c = bytes(range(16))
        self.assertEqual(P.signin_statement(c), 'sign in challenge ' + c.hex())
        self.assertEqual(P.signup_statement(b'\x01' * 32, b'\x02' * 32, 3, c),
                         f'sign up keys {"01" * 32} everyday {"02" * 32} generation 3 challenge {c.hex()}')
        self.assertEqual(P.contact_statement('none', 9), 'contact none sequence 9')
        self.assertEqual(P.chain_statement(1, 2, b'\x03' * 32, 4),
                         f'chain generation 1 series 2 anchor {"03" * 32} length 4')
        with self.assertRaises(P.ProtocolError):
            P.contact_statement('a b', 1)


class OneHalf(Base):
    """A computer that asks for the curve signatures and never for the others, or the other way round, has nothing (docs/DESIGN.md
    section 8).  Every statement that owner keys sign, and both sides of a move."""

    def requests(self):
        h, info = self.h, self.info
        yield 'signup', 'sigs', h.signup(info(), CTX)
        self.signup()
        yield 'replace', 'sigs', h.replace(info(), CTX, 1)
        h.known[CTX]['generation'] = h.generation = 0
        yield 'contact', 'sigs', h.set_contact(info(), CTX, 'me@example.org', 1)
        yield 'contact', 'sigs', h.set_contact(info(), CTX, 'none', 1)
        yield 'chain', 'sigs', h.register_chain(info(), CTX, 1, 5)
        move = h.move(info(), CTX, SoftwareHolder([b'\x0b' * 64, b'\x0c' * 64], threshold=2), 1)
        yield 'move', 'sigs', move
        yield 'move', 'new_sigs', move
        h.set_seed(1, b'\x0d' * 64, keep_old=True)
        yield 'swap', 'sigs', h.swap(info(), CTX, 1)

    def test_every_statement(self):
        seen = set()
        for name, field, body in self.requests():
            seen.add(name)
            before = copy.deepcopy(self.rec.accounts)
            for half in 'sig', 'hash_sig':
                other = body[field][0][half]
                for what, value in (('left out', None), ('null', 'null'), ('empty', ''), ('zeros', '00' * (len(other) // 2)),
                                    ('changed', flip(other)), ('too short', other[:-2]), ('the other half', body[field][0][
                                        'hash_sig' if half == 'sig' else 'sig'])):
                    for n in range(len(body[field])):               # in one signer's place, the others being whole
                        sigs = [dict(s) for s in body[field]]
                        sigs[n].pop(half)
                        if value is not None:
                            sigs[n][half] = None if value == 'null' else value
                        with self.subTest(name, field=field, half=half, what=what, signer=n):
                            self.refused(getattr(self.rec, name)(dict(body, **{field: sigs})))
                            self.assertEqual(self.rec.accounts, before)
                            self.rec.answered.clear()       # so that a sign-up is refused for its own fault
            with self.subTest(name, field=field, whole=True):       # it was good but for that
                rec = copy.copy(self.rec)
                rec.accounts = copy.deepcopy(before)
                self.assertTrue(getattr(rec, name)(body)['ok'])
        self.assertEqual(seen, set(P.REQUESTS) - {'signin', 'signin-chain', 'find'})


class Counters(Base):
    """Counters move in bounded steps, so none can be pushed to its ceiling to freeze the account
    (the reviewed attacks, turned around: the attack is refused and the owner can still act)."""

    def test_no_account_gets_a_generation_above_1023(self):
        h = SoftwareHolder(SEED, 0, 1000)
        account = self.rec.signup(h.signup(self.info(), CTX))['account']
        def replace(g):
            new = K.everyday_pubkey_from_seeds([SEED], 0, g, CTX)
            body = {'account': account, 'generation': g, 'everyday': new.hex(),
                    'sigs': h._sigs(h._sign_hash(CTX, [1], K.replace_hash(CTX, g, new)))}
            return h.prove(CTX, SoftwareHolder(SEED, 0, g)._everyday_branches(), body)
        def move(g):
            to = SoftwareHolder(b'\x07' * 64, 0, g)
            pairs, new = to._all_keys(CTX), K.everyday_pubkey_from_seeds(to.seeds, 0, g, CTX)
            old = K.key_set_of(self.rec.accounts[account])
            st = P.move_statement(old, K.key_set(pairs, 1), new, g, 1)
            body = {'account': account, 'keys': [{'curve': c.hex(), 'hash': k.hex()} for c, k in pairs], 'threshold': 1,
                    'generation': g, 'sequence': 1, 'everyday': new.hex(), 'sigs': h._sigs(h._owner_sign(CTX, [1], st)),
                    'new_sigs': to._sigs(to._owner_sign(CTX, [1], st))}
            return to.prove(CTX, to._everyday_branches(), body, old)
        for r in (self.rec.replace(replace(1024)), self.rec.move(move(1024))):
            self.assertEqual(r, {'ok': False, 'error': '1023 is the last everyday key generation an account can have'})
        self.assertEqual(self.rec.replace(replace(1022)), {'ok': True})
        self.assertEqual(self.rec.move(move(1023)), {'ok': True})
        self.assertLessEqual(len(self.rec.accounts[account]['past']), 1023)

    def test_signup_generation_must_be_below_1024(self):
        self.assertEqual(P.SIGNUP_GENERATION_MAX, 1023)
        h = SoftwareHolder(SEED, 0, K.INDEX_MAX)            # the reviewed attack: sign up at 2^31 - 1
        with self.assertRaises(ValueError):
            h.signup(self.info(), CTX)                       # the holder will not sign it
        # and a recognizer refuses it even from a holder that does: build the body by hand
        for g in (1024, 2**31 - 1):
            body = SoftwareHolder(SEED, 0, 1023).signup(self.info(), CTX)
            self.refused(self.rec.signup(dict(body, generation=g)), 'bad generation')
        body = SoftwareHolder(SEED, 0, 1023).signup(self.info(), CTX)
        self.assertEqual(self.rec.accounts, {})
        self.assertTrue(self.rec.signup(body)['ok'])         # 1023 is the most
        self.assertEqual(self.acct()['generation'], 1023)

    def test_replace_steps_are_at_most_64(self):
        self.signup()
        for g in (0, 65, 100, K.INDEX_MAX):                  # not greater than stored, or too far
            owner = SoftwareHolder(SEED)
            body = (owner.replace(self.info(), CTX, g) if g <= P.GENERATION_MAX
                    else dict(owner.replace(self.info(), CTX, 1), generation=g))
            self.refused(self.rec.replace(body), 'generation must grow' if g <= P.GENERATION_MAX else '1023 is the last')
        self.assertEqual(self.acct()['generation'], 0)
        self.assertTrue(self.rec.replace(SoftwareHolder(SEED).replace(self.info(), CTX, 64))['ok'])
        self.assertTrue(self.rec.replace(SoftwareHolder(SEED, 0, 64).replace(self.info(), CTX, 128))['ok'])
        self.refused(self.rec.replace(SoftwareHolder(SEED, 0, 128).replace(self.info(), CTX, 193)), 'at most 64')
        self.assertTrue(self.rec.replace(SoftwareHolder(SEED, 0, 128).replace(self.info(), CTX, 192))['ok'])
        # the holder will not ask for more than the device signs
        with self.assertRaises(HolderError):
            SoftwareHolder(SEED).replace(self.info(), CTX, 1024)

    def test_contact_sequence_steps_are_at_most_1024(self):
        self.signup()
        # the reviewed attack: jump the sequence to 2^63 - 1 so no later change is ever accepted
        for seq in (2**63 - 1, 2**31, 1025):
            body = dict(self.h.set_contact(self.info(), CTX, 'me@x', 1), sequence=seq)
            self.refused(self.rec.contact(body), 'sequence must grow by at most 1024')
        with self.assertRaises(HolderError):
            self.h.set_contact(self.info(), CTX, 'evil@x', 2**63 - 1)
        self.assertEqual(self.acct()['sequence'], 0)
        self.assertTrue(self.rec.contact(self.h.set_contact(self.info(), CTX, 'a@x', 1024))['ok'])
        self.assertTrue(self.rec.contact(self.h.set_contact(self.info(), CTX, 'b@x', 2048))['ok'])
        self.refused(self.rec.contact(self.h.set_contact(self.info(), CTX, 'c@x', 2048)), 'must grow')
        self.assertEqual(self.acct()['contact'], 'b@x')

    def test_chain_series_steps_are_at_most_1024(self):
        self.signup()
        for series in (2**63 - 1, 1025):
            body = dict(self.h.register_chain(self.info(), CTX, 1, 3), series=series)
            self.refused(self.rec.chain(body), 'series must grow by at most 1024')
        self.assertIsNone(self.acct()['chain'])
        self.assertTrue(self.rec.chain(self.h.register_chain(self.info(), CTX, 1024, 3))['ok'])
        self.refused(self.rec.chain(self.h.register_chain(self.info(), CTX, 1024, 3)), 'series must grow')
        self.assertTrue(self.rec.chain(self.h.register_chain(self.info(), CTX, 2048, 3))['ok'])
        self.refused(self.rec.chain(self.h.register_chain(self.info(), CTX, 3073, 3)), 'at most 1024')
        with self.assertRaises(HolderError):
            self.h.register_chain(self.info(), CTX, P.DEVICE_SEQUENCE_MAX + 1, 3)
        with self.assertRaises(ValueError):
            self.h.register_chain(self.info(), CTX, 1, P.CHAIN_LENGTH_MAX + 1)

    def test_statements_the_device_builds_are_not_free_text(self):
        for m in ('sign up keys x', 'sign in challenge x', 'contact none sequence 1', 'chain generation 1',
                  'swap slot 1 curve x', 'chain', 'contact', 'sign up', 'sign in', 'swap'):
            self.assertTrue(P.statement_start(m), m)
        for m in ('signup', 'contacts list', 'chains', 'Sign up', ' sign up', 'please sign up', 'sign upon', 'hello',
                  'swapped', 'swaps', 'Swap slot 1', 'x swap'):
            self.assertFalse(P.statement_start(m), m)


class Cutoff(Base):
    def test_cutoff(self):
        self.rec.cutoff = 5000.0
        self.signup()
        self.assertTrue(self.rec.chain(self.h.register_chain(self.info(), CTX, 1, 6))['ok'])
        self.assertTrue(self.rec.signin(self.h.signin(self.info(), CTX))['ok'])
        self.assertEqual(self.info()['cutoff'], 5000.0)
        self.clock.t = 5000.0
        self.refused(self.rec.signin(self.h.signin(self.info(), CTX)), 'no longer')
        # owner actions and chain sign-in still work
        self.assertTrue(self.rec.contact(self.h.set_contact(self.info(), CTX, 'me@example.org', 1))['ok'])
        self.assertTrue(self.rec.signin_chain(self.h.signin_chain(self.info(), CTX))['ok'])
        self.assertTrue(self.rec.replace(self.h.replace(self.info(), CTX, 1))['ok'])
        self.assertTrue(self.rec.chain(self.h.register_chain(self.info(), CTX, 2, 3))['ok'])
        self.assertTrue(self.rec.signin_chain(self.h.signin_chain(self.info(), CTX))['ok'])
        self.refused(self.rec.signin(self.h.signin(self.info(), CTX)), 'no longer')
        # a new account can be created after the cutoff, by the owner's signatures
        other = SoftwareHolder(K.bip39_seed(K.new_mnemonic()))
        self.signup(other)

    def test_it_holds_when_the_clock_is_set_back(self):
        """For good, also after a restart and whatever date is given then, until somebody takes the entry out of the file."""
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, 'store.json')

            def begin(cutoff, t):
                self.clock.t = t
                self.rec = Recognizer(CTX, path, cutoff, self.clock)

            def signs_in():
                r = self.rec.signin(self.h.signin(self.info(), CTX))
                self.assertTrue(r['ok'] or 'no longer' in r['error'], r)
                return r['ok']

            def file():
                with open(path) as f:
                    return json.load(f)
            begin(5000.0, 4000.0)
            self.signup()
            self.assertTrue(signs_in())
            self.assertNotIn('curve_ended', file())
            self.clock.t = 5000.0
            self.info()                                 # it was only asked for a challenge then
            self.clock.t = 4000.0
            self.assertFalse(signs_in())
            self.assertEqual((file()['curve_ended'], self.info()['cutoff']), (5000.0, 5000.0))
            for cutoff in (5000.0, 9000.0, None):
                begin(cutoff, 4000.0)
                self.assertFalse(signs_in())
                self.assertEqual(self.info()['cutoff'], 5000.0)
                self.assertTrue(self.rec.replace(self.h.replace(self.info(), CTX, self.acct()['generation'] + 1))['ok'])
                self.assertEqual(file()['curve_ended'], 5000.0)         # and what is saved after it keeps it
            kept = file()
            del kept['curve_ended']
            with open(path, 'w') as f:
                json.dump(kept, f)
            begin(5000.0, 4000.0)
            self.assertTrue(signs_in())

    def test_it_cannot_be_written_down(self):
        """A full disk: nothing signed with the everyday key alone gets in for that."""
        with tempfile.TemporaryDirectory() as d:
            self.rec = Recognizer(CTX, os.path.join(d, 'store.json'), 5000.0, self.clock)
            self.signup()
            body = self.h.signin(self.info(), CTX)
            self.clock.t = 5000.0
            with patch('os.replace', side_effect=OSError(28, 'full')):
                self.refused(self.rec.signin(body))
            self.refused(self.rec.signin(self.h.signin(self.info(), CTX)), 'no longer')
            self.assertEqual(len(self.rec.accounts), 1)


class Persistence(Base):
    def test_round_trip_and_public_only(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, 'store.json')
            rec = Recognizer(CTX, path, now=self.clock)
            self.rec = rec
            self.signup()
            self.assertTrue(rec.contact(self.h.set_contact(self.info(), CTX, 'me@example.org', 1))['ok'])
            self.assertTrue(rec.chain(self.h.register_chain(self.info(), CTX, 1, 4))['ok'])
            self.assertTrue(rec.signin_chain(self.h.signin_chain(self.info(), CTX))['ok'])
            self.assertEqual(os.listdir(d), ['store.json'])
            with open(path) as f:
                text = f.read()
            x0 = self.h._chain_seed(CTX, 1)
            secrets = [SEED, K.master_key(SEED)[0].to_bytes(32, 'big'), self.h._everyday_seckey(CTX),
                       K.owner_seckey(SEED, 0, CTX), self.h._everyday_branches()[0][1], self.h._everyday_branches()[0][0],
                       x0, P.chain_value(x0, 1), P.chain_value(x0, 2),   # x_3 is the current value, already used
                       self.h._hash_key(CTX).sk_seed, self.h._hash_key(CTX).sk_prf]
            for s in secrets:
                self.assertNotIn(s.hex(), text)
            for pub in (K.owner_pubkey(SEED, 0, CTX), self.h._hash_key(CTX).public, K.everyday_pubkey(SEED, 0, 0, CTX)):
                self.assertIn(pub.hex(), text)
            # reload: the same record, and the account still works
            rec2 = Recognizer(CTX, path, now=self.clock)
            self.assertEqual(rec2.accounts, rec.accounts)
            self.assertTrue(rec2.signin(self.h.signin(rec2.info(), CTX))['ok'])
            self.assertEqual(rec2.signin_chain(self.h.signin_chain(rec2.info(), CTX)), {'ok': True, 'position': 2})
            self.assertTrue(Recognizer(CTX, path, now=self.clock).accounts[next(iter(rec.accounts))]['chain']['position'] == 2)
            self.refused(rec2.signup(self.h.signup(rec2.info(), CTX)), 'exists')
            with self.assertRaises(ValueError):
                Recognizer('other.example', path)


class Http(unittest.TestCase):
    def setUp(self):
        self.rec = Recognizer(CTX)
        self.srv = make_server(self.rec, 0)
        self.assertEqual(self.srv.server_address[0], '127.0.0.1')
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.client = Client(f'http://127.0.0.1:{self.srv.server_address[1]}')
        self.h = SoftwareHolder(SEED)

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def test_a_place_that_never_ends_or_sends_elsewhere(self):
        class Bad(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a): pass

            def do_GET(self):
                if self.path.startswith('/moved'):
                    self.send_response(302)
                    self.send_header('Location', there + '/authority/v0/info')
                    return self.end_headers()
                asked.append(self.path)
                self.send_response(200)
                self.end_headers()
                try:
                    while True:
                        self.wfile.write(b' ' * (1 if self.path.startswith('/slow') else 1 << 16))
                        time.sleep(0.02 if self.path.startswith('/slow') else 0)
                except OSError:
                    pass
        asked = []
        srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Bad)
        srv.daemon_threads = True
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        there = f'http://127.0.0.1:{srv.server_address[1]}'
        with self.assertRaises(ValueError):
            Client(there + '/much').info()
        ticks = iter(range(0, 10000, 20))
        with mock.patch.object(transport.time, 'monotonic', lambda: next(ticks)), self.assertRaises(OSError):
            Client(there + '/slow').info()
        n = len(asked)
        with mock.patch.dict(os.environ, {'http_proxy': there}):
            self.assertEqual((Client(there + '/moved').info()['ok'], len(asked)), (False, n))      # nor is a proxy asked

    def test_round_trip(self):
        c, h = self.client, self.h
        info = c.info()
        self.assertEqual(info['context'], CTX)
        self.assertIsNone(info['cutoff'])
        r = c.post('signup', h.signup(c.info(), CTX))
        self.assertEqual(r, {'ok': True, 'account': h._account_id(CTX)})
        self.assertFalse(c.post('signup', h.signup(c.info(), CTX))['ok'])
        self.assertTrue(c.post('signin', h.signin(c.info(), CTX))['ok'])
        self.assertEqual(c.post('contact', h.set_contact(c.info(), CTX, 'me@example.org', 1)), {'ok': True})
        self.assertEqual(c.post('chain', h.register_chain(c.info(), CTX, 1, 3)), {'ok': True})
        self.assertEqual(c.post('signin-chain', h.signin_chain(c.info(), CTX)), {'ok': True, 'position': 2})
        old = SoftwareHolder(SEED)
        self.assertEqual(c.post('replace', h.replace(c.info(), CTX, 1)), {'ok': True})
        r = c.post('signin', old.signin(c.info(), CTX))
        self.assertFalse(r['ok'])
        self.assertTrue(c.post('signin', h.signin(c.info(), CTX))['ok'])
        self.assertFalse(c.post('signin-chain', {'account': h._account_id(CTX), 'value': '00' * 32})['ok'])
        self.assertFalse(c.post('nope', {})['ok'])

    def test_find_over_http(self):
        c, h = self.client, self.h
        self.assertTrue(c.post('signup', h.signup(c.info(), CTX))['ok'])
        key = h._slot_keys(CTX, 1)[0].hex()
        r = c.post('find', {'curve': key})
        self.assertEqual([a['account'] for a in r['accounts']], [h._account_id(CTX)])
        self.assertEqual(c.post('find', {'curve': '00' * 32}), {'ok': True, 'accounts': []})
        self.assertFalse(c.post('find', {'curve': 'zz'})['ok'])
        self.assertFalse(c.post('find', {})['ok'])
        new = SoftwareHolder(SEED)
        self.assertEqual(new.adopt(c.info(), CTX, r['accounts'])['account'], h._account_id(CTX))
        self.assertTrue(c.post('contact', new.set_contact(c.info(), CTX, 'me@example.org', 1))['ok'])

    def test_bad_requests(self):
        import urllib.request, urllib.error
        base = self.client.url
        for req in (urllib.request.Request(base + 'signup', b'not json'),
                    urllib.request.Request(base + 'signup', b'[1]'),
                    urllib.request.Request(base + 'elsewhere', b'{}'),
                    urllib.request.Request(base + 'info', b'{}')):
            with self.assertRaises(urllib.error.HTTPError) as cm:
                urllib.request.urlopen(req)
            self.assertIn(cm.exception.code, (400, 404))
            cm.exception.close()
        self.assertEqual(self.client.info()['context'], CTX)


@unittest.skipUnless(os.environ.get('DEVICE'), 'set DEVICE to run against a device')
class DeviceStory(unittest.TestCase):
    def test_device_holder(self):
        from tests.test_device import connect
        dev = connect()
        try:
            dev.debug_set_mnemonic(MNEMONIC)
            rec = Recognizer(CTX)
            h = DeviceHolder(dev, 0, dev.get_everyday(0))
            self.assertTrue(rec.signup(h.signup(rec.info(), CTX))['ok'])
            acct = rec.accounts[h._account_id(CTX)]
            self.assertEqual(acct['keys'], [{'curve': K.owner_pubkey(SEED, 0, CTX).hex(),
                                             'hash': K.owner_hash_key(SEED, 0, CTX).public.hex()}])
            self.assertEqual(acct['everyday'], K.everyday_pubkey(SEED, 0, 0, CTX).hex())
            self.assertTrue(rec.signin(h.signin(rec.info(), CTX))['ok'])
            self.assertTrue(rec.contact(h.set_contact(rec.info(), CTX, 'me@example.org', 1))['ok'])
            self.assertTrue(rec.chain(h.register_chain(rec.info(), CTX, 1, 3))['ok'])
            self.assertTrue(rec.signin_chain(h.signin_chain(rec.info(), CTX))['ok'])
            old = SoftwareHolder(SEED)
            self.assertTrue(rec.replace(h.replace(rec.info(), CTX, 1))['ok'])
            self.assertEqual(rec.accounts[h._account_id(CTX)]['everyday'],
                             K.everyday_pubkey(SEED, 0, 1, CTX).hex())
            self.assertFalse(rec.signin(old.signin(rec.info(), CTX))['ok'])
            self.assertTrue(rec.signin(h.signin(rec.info(), CTX))['ok'])
            with self.assertRaises(HolderError):
                h.signup({'context': 'evil.example', 'challenge': '00' * 16}, CTX)
        finally:
            dev.close()


class Mnemonic(unittest.TestCase):
    def test_words(self):
        self.assertEqual(len(K.wordlist()), 2048)
        for n in (12, 15, 18, 21, 24):
            m = K.new_mnemonic(n)
            self.assertEqual(len(m.split()), n)
            self.assertTrue(K.mnemonic_valid(m))
        self.assertTrue(K.mnemonic_valid(MNEMONIC))
        self.assertTrue(K.mnemonic_valid('legal winner thank year wave sausage worth useful legal winner thank yellow'))
        self.assertFalse(K.mnemonic_valid('abandon ' * 12))
        self.assertFalse(K.mnemonic_valid('abandon ' * 11 + 'zebra'))
        self.assertFalse(K.mnemonic_valid('abandon ' * 11 + 'notaword'))
        self.assertFalse(K.mnemonic_valid('abandon ' * 10 + 'about'))
        self.assertNotEqual(K.new_mnemonic(), K.new_mnemonic())
        with self.assertRaises(ValueError):
            K.new_mnemonic(13)


if __name__ == '__main__':
    unittest.main()
