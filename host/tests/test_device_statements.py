"""The device composes the statements that name keys, and refuses to sign them as free text.

  DEVICE=tcp:127.0.0.1:30141 python3 -m unittest tests.test_device_statements

Regression tests for a reviewed attack: `authority_sign` signed host-written text, so a host could put its own
everyday key and its own hash-based owner key in `sign up everyday <k> hash <h> generation <g> challenge <c>`;
the recognizer then stored the host's hash key, and the real owner could not act on the account again.  Now the
device builds sign-up and contact statements itself, from keys it derives, and signs no free text that
begins like one.  Needs a debug build (the public test seed).
"""

import os
import unittest

from authority import hashsig
from authority import keys as K
from authority import protocol as P
from authority.device import DeviceError
from authority.holder import DeviceHolder, HolderError, SoftwareHolder
from authority.message import MessageError, message_hash, verify_owner_message
from authority.recognizer import Recognizer
from authority.secp import ae_host_commit, xonly_pubkey
from tests.test_device import BAD_PARAMETERS, MNEMONIC, SEED, connect

CTX = 'shop.example'
OWNER = K.owner_pubkey(SEED, 0, CTX)
OWNER_HASH = K.owner_hash_key(SEED, 0, CTX).public
ACCOUNT_KEYSET = K.key_set([(OWNER, OWNER_HASH)], 1)
ACCOUNT = ACCOUNT_KEYSET.hex()


class DeviceStatements(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            cls.dev = connect()
            cls.dev.version_info()
        except (OSError, TimeoutError) as e:
            raise unittest.SkipTest(f'no device: {e}')
        cls.dev.debug_set_mnemonic(MNEMONIC)

    @classmethod
    def tearDownClass(cls):
        cls.dev.close()

    def setUp(self):
        self.rec = Recognizer(CTX)

    def refused(self, method, params, code=BAD_PARAMETERS):
        with self.assertRaises(DeviceError) as cm:
            self.dev.call(method, params)
        self.assertEqual(cm.exception.code, code, cm.exception.message)
        self.assertIn('JADE_VERSION', self.dev.version_info())     # and still alive
        return cm.exception

    # -- the attack, and the free-text path ------------------------------------------------------

    def test_free_text_statements_are_refused(self):
        """The reviewed attack: the host's own keys in a sign-up statement, through authority_sign."""
        attacker_hash = hashsig.Key(os.urandom(32))
        attacker_everyday = xonly_pubkey(os.urandom(32)) + attacker_hash.public
        info = self.rec.info()
        st = P.signup_statement(K.key_set([(OWNER, attacker_hash.public)], 1), attacker_everyday, 0,
                               bytes.fromhex(info['challenge']))
        hc = ae_host_commit(os.urandom(32))
        e = self.refused('authority_sign', {'context': CTX, 'message': st, 'ae_host_commitment': hc})
        self.assertIn('protocol statement', e.message)
        # the client library does not even ask
        with self.assertRaises(MessageError):
            self.dev.sign(CTX, st)
        # nor any other statement of the protocol, or text that begins like one
        owner_tx = [P.contact_statement('attacker@evil.example', 1),
                    P.signin_statement(bytes(16)), 'sign up', 'sign in', 'contact', 'chain', 'other ways in none sequence 1', 'other ways in',
                    'contact none sequence 1', 'chain generation 0 series 1 anchor x length 3',
                    'sign up everyday', 'sign in challenge']
        for m in owner_tx:
            with self.subTest(message=m):
                self.refused('authority_sign', {'context': CTX, 'message': m, 'ae_host_commitment': hc})
        # no account was made, and nothing else changed
        self.assertEqual(self.rec.accounts, {})
        # other messages still sign
        for m in ('Sign up for the newsletter', 'signup', 'contacts', 'chains', 'Hello', 'please contact me'):
            with self.subTest(message=m):
                self.dev.sign(CTX, m, expect_pubkey=OWNER, expect_hash_pubkey=OWNER_HASH)

    def test_signup_ignores_keys_named_by_the_host(self):
        """authority_signup has no place for a key; extra fields change nothing in what the device signs."""
        attacker_hash = hashsig.Key(os.urandom(32))
        attacker_everyday = xonly_pubkey(os.urandom(32)) + attacker_hash.public
        info = self.rec.info()
        challenge = bytes.fromhex(info['challenge'])
        rho = os.urandom(32)
        reply = self.dev.call('authority_signup', {
            'context': CTX, 'generation': 0, 'challenge': challenge, 'ae_host_commitment': ae_host_commit(rho),
            'everyday_pubkey': attacker_everyday[:32], 'everyday': attacker_everyday[:32], 'everyday_hash': attacker_everyday[32:], 'hash_pubkey': attacker_hash.public,
            'hash': attacker_hash.public, 'statement': 'sign up everyday ...'})
        real_everyday = K.everyday_pubkey(SEED, 0, 0, CTX)
        self.assertEqual(reply['everyday_pubkey'] + reply['everyday_hash'], real_everyday)
        self.assertEqual(reply['hash_pubkey'], OWNER_HASH)
        self.assertEqual(reply['pubkey'], OWNER)
        self.assertEqual(reply['id'], message_hash(CTX, P.signup_statement(ACCOUNT_KEYSET, real_everyday, 0, challenge)))
        self.assertNotEqual(reply['id'], message_hash(
            CTX, P.signup_statement(K.key_set([(OWNER, attacker_hash.public)], 1), attacker_everyday, 0, challenge)))
        with self.assertRaises(DeviceError):             # the exchange is left waiting: end it
            self.dev.call('cancel')

    # -- the device's own statements ---------------------------------------------------------------

    def test_signup_statement_built_by_the_device(self):
        info = self.rec.info()
        challenge = bytes.fromhex(info['challenge'])
        r = self.dev.signup(CTX, 0, challenge)
        self.assertEqual((r.owner, r.hash_owner, r.everyday), (OWNER, OWNER_HASH, K.everyday_pubkey(SEED, 0, 0, CTX)))
        st = P.signup_statement(K.key_set([(r.owner, r.hash_owner)], 1), r.everyday, 0, challenge)
        self.assertTrue(verify_owner_message(r.owner, r.hash_owner, CTX, st, *r.signature))
        body = {'keys': [{'curve': r.owner.hex(), 'hash': r.hash_owner.hex()}], 'threshold': 1,
                **SoftwareHolder._named(r.everyday), 'generation': 0, 'challenge': info['challenge'],
                'sigs': [{'slot': 1, 'sig': r.signature.sig.hex(), 'hash_sig': r.signature.hash_sig.hex()}]}
        body = SoftwareHolder.prove(CTX, [K.everyday_branch(SEED, 0, 0)], body)
        self.assertEqual(self.rec.signup(body), {'ok': True, 'account': ACCOUNT})
        acct = self.rec.accounts[ACCOUNT]
        self.assertEqual(acct['keys'][0]['hash'], OWNER_HASH.hex())

    def test_signup_in_another_wallet_and_generation(self):
        challenge = bytes(range(16))
        r = self.dev.signup(CTX, 1023, challenge, wallet=3)
        self.assertEqual(r.owner, K.owner_pubkey(SEED, 3, CTX))
        self.assertEqual(r.hash_owner, K.owner_hash_key(SEED, 3, CTX).public)
        self.assertEqual(r.everyday, K.everyday_pubkey(SEED, 3, 1023, CTX))

    def test_attack_turned_around_the_owner_keeps_the_account(self):
        """The reviewed scenario: after the attacker's sign-up, the real device could do nothing there.
        Now the attacker cannot get that signature, so the owner signs up and acts."""
        attacker_hash = hashsig.Key(os.urandom(32))
        info = self.rec.info()
        # generation 2^31 - 1, as reviewed: not even buildable now, so written out by hand
        st = (f'sign up everyday {xonly_pubkey(os.urandom(32)).hex()} hash {attacker_hash.public.hex()} '
              f'generation {K.INDEX_MAX} challenge {info["challenge"]}')
        with self.assertRaises(MessageError):
            self.dev.sign(CTX, st)
        self.refused('authority_sign', {'context': CTX, 'message': st, 'ae_host_commitment': bytes(32)})
        h = DeviceHolder(self.dev, 0, self.dev.get_everyday(0))
        self.assertTrue(self.rec.signup(h.signup(self.rec.info(), CTX))['ok'])
        self.assertEqual(self.rec.accounts[ACCOUNT]['keys'][0]['hash'], OWNER_HASH.hex())
        # the owner's own actions work on the account
        self.assertTrue(self.rec.contact(h.set_contact(self.rec.info(), CTX, 'me@example.org', 1))['ok'])
        self.assertEqual(self.rec.accounts[ACCOUNT]['contact'], 'me@example.org')
        self.assertTrue(self.rec.contact(h.set_contact(self.rec.info(), CTX, 'none', 2))['ok'])
        self.assertIsNone(self.rec.accounts[ACCOUNT]['contact'])
        self.assertTrue(self.rec.replace(h.replace(self.rec.info(), CTX, 1))['ok'])
        self.assertEqual(self.rec.accounts[ACCOUNT]['generation'], 1)

    def test_device_holder_full_story(self):
        h = DeviceHolder(self.dev, 0, self.dev.get_everyday(0))
        self.assertTrue(self.rec.signup(h.signup(self.rec.info(), CTX))['ok'])
        self.assertTrue(self.rec.signin(h.signin(self.rec.info(), CTX))['ok'])
        self.assertTrue(self.rec.contact(h.set_contact(self.rec.info(), CTX, 'a@example.org', 3))['ok'])
        # limits are the holder's and the device's own
        with self.assertRaises(HolderError):
            h.set_contact(self.rec.info(), CTX, 'a@example.org', 2**20 + 1)
        with self.assertRaises(HolderError):
            h.replace(self.rec.info(), CTX, 1024)

    def test_there_is_no_chain_to_ask_for(self):
        """Requests of earlier versions; and no message may begin with the word"""
        with self.assertRaises(DeviceError) as e:
            self.dev.call('authority_chain', {'context': CTX, 'generation': 0, 'series': 1, 'length': 3, 'ae_host_commitment': bytes(32)})
        self.assertEqual(e.exception.code, -32601)

    # -- other ways in -------------------------------------------------------------------------------

    def test_other_ways_built_by_the_device(self):
        for none, seq in ((True, 1), (False, 2), (True, 2**20), (False, 0)):
            with self.subTest(none=none, seq=seq):
                sig = self.dev.ways(CTX, none, seq, expect_pubkey=OWNER, expect_hash_pubkey=OWNER_HASH)
                self.assertTrue(verify_owner_message(OWNER, OWNER_HASH, CTX, P.ways_statement('none' if none else 'allowed', seq), *sig))
        with self.assertRaises(MessageError):
            self.dev.ways(CTX, True, 2**20 + 1)

    def test_other_ways_bad_input_refused(self):
        good = {'context': CTX, 'none': True, 'sequence': 1, 'ae_host_commitment': ae_host_commit(os.urandom(32))}
        for bad in ({'none': 'none'}, {'none': 1}, {'none': None}, {'sequence': 2**20 + 1}, {'sequence': -1}, {'context': 'BAD'}):
            with self.subTest(bad):
                self.refused('authority_ways', {**good, **bad})
        for name in good:
            self.refused('authority_ways', {k: v for k, v in good.items() if k != name})

    # -- contact -------------------------------------------------------------------------------------

    def test_contact_statement_built_by_the_device(self):
        for address, seq in [('me@example.org', 1), ('none', 2), ('x', 2**20), ('q' * 256, 0)]:
            with self.subTest(address=address[:8], seq=seq):
                sig = self.dev.contact(CTX, address, seq, expect_pubkey=OWNER, expect_hash_pubkey=OWNER_HASH)
                self.assertTrue(verify_owner_message(OWNER, OWNER_HASH, CTX, P.contact_statement(address, seq), *sig))

    def test_contact_bad_input_refused(self):
        hc = ae_host_commit(os.urandom(32))
        for address in ('', 'a b', 'café', 'q' * 257, 'a\nb', 5, None):
            with self.subTest(address=address):
                self.refused('authority_contact', {'context': CTX, 'address': address, 'sequence': 1,
                                                   'ae_host_commitment': hc})
        self.refused('authority_contact', {'context': CTX, 'sequence': 1, 'ae_host_commitment': hc})
        self.refused('authority_contact', {'context': CTX, 'address': 'a@b', 'ae_host_commitment': hc})
        self.refused('authority_contact', {'context': 'BAD', 'address': 'a@b', 'sequence': 1, 'ae_host_commitment': hc})


if __name__ == '__main__':
    unittest.main()
