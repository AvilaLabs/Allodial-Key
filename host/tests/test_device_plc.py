"""The device's key for a public account (docs/PUBLIC.md), with made-up accounts and against the independent Python.

  DEVICE=tcp:localhost:30121 python3 -m unittest tests.test_device_plc       needs a debug build, like test_device
"""

import hashlib
import os
import unittest

from authority import keys as K
from authority import plc
from authority.device import Device, DeviceError
from authority.message import MessageError
from authority.secp import ecdsa_host_commit, ecdsa_host_verify
from tests import device_ecdsa
from tests.plc_world import DID, account, other_key, sign
from tests.test_device import BAD_PARAMETERS, MNEMONIC, PROTOCOL_ERROR, SEED, USER_CANCELLED, connect
from tests.test_device_keyset import fixed_words


def key(seeds, did=DID, wallet=0) -> str:
    return plc.did_key(plc.public(plc.secret(seeds, wallet, did)))


class PublicAccount(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            cls.dev = connect()
            cls.dev.version_info()
        except (OSError, TimeoutError) as e:
            raise unittest.SkipTest(f'no device: {e}')

    @classmethod
    def tearDownClass(cls):
        cls.dev.debug_set_mnemonic(MNEMONIC)
        cls.dev.close()

    def setUp(self):
        self.dev.debug_set_mnemonic(MNEMONIC)
        self.mine = key([SEED])

    def record(self, *keys, **more) -> dict:
        """A signed operation with these keys in control."""
        return sign(account(keys=list(keys), **more), 1)

    def refused(self, now, new, code=BAD_PARAMETERS, says=''):
        with self.assertRaises(DeviceError) as cm:
            self.dev.sign_plc(DID, now, new)
        self.assertEqual(cm.exception.code, code, cm.exception.message)
        self.assertIn(says, cm.exception.message)
        self.dev.version_info()

    def test_key_is_the_reference_one(self):
        self.assertEqual(self.dev.get_plc_key(DID), self.mine)
        self.assertEqual(self.dev.get_plc_key(DID, wallet=3), key([SEED], wallet=3))
        other = 'did:plc:' + 'a' * 24
        self.assertEqual(self.dev.get_plc_key(other), key([SEED], other))
        for did in ('did:plc:' + 'a' * 23, 'did:plc:' + 'a' * 25, 'did:plc:' + 'A' * 24, 'did:plc:' + '1' * 24, 'did:web:' + 'a' * 24, '', 7):
            with self.assertRaises(DeviceError) as cm:
                self.dev.call('authority_get_plc_key', {'did': did})
            self.assertEqual(cm.exception.code, BAD_PARAMETERS)
            with self.assertRaises(MessageError):
                self.dev.get_plc_key(did)

    def test_signs_what_changes(self):
        now = self.record(self.mine, other_key(1))
        for change in ({'services': {'atproto_pds': {'type': 'AtprotoPersonalDataServer', 'endpoint': 'https://new.example'}}},
                       {'alsoKnownAs': ['at://bob.example']}, {'verificationMethods': {'atproto': other_key(9)}},
                       {'rotationKeys': [self.mine]}, {'rotationKeys': [self.mine, other_key(2), other_key(1)]}, {}):
            new = plc.after(now, **change)
            self.assertIsNotNone(plc.pages(DID, now, new, self.mine, self.mine))
            op = self.dev.sign_plc(DID, now, new)
            self.assertEqual(plc.unsigned(op), new)
            self.assertEqual(plc.signer(op, now['rotationKeys']), 0)

    def test_comes_before_a_key_above_it(self):
        now = self.record(other_key(1), self.mine)
        op = self.dev.sign_plc(DID, now, plc.after(now, rotationKeys=plc.with_first(now, self.mine)))
        self.assertEqual(plc.signer(op, now['rotationKeys']), 1)
        self.refused(now, plc.after(now), says='first')

    def test_refuses(self):
        now = self.record(self.mine, other_key(1))
        self.refused(self.record(other_key(1), other_key(2)), plc.after(self.record(other_key(1), other_key(2)), rotationKeys=[self.mine]),
                     says='no key')
        self.refused(now, dict(plc.after(now), prev=plc.cid(self.record(self.mine))), says='next')
        self.refused(now, dict(plc.after(now), prev=None), says='next')
        self.refused(now, plc.after(now, rotationKeys=[other_key(1)]), says='first')
        self.refused(now, plc.after(now, rotationKeys=[other_key(1), self.mine]), says='first')
        self.refused(now, dict(plc.after(now), sig=now['sig']), says='operation')
        self.refused(plc.unsigned(now), plc.after(plc.unsigned(now)), says='operation')
        # the key of another account of this device's
        elsewhere = self.record(key([SEED], 'did:plc:' + 'a' * 24))
        self.refused(elsewhere, plc.after(elsewhere, rotationKeys=[self.mine]), says='no key')

    def test_bytes_that_are_not_an_operation(self):
        now = self.record(self.mine)
        good = plc.encode(plc.after(now))
        tomb = plc.encode({'type': 'plc_tombstone', 'prev': plc.cid(now)})
        for raw in (b'', b'\xa0', good[:-1], good + b'\0', tomb, bytes(7501), good.replace(b'plc_operation', b'plc_operatiom')):
            for given in ({'from': raw, 'to': good}, {'from': plc.encode(now), 'to': raw}):
                with self.assertRaises(DeviceError) as cm:
                    self.dev.call('authority_sign_plc', {'did': DID, 'ae_host_commitment': bytes(32), **given})
                self.assertEqual(cm.exception.code, BAD_PARAMETERS)

    def exchange(self, rho, opened=None):
        now = self.record(self.mine)
        new = plc.after(now, alsoKnownAs=['at://bob.example'])
        r = self.dev.call('authority_sign_plc', {'did': DID, 'from': plc.encode(now), 'to': plc.encode(new),
                                                 'ae_host_commitment': ecdsa_host_commit(rho)})
        ident = hashlib.sha256(plc.encode(new)).digest()
        self.assertEqual(r['id'], ident)
        return ident, r, self.dev.call('authority_signature', {'ae_host_entropy': opened or rho})['signature']

    def test_the_nonce_has_our_entropy(self):
        seen = set()
        for i in range(4):
            rho = os.urandom(32)
            ident, r, sig = self.exchange(rho)
            self.assertTrue(ecdsa_host_verify(ident, r['pubkey'], sig, rho, r['signer_commitment']))
            self.assertFalse(ecdsa_host_verify(ident, r['pubkey'], sig, os.urandom(32), r['signer_commitment']))
            seen.add(sig[:32])
            self.assertEqual(self.exchange(rho)[2], sig)      # the same request once more tells nothing new
        self.assertEqual(len(seen), 4)

    def test_the_nonce_is_made_as_the_text_says(self):
        for _ in range(4):
            rho = os.urandom(32)
            ident, r, sig = self.exchange(rho)
            self.assertEqual((r['signer_commitment'], sig), device_ecdsa.sign(plc.secret([SEED], 0, DID), ident, rho))

    def test_other_entropy_or_message_ends_it(self):
        with self.assertRaises(DeviceError) as cm:
            self.exchange(os.urandom(32), opened=os.urandom(32))
        self.assertEqual(cm.exception.code, BAD_PARAMETERS)
        now = self.record(self.mine)
        self.dev.call('authority_sign_plc', {'did': DID, 'from': plc.encode(now), 'to': plc.encode(plc.after(now)),
                                             'ae_host_commitment': ecdsa_host_commit(bytes(32))})
        with self.assertRaises(DeviceError) as cm:
            self.dev.call('get_version_info')
        self.assertEqual(cm.exception.code, PROTOCOL_ERROR)
        self.dev.version_info()

    def test_the_largest_operation(self):
        far = 'x' * 240
        now = self.record(self.mine, *(other_key(i) for i in range(4)), names=[f'at://{i}{far}' for i in range(10)],
                          methods={f'{i}{far[:200]}': other_key(i) for i in range(5)},
                          services={f'{i}{far[:90]}': {'type': far[:120], 'endpoint': far[:220]} for i in range(5)})
        self.assertGreater(len(plc.encode(now)), 6000)
        few, many = (plc.after(now, alsoKnownAs=[f'at://{i}{far}' for i in range(n, n + 10)]) for n in (3, 4))
        self.assertEqual(len(plc.pages(DID, now, few, self.mine, self.mine)), 30)
        self.assertEqual(plc.unsigned(self.dev.sign_plc(DID, now, few)), few)
        self.assertIsNone(plc.pages(DID, now, many, self.mine, self.mine))
        self.refused(now, many, says='displayed')       # nobody would read that much, and a board has no room for it

    def test_several_seeds(self):
        words = [fixed_words(i) for i in range(3)]
        seeds = [K.bip39_seed(w) for w in words]
        self.dev.debug_set_mnemonic(words[0], mnemonics=words[1:], threshold=2)
        mine = key(seeds)
        self.assertEqual(self.dev.get_plc_key(DID), mine)
        now = self.record(mine, other_key(1))
        self.dev.sign_plc(DID, now, plc.after(now, alsoKnownAs=[]))
        # one from before some were added is still this device's, and the new one takes its place
        for n in (1, 2):
            now = self.record(key(seeds[:n]), other_key(1))
            self.refused(now, plc.after(now, alsoKnownAs=[]), says='first')
            op = self.dev.sign_plc(DID, now, plc.after(now, rotationKeys=plc.with_first(now, mine, key(seeds[:n]))))
            self.assertEqual(op['rotationKeys'], [mine, other_key(1)])
            self.assertEqual(plc.signer(op, now['rotationKeys']), 0)

    def test_a_replaced_seed_hands_over(self):
        old, words = fixed_words(20), fixed_words(1)
        self.dev.debug_set_mnemonic(words, old=[(1, old)])
        was, mine = key([K.bip39_seed(old)]), key([K.bip39_seed(words)])
        self.assertEqual(self.dev.get_plc_key(DID), mine)
        now = self.record(was, other_key(1))
        self.refused(now, plc.after(now), says='first')
        op = self.dev.sign_plc(DID, now, plc.after(now, rotationKeys=plc.with_first(now, mine, was)))
        self.assertEqual((op['rotationKeys'], plc.signer(op, now['rotationKeys'])), ([mine, other_key(1)], 0))
        # and the old one goes, as the screen says.  Whoever has the old seed could go on with it
        self.refused(now, plc.after(now, rotationKeys=[mine, was, other_key(1)]), says='stay')
        self.dev.debug_set_mnemonic(words)
        self.refused(now, plc.after(now, rotationKeys=[mine]), says='no key')

    def test_which_keys_in_the_record_were_its_own(self):
        words, before = [fixed_words(i) for i in range(3)], [fixed_words(20 + i) for i in range(2)]
        new, old = [K.bip39_seed(w) for w in words], [K.bip39_seed(w) for w in before]
        self.dev.debug_set_mnemonic(words[0], mnemonics=words[1:], threshold=2, old=[(1, before[0]), (2, before[1])])
        mine, both, first, grown = key(new), key(old), key([old[0], new[1]]), key(new[:2])
        now = self.record(first, other_key(1), mine, grown, both)       # one with fewer seeds, and one of two replaced
        found = self.dev.get_plc_keys(DID, now)
        self.assertEqual((found[0], set(found[1])), (mine, {first, grown, both}))
        self.assertEqual(self.dev.get_plc_keys(DID, self.record(mine, other_key(1))), (mine, []))
        self.assertEqual(self.dev.get_plc_keys(DID, self.record(other_key(1))), (mine, []))
        # and none of them may stay
        self.dev.sign_plc(DID, now, plc.after(now, rotationKeys=[mine, other_key(1)]))
        for stays in (first, grown, both):
            self.refused(now, plc.after(now, rotationKeys=[mine, other_key(1), stays]), says='stay')
        for wrong in (b'', b'\xa0', plc.encode(now)[:-1], bytes(7501), 1):
            with self.assertRaises(DeviceError) as cm:
                self.dev.call('authority_get_plc_key', {'did': DID, 'from': wrong})
            self.assertEqual(cm.exception.code, BAD_PARAMETERS)

    def test_an_interrupted_replacement(self):
        """The first seed is in the old one's place too.  That must not hide a key that another slot had before."""
        words, before = [fixed_words(i) for i in range(3)], [fixed_words(20 + i) for i in range(2)]
        new, old = [K.bip39_seed(w) for w in words], [K.bip39_seed(w) for w in before]
        self.dev.debug_set_mnemonic(words[0], mnemonics=words[1:], threshold=2,
                                    old=[(1, words[0]), (2, before[0]), (3, before[1])])
        mine, was = key(new), key([new[0], old[0], new[2]])
        now = self.record(mine, was)
        self.assertEqual(self.dev.get_plc_keys(DID, now), (mine, [was]))
        self.refused(now, plc.after(now, rotationKeys=[mine, was]), says='stay')

    def test_nobody_learns_whose_an_account_is(self):
        """Neither from what is said, with nothing on the screen to approve."""
        said = set()
        for now in (self.record(self.mine, other_key(1)), self.record(other_key(2), other_key(1))):
            with self.assertRaises(DeviceError) as cm:
                self.dev.sign_plc(DID, now, plc.after(now, rotationKeys=[other_key(1)]))
            said.add((cm.exception.code, cm.exception.message))
        self.assertEqual(len(said), 1)

    def test_seeds_replaced_one_after_the_other(self):
        words, before = [fixed_words(i) for i in range(3)], [fixed_words(20 + i) for i in range(2)]
        new, old = [K.bip39_seed(w) for w in words], [K.bip39_seed(w) for w in before]
        self.dev.debug_set_mnemonic(words[0], mnemonics=words[1:], threshold=2, old=[(1, before[0]), (2, before[1])])
        mine = key(new)
        for seeds in ([old[0], old[1], new[2]], [new[0], old[1], new[2]], [old[0], new[1], new[2]], [old[0], old[1]]):
            now = self.record(key(seeds), other_key(1))
            op = self.dev.sign_plc(DID, now, plc.after(now, rotationKeys=plc.with_first(now, mine, key(seeds))))
            self.assertEqual(plc.signer(op, now['rotationKeys']), 0)
        now = self.record(key([new[1], new[0], new[2]]), other_key(1))
        self.refused(now, plc.after(now, rotationKeys=[mine]), says='no key')


class Forged(unittest.TestCase):
    """A device that signs, says or shows something else is caught.  No device needed."""

    class Fake(Device):
        def __init__(self, **change):
            self.change, self.ended, self.next_id = change, 0, 0

        def call(self, method, params=None, timeout=600):
            if method == 'cancel':
                self.ended += 1
                return None
            if method == 'authority_sign_plc':
                self.asked = params
                return {'id': hashlib.sha256(params['to']).digest(), 'pubkey': plc.public(plc.secret([SEED], 0, DID)),
                        'signer_commitment': plc.public(bytes(31) + b'\5'), **self.change}
            return {'signature': bytes(31) + b'\1' + bytes(31) + b'\1'}

    def test_caught(self):
        now = sign(account(keys=[key([SEED])]), 1)
        for change, says in (({'id': bytes(32)}, 'something else'), ({'pubkey': plc.public(bytes(31) + b'\7')}, 'another key'),
                             ({'pubkey': b'x'}, 'bad commitment'), ({'signer_commitment': None}, 'bad commitment'), ({}, 'bad signature')):
            dev = self.Fake(**change)
            with self.assertRaisesRegex(DeviceError, says):
                dev.sign_plc(DID, now, plc.after(now))
            self.assertEqual(dev.ended, 1)


if __name__ == '__main__':
    unittest.main()
