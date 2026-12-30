"""The key set in the device's storage (docs/DESIGN.md sections 6 and 7), against the unattended emulator:

  DEVICE=tcp:localhost:30141 python3 -m unittest tests.test_device_storage

The wallet is made with the debug setter, saved with a PIN (the unattended build enters it), locked and unlocked
again, so that what is read back is what was written.  The storage is the emulator's, a map of keys to values:
it has no size limit of its own, so the real partition's room is worked out from the blob sizes instead.
"""

import math
import os
import shutil
import tempfile
import unittest

from authority import keys as K
from authority.holder_store import HolderFile
from tests.test_device import connect
from tests.test_device_keyset import MNEMONICS, fixed_words, pairs_of
from tests.ui_driver import nvs_build, nvs_parse

CTX = 'shop.example'
VECTORS = os.path.join(os.path.dirname(__file__), 'vectors')


class Storage(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not os.environ.get('DEVICE', 'tcp').startswith('tcp'):
            raise unittest.SkipTest('reads and writes the flash of the software device')
        try:
            cls.dev = connect()
            cls.dev.version_info()
        except (OSError, TimeoutError) as e:
            raise unittest.SkipTest(f'no device: {e}')

    @classmethod
    def tearDownClass(cls):
        cls.dev.call('debug_clean_reset')
        cls.dev.debug_set_mnemonic(MNEMONICS[0])
        cls.dev.close()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.new_device()

    def new_device(self):
        """As it comes from its maker, and a computer that knows none yet"""
        self.holder = HolderFile(os.path.join(tempfile.mkdtemp(dir=self.tmp.name), 'holder', 'holder-secrets.json'))
        self.dev.call('debug_clean_reset')

    def storage(self):
        return {k: v for ns, k, v in nvs_parse(self.dev.call('libjade_request', {'request': 'get_nvs'}))}

    def lock_and_unlock(self):
        self.dev.call('logout')
        self.assertTrue(self.dev.auth_user(holder=self.holder))

    def test_a_v1_seeds_blob_still_loads(self):
        """What the firmware before the old seeds wrote (the seeds blob of version 1, made by 948b4dad's code: 2 of 3,
        the third seed device only): a board upgraded keeps its wallet, with no old seed and nothing rewritten."""
        with open(os.path.join(VECTORS, 'v1_seeds.nvs'), 'rb') as f:
            image = f.read()
        os.makedirs(os.path.dirname(self.holder.path), mode=0o700)
        shutil.copy(os.path.join(VECTORS, 'v1_holder_secrets.json'), self.holder.path)
        self.dev.call('libjade_request', {'request': 'set_nvs', 'bytes': image})
        self.assertTrue(self.dev.auth_user(holder=self.holder))
        self.assertEqual(self.dev.key_set_info(), (3, 2, [3], []))
        seeds = [K.bip39_seed(m) for m in MNEMONICS[:3]]
        self.assertEqual([self.dev.get_owner_keys(CTX, 0, s) for s in (1, 2, 3)], pairs_of(seeds, 0, CTX))
        self.assertEqual(self.dev.get_everyday_branches(0), [K.everyday_branch(s, 0, 0) for s in seeds])
        # the storage is as it was loaded: nothing was rewritten by loading it
        self.assertEqual(self.storage()['seeds'], dict((k, v) for _, k, v in nvs_parse(image))['seeds'])
        self.lock_and_unlock()
        self.assertEqual(self.dev.key_set_info(), (3, 2, [3], []))
        # and the old seed's actions work on it: a debug old seed is not stored, so it vanishes at the lock
        self.dev.debug_set_mnemonic(MNEMONICS[0], mnemonics=MNEMONICS[1:3], threshold=2, device_only=[3],
                                    old=[(2, MNEMONICS[3])])
        self.assertEqual(self.dev.key_set_info(), (3, 2, [3], [2]))

    def test_one_seed_with_no_old_seed_has_no_seeds_blob(self):
        self.dev.debug_set_mnemonic(MNEMONICS[0])
        self.assertTrue(self.dev.auth_user(holder=self.holder))
        self.assertIn('blob', self.storage())
        self.assertNotIn('seeds', self.storage())

    def test_a_key_set_is_stored_as_version_2(self):
        self.dev.debug_set_mnemonic(MNEMONICS[0], mnemonics=MNEMONICS[1:3], threshold=2, device_only=[3])
        self.assertTrue(self.dev.auth_user(holder=self.holder))
        self.assertIn('seeds', self.storage())
        self.lock_and_unlock()
        self.assertEqual(self.dev.key_set_info(), (3, 2, [3], []))

    def test_fifteen_of_fifteen_with_every_old_seed_is_stored_and_read_back(self):
        cur = [fixed_words(i) for i in range(15)]
        old = [(i + 1, fixed_words(30 + i)) for i in range(15)]
        self.dev.debug_set_mnemonic(cur[0], mnemonics=cur[1:], threshold=15, old=old)
        # the debug setter holds old seeds in memory only: what is stored is what a device with them saves, so
        # the old seeds are given to the saved state by the PIN setup that follows (keychain_store)
        self.assertTrue(self.dev.auth_user(holder=self.holder))
        seeds = self.storage()['seeds']
        # the blob is encrypted and authenticated: its length is the clear text's, rounded up, and a header
        worst = 6 + 29 * 68                                    # 14 current + 15 old records of 68 bytes + the header
        self.assertGreater(len(seeds), 0)
        self.assertLessEqual(len(seeds), worst + 16 + 16 + 32 + 16)
        entries = math.ceil(len(seeds) / 32) + 1               # NVS entries of 32 bytes, and the one that names it
        self.assertLess(entries, 126)                          # one page of a 16 KB partition holds 126
        self.lock_and_unlock()
        self.assertEqual(self.dev.key_set_info(), (15, 15, [], list(range(1, 16))))
        cur_seeds = [K.bip39_seed(w) for w in cur]
        old_seeds = [K.bip39_seed(w) for _, w in old]
        for slot in (1, 8, 15):
            self.assertEqual(self.dev.get_owner_keys(CTX, 0, slot), pairs_of(cur_seeds, 0, CTX)[slot - 1])
            self.assertEqual(self.dev.get_owner_keys(CTX, 0, slot, old=True), pairs_of(old_seeds, 0, CTX)[slot - 1])
        slots = tuple(range(1, 16))
        sigs = self.dev.sign(CTX, 'hello', slots=slots, old=slots)
        self.assertEqual(len(sigs), 15)

    # -- where the seeds come from (docs/DESIGN.md section 6) ------------------------------------------------------------

    def origins(self):
        return self.dev.seed_origins()

    def with_field(self, value):
        """The device with this in place of what it stored of it (None: nothing), unlocked"""
        self.dev.call('logout')
        entries = [(ns, k, v if k != 'origins' else value) for ns, k, v in self.entries if k != 'origins' or value is not None]
        self.dev.call('libjade_request', {'request': 'set_nvs', 'bytes': nvs_build(entries)})
        self.assertTrue(self.dev.auth_user(holder=self.holder))

    def test_where_a_seed_comes_from_is_never_in_the_way(self):
        """Missing, cut short, damaged or somebody else's: it is not known then, and the seeds are there, for one try of the PIN"""
        for origin in (2, 3, 18, 19, 16):
            self.new_device()
            self.dev.debug_set_mnemonic(MNEMONICS[0], mnemonics=MNEMONICS[1:3], threshold=2, old=[(1, MNEMONICS[3])], origin=origin)
            self.assertTrue(self.dev.auth_user(holder=self.holder))
            self.lock_and_unlock()
            self.assertEqual(self.origins(), ([origin, 0, 0], {1: 0}))
        self.entries = nvs_parse(self.dev.call('libjade_request', {'request': 'get_nvs'}))
        good, keys = self.storage()['origins'], [self.dev.get_owner_keys(CTX, 0, s) for s in (1, 2, 3)]
        self.with_field(good)
        self.assertEqual(self.origins()[0], [16, 0, 0])
        flipped = [good[:i] + bytes([good[i] ^ 1]) + good[i + 1:] for i in range(0, len(good), 7)]
        for bad in [None, b'\0', good[:-1], good[1:], good + b'\0', good * 9, bytes(len(good)), self.storage()['seeds'], self.storage()['blob'],
                    *(good[:n] for n in range(1, len(good), 11)), *flipped]:
            self.with_field(bad)
            self.assertEqual(self.origins(), ([0, 0, 0], {1: 0}))
            self.assertEqual([self.dev.get_owner_keys(CTX, 0, s) for s in (1, 2, 3)], keys)
            self.assertEqual(self.storage()['counter'], b'\3')
            # it is left as it is until there is something to say
            self.assertEqual(self.storage().get('origins'), bad)

    def test_a_wipe_takes_it_along(self):
        self.dev.debug_set_mnemonic(MNEMONICS[0], origin=3)
        self.assertTrue(self.dev.auth_user(holder=self.holder))
        self.assertIn('origins', self.storage())
        self.dev.call('debug_clean_reset')
        self.assertNotIn('origins', self.storage())
        self.dev.debug_set_mnemonic(MNEMONICS[0])
        self.assertEqual(self.origins(), ([0], {}))


if __name__ == '__main__':
    unittest.main()
