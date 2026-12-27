"""What somebody without the PIN can do to a device: over the cable, with a temporary wallet, or by writing its flash.

  DEVICE=tcp:127.0.0.1:30123 python3 -m unittest tests.test_device_hostile
"""

import hashlib
import os
import tempfile
import unittest

from authority.device import DeviceError
from authority.holder_store import HolderFile, NotOurDevice
from tests.test_device import MNEMONIC, connect
from tests.test_device_keyset import MNEMONICS
from tests.ui_driver import nvs_build, nvs_parse


DEVICE = os.environ.get('DEVICE')


@unittest.skipUnless(DEVICE, 'needs DEVICE')
class Hostile(unittest.TestCase):
    def setUp(self):
        self.d = connect()
        self.addCleanup(self.d.close)
        self.d.call('debug_clean_reset')
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.addCleanup(self.d.call, 'debug_clean_reset')
        self.A, self.B = HolderFile(t.name + '/a/h.json'), HolderFile(t.name + '/b/h.json')

    def test_no_number_of_its_own(self):
        """Before it is unlocked a device does not say which one it is."""
        self.assertNotIn('EFUSEMAC', self.d.version_info())

    def test_temporary_wallet(self):
        """Anyone can load one, with no PIN: the list and the computers of the wallet that is locked are out of reach."""
        d = self.d
        d.debug_set_mnemonic(MNEMONIC)
        self.assertTrue(d.auth_user(holder=self.A))
        second = d.add_holder(self.B)
        kept = b'sealed' * 100
        now = d.put_list(kept, bytes(32))
        d.call('logout')
        d.debug_set_mnemonic('zoo ' * 11 + 'wrong', temporary=True)
        self.assertTrue(d.call('auth_user', {'network': 'mainnet'}))
        (first,) = self.A.ids()
        for ask in (lambda: d.prove(self.A), lambda: d.call('authority_prove', {'id': first, 'nonce': bytes(32)}), d.get_list, d.list_holders, lambda: d.remove_holder(second), lambda: d.put_list(b'x', now)):
            with self.assertRaises((DeviceError, NotOurDevice)):
                ask()
        d.call('logout')
        self.assertTrue(d.auth_user(holder=self.A))
        self.assertEqual(len(d.list_holders()), 2)
        self.assertEqual(d.get_list(), (hashlib.sha256(kept).digest(), kept))

    def nvs(self) -> list:
        return nvs_parse(self.d.call('libjade_request', {'request': 'get_nvs'}))

    def load(self, entries: list):
        self.d.call('debug_clean_reset')
        self.d.call('libjade_request', {'request': 'set_nvs', 'bytes': nvs_build(entries)})

    @unittest.skipUnless((DEVICE or '').startswith('tcp'), 'writes the flash of the software device')
    def test_seeds_taken_away(self):
        """A device with several seeds does not become one with the first alone."""
        d = self.d
        d.debug_set_mnemonic(MNEMONICS[0], mnemonics=MNEMONICS[1:3], threshold=2)
        self.assertTrue(d.auth_user(holder=self.A))
        self.assertEqual(d.key_set_info()[:2], (3, 2))
        image = self.nvs()
        self.assertIn('seeds', [e[1] for e in image])
        d.call('logout')
        self.load([e for e in image if e[1] != 'seeds'])
        try:
            self.assertFalse(d.auth_user(holder=self.A))
        except DeviceError:
            pass
        self.assertNotEqual(d.version_info()['JADE_STATE'], 'READY')
        self.load(image)
        self.assertTrue(d.auth_user(holder=self.A))
        self.assertEqual(d.key_set_info()[:2], (3, 2))

    @unittest.skipUnless((DEVICE or '').startswith('tcp'), 'reads the flash of the software device')
    def test_wrong_pins_leave_nothing(self):
        """Three wrong PINs clear the settings and the erase PIN too, not only the keys."""
        d = self.d
        d.debug_set_mnemonic(MNEMONIC)
        self.assertTrue(d.auth_user(holder=self.A))
        d.put_list(b'sealed', bytes(32))
        d.call('logout')
        image = self.nvs()
        space = image[0][0]
        self.load(image + [(space, 'walleterasepin', bytes([1, 2, 3, 4, 5, 6])), (space, 'idletimeout', b'\x58\x02')])
        for _ in range(3):
            d.call('debug_set_pin', {'pin': 999999})
            try:
                self.assertFalse(d.auth_user(holder=self.A))
            except DeviceError:
                pass
        d.call('debug_set_pin', {'pin': 12345})
        self.assertEqual(self.nvs(), [])


if __name__ == '__main__':
    unittest.main()
