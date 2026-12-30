"""How often a computer may have the device write a new list of sites: 20 times at once, then once in ten minutes.

  tests/c/build.sh && python3 -m unittest tests.test_write_limit       the counting, with times made up here
  DEVICE=tcp:127.0.0.1:30121 python3 -m unittest tests.test_write_limit    and a device that was started for this"""

import hashlib
import os
import subprocess
import tempfile
import unittest

from authority import keys as K
from authority import sites as S
from authority.device import LIST_PART, TOO_OFTEN, DeviceError
from authority.secret_store import FileStore, StoreHolder, everyday_record, put_everyday
from desktop import carry
from tests.listed import now
from tests.test_device import MNEMONIC, connect

CLI = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'build', 'write_limit_cli')
AT_ONCE, PERIOD = 20, 600


@unittest.skipUnless(os.path.exists(CLI), 'tests/c/build.sh has not been run')
class Counting(unittest.TestCase):
    def taken(self, *times, period=PERIOD):
        out = subprocess.run([CLI], input=''.join(f'{t % 2 ** 32} {period}\n' for t in times), capture_output=True, text=True, check=True)
        return [int(x) for x in out.stdout.split()]

    def test_so_many_at_once_and_then_one_for_each_period(self):
        for start in (0, 1, 12345, 2 ** 32 - 100, 2 ** 32 - PERIOD):    # the clock may go around in between
            self.assertEqual(self.taken(*[start] * 25), [1] * 20 + [0] * 5)
            times = [start] * AT_ONCE + [start + PERIOD - 1, start + PERIOD, start + PERIOD, start + 2 * PERIOD - 1, start + 2 * PERIOD]
            self.assertEqual(self.taken(*times)[AT_ONCE:], [0, 1, 0, 0, 1])

    def test_a_refusal_does_not_put_it_off(self):
        times = [0] * AT_ONCE + list(range(1, 3 * PERIOD + 1))
        self.assertEqual([i for i, ok in enumerate(self.taken(*times)[AT_ONCE:], 1) if ok], [PERIOD, 2 * PERIOD, 3 * PERIOD])

    def test_never_more_than_so_many(self):
        for idle in (AT_ONCE * PERIOD, 1000 * PERIOD, 2 ** 31):
            self.assertEqual(sum(self.taken(*[0] * AT_ONCE, *[idle] * 50)), 2 * AT_ONCE)
        self.assertEqual(sum(self.taken(*[0] * AT_ONCE, *[5 * PERIOD] * 50)), AT_ONCE + 5)

    def test_in_any_stretch_of_time(self):
        # one that asks all the time gets what is allowed, and not one more
        times = list(range(0, 100 * PERIOD, 7))
        self.assertEqual(sum(self.taken(*times)), AT_ONCE + times[-1] // PERIOD)


@unittest.skipUnless(os.environ.get('DEVICE'), 'DEVICE is not set')
class OnTheDevice(unittest.TestCase):
    """In one go: what is used up stays so until ten minutes later."""
    def begin(self, raw, was):
        return self.dev.call('authority_put_list', {'was': was, 'size': len(raw), 'hash': hashlib.sha256(raw).digest(), 'part': 0,
                                                    'data': raw[:LIST_PART]})

    def too_often(self, call, *args):
        with self.assertRaises(DeviceError) as e:
            call(*args)
        self.assertEqual(e.exception.code, TOO_OFTEN)

    def test_a_computer_that_does_not_stop(self):
        self.dev = dev = connect()
        self.addCleanup(dev.close)
        dev.call('debug_clean_reset')
        self.addCleanup(dev.call, 'debug_clean_reset')
        dev.debug_set_mnemonic(MNEMONIC)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        home, branches = tmp.name, [K.everyday_branch(K.bip39_seed(MNEMONIC), 0, 0)]
        store = FileStore(home)
        holder = StoreHolder(store)
        dev.auth_user(holder=holder)
        put_everyday(store, 0, everyday_record(0, 0, branches))

        def edit(site):
            raw = S.read(home)
            sites = S.Sites.open(raw, branches, 0, 0) if raw else S.Sites()
            sites.add(site, now())
            S.write(os.path.join(home, S.NAME), sites.seal(branches, 0, 0))
        edit('a.example')
        self.assertEqual(carry.sync(dev, home, store), 0)
        was, kept = dev.get_list()
        for _ in range(5):                      # requests that are refused for another reason take nothing
            with self.assertRaises(DeviceError) as e:
                dev.put_list(b'x', b'h' * 32)
            self.assertEqual(e.exception.message, 'The list has changed')
        for _ in range(50):                     # nor does the list that is there already
            self.assertEqual(dev.put_list(kept, was), was)
        half = os.urandom(3 * LIST_PART)
        for _ in range(AT_ONCE - 1):            # what is begun counts, finished or not
            self.assertTrue(self.begin(half, was))
        # the last one that was begun goes on to its end
        for part in (1, 2):
            dev.call('authority_put_list', {'was': was, 'size': len(half), 'hash': hashlib.sha256(half).digest(), 'part': part,
                                            'data': half[part * LIST_PART:(part + 1) * LIST_PART]})
        was = hashlib.sha256(half).digest()
        self.assertEqual(dev.get_list(), (was, half))
        self.assertEqual(dev.put_list(half, was), was)
        for _ in range(5):
            self.too_often(self.begin, os.urandom(9), was)
        dev.call('logout')                      # locking gives nothing back
        dev.auth_user(holder=holder)
        self.too_often(dev.put_list, b'x', was)
        self.assertEqual(dev.get_list(), (was, half))

        # the app, told to put its own list in the place of that one: nothing is lost on either side, and it tries again
        edit('b.example')
        ours = S.read(home)
        for _ in range(3):
            self.assertEqual(carry.sync(dev, home, store, over=True), 0)
            self.assertEqual(carry.state(home), (carry.LATER, 0))
            self.assertEqual((S.read(home), dev.get_list()), (ours, (was, half)))


if __name__ == '__main__':
    unittest.main()
