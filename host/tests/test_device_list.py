"""The list of sites that the device carries (docs/PASSWORDS.md section 3).

  python3 -m unittest tests.test_device_list                               how it is packed
  DEVICE=tcp:127.0.0.1:30121 python3 -m unittest tests.test_device_list    and a device that carries it for two computers:
                                                                           an emulator or a debug board"""

import hashlib
import json
import os
import tempfile
import unittest
import zlib

from authority import aead
from authority import keys as K
from authority import passwords as W
from authority import sites as S
from authority.device import LIST_MAX, LIST_PART, DeviceError
from authority.secret_store import FileStore, StoreHolder, everyday_record, put_everyday
from desktop import carry
from tests.listed import now
from tests.test_device import MNEMONIC, connect

SEED = K.bip39_seed(MNEMONIC)
NONE = bytes(32)


def branches(generation):
    return [K.everyday_branch(SEED, 0, generation)]


def packed(plain: bytes, generation=0) -> bytes:
    return b'AKL1' + generation.to_bytes(4, 'big') + bytes(12) + aead.encrypt(
        W.list_key(branches(generation)), bytes(12), f'allodial-key carried list 1|0|{generation}'.encode(), plain)


class Packed(unittest.TestCase):
    def test_there_and_back(self):
        a = S.Sites()
        for i in range(40):
            a.add(f'shop{i}.example', now(3), 'me@mail.example')
        raw = a.carry(branches(3), 3)
        self.assertEqual((len(raw) - 36) % 512, 0)
        self.assertEqual(S.Sites.carried_generation(raw), 3)
        self.assertEqual(S.Sites.carried(raw, branches(3)).inside(), a.inside())

    def test_what_is_not_one(self):
        good = S.Sites().carry(branches(0), 0)
        for raw in (b'', b'AKL2' + good[4:], good[:-1], good[:19], good[:4] + b'\0\0\0\1' + good[8:], good + b'\0'):
            with self.assertRaises(S.SitesError) as e:
                S.Sites.carried(raw, branches(0))
            self.assertNotIsInstance(e.exception, S.NewerApp)
        inside = zlib.compress(b'{"since":0,"sites":[]}')
        self.assertEqual(S.Sites.carried(packed(inside), branches(0)).entries, {})
        for plain in (b'', b'{}', inside[:-1], inside + b'\0\1', zlib.compress(b'{"sites":7}'), zlib.compress(b'[1'),
                      zlib.compress(b' ' * (S.SIZE_MAX + 1) + inside)):
            with self.assertRaises(S.NewerApp):
                S.Sites.carried(packed(plain), branches(0))

    def test_the_same_site_added_on_two_computers(self):
        a, b = S.Sites(), S.Sites()
        a.add('shop.example', now())
        b.add('shop.example', now())
        self.assertEqual((a.merge(b), b.merge(a)), (0, 0))
        self.assertEqual((a.inside(), len(a.entries)), (b.inside(), 1))

    def test_two_changes_in_the_same_second(self):
        e = S.Sites().add('shop.example', now())
        how = dict(e['now'], number=1)
        versions = [dict(e, now=how), dict(e, now=dict(how, kind='device')), dict(e, now=how, before=e['now']), dict(e, login='me'),
                    dict(e, gone=True)]
        for x in versions:
            for y in versions:
                a, b = S.Sites([x]), S.Sites([y])
                a.merge(b)
                b.merge(a)
                self.assertEqual(a.inside(), b.inside())
                self.assertEqual(a.entries[e['id']]['gone'], x['gone'] and y['gone'])

    def test_a_list_that_has_it_twice(self):
        e = S.Sites().add('shop.example', now())
        for mine in 'abc':
            a = S.Sites([dict(e, id=mine * 16)])
            b = S.Sites([dict(e, id=i * 16) for i in 'abc' if i != mine])
            for _ in range(2):      # as the device goes back and forth
                a.merge(b)
                b.merge(a)
            self.assertEqual(a.inside(), b.inside())


@unittest.skipUnless(os.environ.get('DEVICE'), 'DEVICE is not set')
class OnTheDevice(unittest.TestCase):
    def setUp(self):
        self.dev = connect()
        self.addCleanup(self.dev.close)
        self.dev.call('debug_clean_reset')
        self.addCleanup(self.dev.call, 'debug_clean_reset')
        self.dev.debug_set_mnemonic(MNEMONIC)

    def refused(self, message, call, *args):
        with self.assertRaises(DeviceError) as e:
            call(*args)
        self.assertEqual(e.exception.message, message)

    def part(self, raw, part, was=NONE, digest=None, size=None):
        return self.dev.call('authority_put_list', {
            'was': was, 'size': len(raw) if size is None else size, 'hash': digest or hashlib.sha256(raw).digest(), 'part': part,
            'data': raw[part * LIST_PART:(part + 1) * LIST_PART]})

    def test_what_is_put_is_what_is_got(self):
        self.assertEqual(self.dev.get_list(), (NONE, b''))
        was = NONE
        for n in (1, LIST_PART - 1, LIST_PART, LIST_PART + 1, LIST_MAX, 5 * LIST_PART, 9):
            raw = os.urandom(n)
            self.assertEqual(self.dev.put_list(raw, was), hashlib.sha256(raw).digest())
            was, got = self.dev.get_list()
            self.assertEqual(got, raw)
            self.assertEqual(self.dev.get_list(unless=was), (was, None))

    def test_what_is_refused(self):
        raw = os.urandom(3 * LIST_PART)
        was = self.dev.put_list(raw, NONE)
        self.refused('The list has changed', self.dev.put_list, b'x', NONE)
        self.refused('Invalid list', self.dev.put_list, os.urandom(LIST_MAX + 1), was)
        for args in ((b'', 0), (raw, 3), (raw, 0, was, None, 0), (raw, 0, was, None, 1 << 31), (raw, 1 << 31), (raw, 0, b'x')):
            self.refused('Invalid list', self.part, *args)
        self.refused('Not the next part', self.part, raw, 1, was)
        for part in (3, 1 << 31, (1 << 21) + 1):
            self.refused('Invalid part', self.dev.call, 'authority_get_list', {'part': part})
        new = os.urandom(3 * LIST_PART)
        self.part(new, 0, was)
        self.part(new, 1, was)
        self.refused('Not the next part', self.part, new, 1, was)
        self.refused('Not the next part', self.part, new, 2, was)       # started over from the beginning only
        self.part(new, 0, was)
        self.refused('Not the next part', self.part, new, 1, was, b'h' * 32)
        for i in range(2):
            self.part(new, i, was, b'h' * 32)
        self.refused('Failed to write the list', self.part, new, 2, was, b'h' * 32)     # its hash is another
        self.assertEqual(self.dev.get_list(), (was, raw))                               # and what was there still is
        self.assertEqual(self.dev.get_list(unless=was)[1], None)

    def test_locked_and_erased(self):
        with tempfile.TemporaryDirectory() as home:
            holder = StoreHolder(FileStore(home))
            self.dev.auth_user(holder=holder)
            was = self.dev.put_list(b'list', NONE)
            self.dev.call('logout')
            for call in (self.dev.get_list, lambda: self.dev.put_list(b'x', was)):
                with self.assertRaises(DeviceError) as e:
                    call()
                self.assertEqual(e.exception.code, -32002)
            self.dev.auth_user(holder=holder)
            self.assertEqual(self.dev.get_list()[1], b'list')
        self.dev.call('debug_clean_reset')
        self.dev.debug_set_mnemonic(MNEMONIC)
        self.assertEqual(self.dev.get_list(), (NONE, b''))

    def test_two_computers(self):
        with tempfile.TemporaryDirectory() as tmp:
            homes = [os.path.join(tmp, n) for n in 'ab']
            stores = [FileStore(h) for h in homes]
            for s in stores:
                put_everyday(s, 0, everyday_record(0, 0, branches(0)))

            def list_of(i):
                raw = S.read(homes[i])
                return S.Sites.open(raw, branches(S.Sites.head(raw)['generation']), 0, S.Sites.head(raw)['generation'])

            def edit(i, act):
                sites = list_of(i) if S.read(homes[i]) else S.Sites()
                out = act(sites)
                S.write(os.path.join(homes[i], S.NAME), sites.seal(branches(0), 0, 0))
                return out

            def sync(i):
                n = carry.sync(self.dev, homes[i], stores[i])
                self.assertEqual(carry.state(homes[i]), ('same', 0))
                return n
            self.assertEqual((carry.state(homes[0]), sync(0)), (('never', 0), 0))
            a = edit(0, lambda s: s.add('a.example', now()))
            edit(1, lambda s: s.add('b.example', now()))
            for i in range(2):
                edit(i, lambda s: s.add('both.example', now()))
            self.assertEqual(carry.state(homes[0]), ('changed', 0))
            self.assertEqual([sync(0), sync(1), sync(0), sync(1)], [0, 1, 1, 0])
            self.assertEqual(list_of(0).inside(), list_of(1).inside())
            self.assertEqual([e['site'] for e in list_of(0).shown()], ['a.example', 'b.example', 'both.example'])
            at = self.dev.get_list()[0]
            edit(0, lambda s: s.remove(a['id']))
            edit(1, lambda s: s.change(a['id'], now()))         # the later one counts
            self.assertEqual([sync(0), sync(1), sync(0)], [0, 0, 1])
            self.assertNotEqual(self.dev.get_list()[0], at)
            self.assertTrue(list_of(0).entries[a['id']]['before'])
            os.unlink(os.path.join(homes[1], S.NAME))       # lost, and back again
            self.assertEqual(sync(1), 3)
            self.assertEqual(list_of(0).inside(), list_of(1).inside())
            self.assertNotIn(b'example', json.dumps(self.dev.get_list()[1].hex()).encode())


if __name__ == '__main__':
    unittest.main()
