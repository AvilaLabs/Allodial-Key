"""Newer firmware for a device that has a key: the signed list, the update that keeps the key, and its place in the app.

  python3 -m unittest tests.test_desktop_update"""

import json
import os
import struct
import tempfile
import threading
import unittest
from unittest import mock

from authority import hashsig
from authority import keys as K
from authority.holder import SoftwareHolder
from authority.message import message_hash
from authority.secp import schnorr_sign
from desktop import flash, release, setup, telling
from desktop.bundle import Bundle
from tests import test_desktop as T
from tests import test_desktop_key as D
from tests import test_desktop_window as V
from tests.test_device import MNEMONIC

SEED = K.bip39_seed(MNEMONIC)
KEEP = 0xA000, 0x4000


def table(*rows) -> bytes:
    """An ESP-IDF partition table: (type, subtype, offset, size)."""
    return b''.join(struct.pack('<HBBII16sI', 0x50AA, *r, b'x', 0) for r in rows).ljust(3072, b'\xff')


LAYOUT = table((1, 2, *KEEP), (1, 0, 0xE000, 0x2000), (0, 0x10, 0x10000, 0x20000), (1, 4, 0xF0000, 0x1000))


def bundle(version='1.3.0', layout=LAYOUT, app_at=0x10000, debug=False, board='tdisplay'):
    return Bundle(board, 'esp32', version, debug, T.SIZE, [(0x1000, os.urandom(5000)), (0x9000, layout),
                                                           (0xE000, b'\xff' * 0x2000), (app_at, os.urandom(70001))])


def sign(d: dict, seed=SEED) -> dict:
    h = message_hash(release.CONTEXT, release.statement(d))
    return dict(d, sig=schnorr_sign(h, K.owner_seckey(seed, 0, release.CONTEXT), bytes(32)).hex(),
                hash_sig=hashsig.sign(hash_key(seed), h, bytes(hashsig.N)).hex())


def hash_key(seed):
    return SoftwareHolder([seed])._hash_key_of(seed, release.CONTEXT)


KEY = (K.owner_pubkey(SEED, 0, release.CONTEXT).hex(), hash_key(SEED).public.hex())


class Updating(unittest.TestCase):
    def test_the_key_stays(self):
        chip, b = T.Chip(), bundle()
        chip.flash[0x9000:0x9000 + 3072] = LAYOUT
        before, heard = bytes(chip.flash), []
        flash.install(chip, b, lambda phase, share: heard.append(phase), keep=True)
        for at, size in (KEEP, (0xF0000, 0x1000)):
            self.assertEqual(chip.flash[at:at + size], before[at:at + size])
        for offset, data in b.parts:
            self.assertEqual(chip.flash[offset:offset + len(data)], data)
        self.assertNotIn('erase', heard)

    def test_refused_and_nothing_changed(self):
        other = table((1, 2, 0xA000, 0x5000), (0, 0x10, 0x10000, 0x20000))
        for b in (bundle(layout=other), bundle(app_at=0xE0000), bundle(layout=b'\xff' * 3072)):
            chip = T.Chip()
            chip.flash[0x9000:0x9000 + 3072] = LAYOUT
            before = bytes(chip.flash)
            with self.assertRaisesRegex(flash.FlashError, 'Nothing was changed'):
                flash.install(chip, b, keep=True)
            self.assertEqual((bytes(chip.flash), chip.running), (before, 'app'))


class Silent(T.Talker):
    def write(self, data):
        pass


class NotAnswering(unittest.TestCase):
    def test_a_board_that_may_hold_a_key_is_not_erased_unasked(self):
        chip, b = T.Chip(), bundle()
        chip.flash[0x9000:0x9000 + 3072] = LAYOUT
        before = bytes(chip.flash)

        def run(chip, **kw):
            talkers = ([] if kw else [Silent(False)]) + [T.Talker(False, b.version)]
            chip.host_rate = flash.SLOW         # a port opened anew
            return setup.install('/dev/x', b, open_port=lambda p: chip, open_device=lambda p: T.Device(talkers.pop(0)), **kw)
        with self.assertRaisesRegex(setup.HasKey, 'may hold a key'):
            run(chip)
        self.assertEqual((bytes(chip.flash), chip.running), (before, 'app'))
        self.assertEqual(run(chip, erase_key=True)['JADE_STATE'], 'UNINIT')
        self.assertEqual(run(chip)['JADE_STATE'], 'UNINIT')         # nothing in its storage any more
        self.assertEqual(run(T.Chip())['JADE_STATE'], 'UNINIT')     # another maker's software
        for there, asks in ((table((1, 2, *KEEP), (1, 4, 0x50000, 0x1000)), True),      # another version, or Jade's own
                            (table((1, 2, *KEEP), (0, 0x10, 0x10000, 0x20000)), False)):
            chip = T.Chip()
            chip.flash[0x9000:0x9000 + 3072] = there
            if asks:
                with self.assertRaisesRegex(setup.HasKey, 'may hold a key'):
                    run(chip)
            else:
                run(chip)


class Release(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        bundle().write(os.path.join(self.dir, 'tdisplay.zip'))

    def fetch(self, name, most, url=None):
        with open(os.path.join(self.dir, name), 'rb') as f:
            return f.read()

    def publish(self, d):
        with open(os.path.join(self.dir, release.NAME), 'w') as f:
            json.dump(d, f)

    def look(self, have='1.2.0', board='tdisplay'):
        return release.look(board, have, self.fetch, KEY)

    def test_versions(self):
        order = ['1.0.42', '1.0.42-1-gab', '1.0.42-126-gebdaed76', '1.0.43', '1.1.0', '2.0.0-1-gab-dirty']
        for i, a in enumerate(order):
            for j, b in enumerate(order):
                self.assertEqual(release.newer(a, b), i > j, (a, b))
        self.assertFalse(release.newer('x', '1.0.0'))
        self.assertFalse(release.newer('1.0.0', ''))

    def test_a_signed_one(self):
        d = release.make(self.dir)
        self.publish(sign(d))
        f = self.look()
        self.assertEqual(f['version'], '1.3.0')
        b = release.download(f, os.path.join(self.dir, 'got'), self.fetch)
        self.assertEqual(b.version, '1.3.0')
        self.assertIsNone(self.look('1.3.0'))
        self.assertIsNone(self.look('1.3.1'))           # never back to an older one
        self.assertIsNone(self.look(board='s3'))
        bundle().write(os.path.join(self.dir, 'tdisplay.zip'))      # another file under the same name
        with self.assertRaisesRegex(release.ReleaseError, 'not the one'):
            release.download(f, os.path.join(self.dir, 'got'), self.fetch)

    def test_through_tor_or_not_at_all(self):
        with mock.patch.object(release.transport, 'opener', side_effect=OSError) as opener, \
                mock.patch.object(release.transport, 'running_tor', return_value=None) as running:
            with self.assertRaisesRegex(release.ReleaseError, 'could not be reached'):
                release.get(self.dir, release.NAME, 1000)
            self.assertEqual(opener.call_args.args, (None,))
            telling.set_tor(self.dir, True)
            opener.reset_mock()
            with self.assertRaisesRegex(release.ReleaseError, 'Tor'):
                release.get(self.dir, release.NAME, 1000)
            opener.assert_not_called()
            running.return_value = ('127.0.0.1', 9050)
            with self.assertRaisesRegex(release.ReleaseError, 'could not be reached'):
                release.get(self.dir, release.NAME, 1000)
            self.assertEqual(opener.call_args.args, (('127.0.0.1', 9050),))

    def test_false_ones(self):
        d = sign(release.make(self.dir))
        other = sign(d, K.bip39_seed('legal winner thank year wave sausage worth useful legal winner thank yellow'))
        file = d['files'][0]
        for bad in (dict(d, version='1.4.0'), dict(d, files=[dict(file, sha256='00' * 32)]), other,
                    dict(d, sig=other['sig']), dict(d, hash_sig=other['hash_sig']), dict(d, kind='x'), dict(d, version=5),
                    dict(d, files=[dict(file, name='../x.zip')]), dict(d, files=[dict(file, size=1 << 40)]), [], None,
                    {k: v for k, v in d.items() if k != 'hash_sig'}):
            self.publish(bad)
            with self.assertRaises(release.ReleaseError):
                self.look()
        self.publish(d)
        self.look()
        with self.assertRaisesRegex(release.ReleaseError, 'No release'):
            release.check(json.dumps(d).encode())

    def test_making_one(self):
        bundle(debug=True).write(os.path.join(self.dir, 'x.zip'))
        with self.assertRaisesRegex(release.ReleaseError, 'test software'):
            release.make(self.dir)
        for other in (bundle('1.3.1', board='s3'), bundle()):
            other.write(os.path.join(self.dir, 'x.zip'))
            with self.assertRaisesRegex(release.ReleaseError, 'one version'):
                release.make(self.dir)
        bundle(board='s3').write(os.path.join(self.dir, 'x.zip'))
        d = release.make(self.dir)
        self.assertEqual([f['board'] for f in d['files']], ['tdisplay', 's3'])
        self.assertLess(len(release.statement(d)), 200)


class FakeDevice(D.FakeDevice):
    version = '1.2.3'

    def call(self, method, params=None, timeout=0):
        r = super().call(method, params, timeout)
        return dict(r, JADE_VERSION=self.version, BOARD_TYPE='TTGO_TDISPLAY') if method == 'get_version_info' else r


@unittest.skipUnless(V.window, 'PySide6-Essentials is not installed')
class Page(D.Page):
    locals().update({k: None for k in dir(D.Page) if k.startswith('test_')})

    def begin(self, file=None, **kw):
        self.kept, self.go_on = [], threading.Event()
        self.go_on.set()

        def put(port, b, say, erase_key=False, keep=False):
            for phase, share in (('connect', 0), ('write', 0.4), ('write', 1), ('check', 1), ('start', 1)):
                say(phase, share)
                V.time.sleep(0.1)
                if phase == 'write':
                    self.go_on.wait(60)
            if self.install_error:
                raise self.install_error
            self.kept.append((b.version, keep))
            self.dev.version, self.dev.state = b.version, 'LOCKED'
        make = V.window.Key
        self.addCleanup(setattr, V.window, 'Key', make)
        V.window.Key = lambda *a, **k: make(*a, **k, bundle=file or '', install=put, **kw)
        self.show(FakeDevice([D.A]))

    def test_the_one_that_came_with_the_app(self):
        path = self.home + '.zip'
        bundle().write(path)
        self.begin(path)
        self.assertEqual(self.key.newVersion, '1.3.0')
        info = {'JADE_VERSION': '1.2.3', 'BOARD_TYPE': 'TTGO_TDISPLAY'}
        for version, debug, board in (('1.2.2', False, 'tdisplay'), ('1.2.3', False, 'tdisplay'), ('1.4.0', True, 'tdisplay'),
                                      ('1.4.0', False, 's3')):
            bundle(version, debug=debug, board=board).write(path)
            self.assertIsNone(self.key._newer(info))
        bundle().write(path)
        self.assertFalse(self.key.canLook)
        flick = next(i for i in V.items(self.win.contentItem()) if i.property('contentY') is not None and i.isVisible()
                     and i.property('contentHeight') > i.height())
        flick.setProperty('contentY', flick.property('contentHeight') - flick.height())
        V.wait(100)
        self.picture('key-newer')
        self.go_on.clear()          # until the window was told to close, however slow the computer is
        self.click('Install it')
        self.until(lambda: self.key.phase == 'write')
        self.assertTrue(self.key.updating)
        self.picture('key-updating')
        self.assertFalse(self.win.close())
        self.go_on.set()
        self.settle('locked')
        self.assertEqual((self.kept, self.key.error, self.key.newVersion), ([('1.3.0', True)], '', ''))
        self.assertIn('1.3.0 now', self.key.note)

    def test_it_fails(self):
        path = self.home + '.zip'
        bundle().write(path)
        self.begin(path)
        self.install_error = setup.SetupError('Nothing was changed.')
        self.key.update()
        self.settle('unlocked')
        self.assertEqual((self.key.error, self.key.newVersion), ('Nothing was changed.', '1.3.0'))

    def test_from_github(self):
        folder = self.home + '-release'
        os.makedirs(folder)
        bundle().write(os.path.join(folder, 'tdisplay.zip'))
        d = sign(release.make(folder))
        asked = []

        def fetch(name, most, url=None):
            asked.append(name)
            if name == release.NAME:
                return json.dumps(d).encode()
            with open(os.path.join(folder, name), 'rb') as f:
                return f.read()
        self.begin(fetch=fetch, release_key=KEY)
        V.wait(300)
        self.assertEqual(asked, [])         # only when it is told to
        self.key.lookForUpdate()
        self.settle()
        self.assertEqual((self.key.newVersion, asked), ('1.3.0', [release.NAME]))
        self.key.update()
        self.settle('locked')
        self.assertEqual((self.key.error, self.kept), ('', [('1.3.0', True)]))
        self.key.unlock()
        self.settle('unlocked')
        self.key.lookForUpdate()
        self.settle()
        self.assertEqual((self.key.newVersion, self.key.note), ('', 'This is the newest version.'))


if __name__ == '__main__':
    unittest.main()
