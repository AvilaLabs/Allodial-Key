"""What the desktop app shows a phone: codes, read back here with the device's own reader (qr/build.sh).

  python3 -m unittest tests.test_desktop_phone         the pages too if PySide6 is here
  DEVICE=tcp:127.0.0.1:30121 python3 -m unittest tests.test_desktop_phone    and a phone's secret from a device
PICTURES=dir saves the pages."""

import base64
import hashlib
import json
import os
import re
import struct
import tempfile
import unittest

from authority import qr as reader
from authority import sites as S
from authority.secret_store import FileStore, StoreHolder
from desktop import computers, qr
from tests import test_desktop_passwords as P
from tests import test_desktop_window as W
from tests.test_device import MNEMONIC, connect

try:
    reader._load()
    READER = True
except OSError:
    READER = False
try:
    from PySide6.QtGui import QImage
except ImportError:
    pass        # the pages' tests skip themselves


def gray(picture: str, scale: int = 3):
    """The bitmap as a camera would have it: 8 bits, larger."""
    raw = base64.b64decode(picture.removeprefix('data:image/bmp;base64,'))
    start, size = struct.unpack('<I', raw[10:14])[0], struct.unpack('<i', raw[18:22])[0]
    width, out = (size + 31) // 32 * 4, bytearray()
    for y in range(size - 1, -1, -1):
        row = raw[start + y * width:start + (y + 1) * width]
        line = b''.join((b'\xff' if row[x >> 3] >> (7 - x % 8) & 1 else b'\0') * scale for x in range(size))
        out += line * scale
    return bytes(out), size * scale


def joined(texts: list) -> str:
    parts = [re.fullmatch(r'AK1:(\d+)/(\d+):([0-9a-f]{8}):(.*)', t, re.S).groups() for t in texts]
    text = ''.join(p[3] for p in sorted(parts, key=lambda p: int(p[0])))
    assert {(p[1], p[2]) for p in parts} == {(str(len(texts)), hashlib.sha256(text.encode()).hexdigest()[:8])}
    return text


class Codes(unittest.TestCase):
    def test_pieces(self):
        text = 'x' * 701
        self.assertEqual([len(p) for p in qr.pieces(text)], [367, 367, 18])
        self.assertEqual(joined(qr.pieces(text)[::-1]), text)
        for bad in ('', 'x' * (qr.PIECE * qr.PIECES_MAX + 1), 'é'):
            with self.assertRaises(ValueError):
                qr.pieces(bad)

    @unittest.skipUnless(READER, 'qr/build.sh has not been run')
    def test_every_size_is_read_back(self):
        for n in [*range(1, 60, 7), *range(60, 1460, 83)]:
            text = ''.join(chr(32 + (i * i + n) % 95) for i in range(n))
            self.assertEqual(reader.decode_gray(*(lambda g, w: (g, w, w))(*gray(qr.picture(text)))), text)
        with self.assertRaises(ValueError):
            qr.code('x' * 1500)


@unittest.skipUnless(os.environ.get('DEVICE'), 'DEVICE is not set')
class OnADevice(unittest.TestCase):
    def test_what_the_phone_gets_unlocks_it(self):
        with tempfile.TemporaryDirectory() as home, connect() as dev:
            dev.call('debug_clean_reset')
            self.addCleanup(lambda: connect().call('debug_clean_reset'))
            dev.debug_set_mnemonic(MNEMONIC)
            here, phone = FileStore(os.path.join(home, 'here')), FileStore(os.path.join(home, 'phone'))
            dev.auth_user(holder=StoreHolder(here))
            book = computers.Book(home)
            d = json.loads(computers.add_phone(dev, 'My phone', here, book))
            self.assertEqual(book.names, {d['id']: 'My phone'})
            self.assertEqual(len(dev.list_holders()), 2)
            StoreHolder(phone).save(bytes.fromhex(d['id']), bytes.fromhex(d['secret']))
            dev.call('logout')
            self.assertTrue(dev.auth_user(holder=StoreHolder(phone)))


@unittest.skipUnless(READER, 'qr/build.sh has not been run')
class Page(P.Page):
    # the passwords' own tests run in their own file
    for name in [n for n in dir(P.Page) if n.startswith('test')]:
        locals()[name] = None
    del name

    def read(self, codes):
        """What is on the screen, taken from a picture of the whole window, until every code was there."""
        seen = set()

        def look():
            image = self.win.grabWindow().convertToFormat(QImage.Format_Grayscale8)
            w, h, step = image.width(), image.height(), image.bytesPerLine()
            bits = bytes(image.constBits())
            text = reader.decode_gray(b''.join(bits[y * step:y * step + w] for y in range(h)), w, h)
            seen.add(text)
            return len(seen - {None}) == codes
        self.until(look, 30)
        return joined(list(seen - {None}))

    def test_a_phone_is_connected(self):
        self.show(P.D.FakeDevice([P.D.A]))
        self.click('Add a phone')
        W.QTest.qWait(80)
        self.picture('phone-name')
        (field,) = self.shown('placeholderText')
        field.setProperty('text', 'My phone')
        self.click('Continue')
        self.until(lambda: self.key.codes)
        self.settle()
        self.picture('phone-connect')
        d = json.loads(self.read(1))
        self.assertEqual((d['kind'], d['id'], d['secret']), (computers.KIND, P.D.C, b's'.hex() * 32))
        self.assertEqual(d['names'], {P.D.A: computers.FIRST})
        self.assertEqual(StoreHolder(P.D.FileStore(self.home)).ids(), [bytes.fromhex(P.D.A)])
        self.click('Done')
        W.QTest.qWait(50)
        self.assertEqual(self.key.codes, [])
        self.assertEqual([c['name'] for c in self.key.computers], ['This computer', 'My phone'])

    def test_the_list_is_shown(self):
        self.start()
        self.assertFalse(self.shown('text', 'Show it to a phone')[0].isEnabled())
        for i in range(9):      # more than one block of the sealed file
            self.add(f'shop{i}.example', 'somebody with a rather long name to sign in with, ' + 'x' * 45)
        self.click('Show it to a phone')
        self.until(lambda: self.page.codes)
        self.ready()
        self.assertGreater(len(self.page.codes), 5)
        self.picture('phone-list')
        text = self.read(len(self.page.codes))
        self.assertNotIn('shop', text)
        list_ = S.Sites.open(text.encode(), [P.K.everyday_branch(P.SEED, 0, 0)], 0, 0)
        self.assertEqual(len(list_.shown()), 9)
        self.click('Done')
        W.QTest.qWait(50)
        self.assertEqual(self.page.codes, [])
