"""The desktop app's parts under its window: the firmware file, the flasher, finding boards and the first unlock.

  python3 -m unittest tests.test_desktop                                      a made-up chip, no board needed
  DEVICE=tcp:127.0.0.1:30121 python3 -m unittest tests.test_desktop           and the first unlock, on the emulator
  FLASH=/dev/ttyACM0 BUNDLE=fw.zip python3 -m unittest tests.test_desktop     ERASES the board there, and installs
"""

import hashlib
import os
import struct
import sys
import tempfile
import unittest
import zipfile

from authority import cbor
from authority.device import Device
from authority.holder_store import HolderFile
from desktop import flash, setup, words
from desktop.bundle import Bundle, BundleError
from tests.test_device import connect

SIZE = 1 << 20


class Chip:
    """The ESP32's ROM program as its documentation has it, behind a serial port."""
    def __init__(self, magic=0x00f01d83, crypt=0, boot=0, damage=(), deaf=0):
        self.regs = {flash.MAGIC_REG: magic, flash.EFUSE_CRYPT: crypt, flash.EFUSE_BOOT: boot}
        self.flash = bytearray(os.urandom(SIZE))
        self.out, self.buf, self.running, self.rate, self.host_rate = b'', b'', 'app', flash.SLOW, flash.SLOW
        self.held = (False, False)
        self.at = self.blocks = 0
        self.damage, self.deaf, self.closed, self.count = set(damage), deaf, False, 0

    def lines(self, boot, reset):
        if self.held[1] and not reset:
            self.running, self.rate, self.buf = 'rom' if boot else 'app', flash.SLOW, b''
            self.out += b'ets Jun  8 2016 00:22:57\r\n\xc0waiting for download\r\n'
        self.held = (boot, reset)

    def speed(self, baud):
        self.host_rate = baud

    def flush(self):
        self.out = b''

    def close(self):
        self.closed = True

    def read(self, timeout):
        out, self.out = self.out, b''
        return out

    def write(self, data):
        if self.running != 'rom' or self.rate != self.host_rate:
            return
        self.buf += data
        while self.buf.count(b'\xc0') >= 2:
            _, frame, self.buf = self.buf.split(b'\xc0', 2)
            frame = flash.unslip(frame)
            _, op, size, check = struct.unpack('<BBHI', frame[:8])
            self.command(op, frame[8:], check)
            assert len(frame) == 8 + size

    def reply(self, op, value=0, data=b'', error=0):
        self.out += flash.slip(struct.pack('<BBHI', 1, op, len(data) + 4, value) + data
                               + bytes([error != 0, error, 0, 0]))

    def command(self, op, d, check):
        if op == flash.SYNC:
            if self.deaf:
                self.deaf -= 1
                return
            for _ in range(8):
                self.reply(op)
        elif op == flash.READ_REG:
            self.reply(op, self.regs[struct.unpack('<I', d)[0]])
        elif op == flash.BAUD:
            self.reply(op)
            self.rate = struct.unpack('<II', d)[0]
        elif op == flash.FLASH_BEGIN:
            size, self.blocks, block, self.at = struct.unpack('<IIII', d)
            end = -(-(self.at + size) // 0x1000) * 0x1000
            assert block == flash.BLOCK and self.at % 0x1000 == 0 and end <= SIZE
            self.flash[self.at:end] = b'\xff' * (end - self.at)
            self.reply(op)
        elif op == flash.FLASH_DATA:
            size, seq, _, _ = struct.unpack('<IIII', d[:16])
            block = d[16:]
            self.count += 1
            if self.count in self.damage:
                block = b'\xc5' + block[1:]
            x = 0xEF
            for b in block:
                x ^= b
            if x != check or size != len(block):
                return self.reply(op, error=7)
            assert seq < self.blocks
            self.flash[self.at + seq * size:self.at + (seq + 1) * size] = block
            self.reply(op)
        elif op == flash.READ:
            at, size = struct.unpack('<II', d)
            self.reply(op, data=bytes(self.flash[at:at + size]))
        elif op == flash.MD5:
            at, size, _, _ = struct.unpack('<IIII', d)
            self.reply(op, data=hashlib.md5(self.flash[at:at + size]).hexdigest().encode())
        else:
            self.reply(op)


def bundle(chip='esp32'):
    # 0xc0 and 0xdb are the bytes the framing has to escape
    return Bundle('tdisplay', chip, '1.2.3', False, SIZE, [(0x10000, os.urandom(70001) + b'\xc0\xdb\xdc\xdb\xdd' * 9),
                                                           (0x1000, os.urandom(5000)), (0x9000, b'\xaa' * 3072)])


class Flashing(unittest.TestCase):
    def test_installs_and_erases_the_rest(self):
        chip, b, heard = Chip(), bundle(), []
        flash.install(chip, b, lambda phase, share: heard.append((phase, share)))
        want = bytearray(b'\xff' * SIZE)
        for offset, data in b.parts:
            want[offset:offset + len(data)] = data
        self.assertEqual(chip.flash, want)
        self.assertEqual(chip.running, 'app')
        self.assertEqual(list(dict.fromkeys(p for p, _ in heard)), ['connect', 'erase', 'write', 'check'])
        shares = [s for p, s in heard if p == 'write']
        self.assertEqual((shares, shares[-1]), (sorted(shares), 1))

    def test_a_damaged_block_is_sent_again(self):
        chip, b = Chip(damage=(3, 20, 21)), bundle()
        flash.install(chip, b)
        for offset, data in b.parts:
            self.assertEqual(chip.flash[offset:offset + len(data)], data)
        with self.assertRaises(flash.FlashError):
            flash.install(Chip(damage=(3, 4, 5)), b)

    def test_locked_and_other_chips_are_left_alone(self):
        for kw, error in (({'crypt': 1 << 20}, flash.LockedChip), ({'crypt': 7 << 20}, flash.LockedChip),
                          ({'boot': 1 << 4}, flash.LockedChip), ({'boot': 1 << 5}, flash.LockedChip),
                          ({'magic': 9}, flash.FlashError)):
            chip = Chip(**kw)
            before = bytes(chip.flash)
            with self.assertRaises(error):
                flash.install(chip, bundle())
            self.assertEqual((chip.flash, chip.running), (before, 'app'))
        flash.install(Chip(crypt=3 << 20), bundle())    # an even number of bits: turned off again
        chip = Chip()
        with self.assertRaisesRegex(flash.FlashError, 'another chip'):
            flash.install(chip, bundle('esp32s3'))

    def test_connecting(self):
        flash.Rom(Chip(deaf=5)).connect()
        with self.assertRaisesRegex(flash.FlashError, 'BOOT'):
            flash.Rom(Chip(deaf=99)).connect(tries=2)


class Bundles(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.path = os.path.join(t.name, 'fw.zip')

    def test_round_trip(self):
        b = bundle()
        digest = b.write(self.path)
        self.assertEqual(b.write(self.path), digest)
        self.assertEqual(vars(Bundle.read(self.path, digest)), vars(b))
        with self.assertRaisesRegex(BundleError, 'published'):
            Bundle.read(self.path, '00' * 32)

    def test_damaged(self):
        b = bundle()
        b.write(self.path)
        with zipfile.ZipFile(self.path) as z:
            files = {n: z.read(n) for n in z.namelist()}
        for change in ({'001000.bin': b'x' * 5000}, {'firmware.json': b'[]'}, {'firmware.json': b'{'},
                       {'firmware.json': files['firmware.json'].replace(b'"1.2.3"', b'"<b>"')}):
            with zipfile.ZipFile(self.path, 'w') as z:
                for name, data in (files | change).items():
                    z.writestr(name, data)
            with self.assertRaises(BundleError):
                Bundle.read(self.path)
        with open(self.path, 'wb') as f:
            f.write(b'nothing')
        with self.assertRaises(BundleError):
            Bundle.read(self.path)
        for parts in ([(0x1000, b'x' * 0x1001), (0x2000, b'y')], [(0x1001, b'x')], [(SIZE - 0x1000, b'x' * 0x1001)]):
            with self.assertRaises(BundleError):
                Bundle('b', 'esp32', '1', False, SIZE, parts)


@unittest.skipUnless(sys.platform == 'linux', 'the others are in tests/test_systems.py')
class Finding(unittest.TestCase):
    def test_ports(self):
        with tempfile.TemporaryDirectory() as root:
            for tty, ids in (('ttyACM0', '1a86:55d4'), ('ttyUSB3', '10c4:ea60'), ('ttyACM1', '2341:0043')):
                usb = os.path.join(root, 'devices', tty)
                os.makedirs(os.path.join(usb, 'if', 'port'))
                for name, v in zip(('idVendor', 'idProduct'), ids.split(':')):
                    with open(os.path.join(usb, name), 'w') as f:
                        f.write(v + '\n')
                os.makedirs(os.path.join(root, 'tty', tty))
                os.symlink(os.path.join(usb, 'if', 'port'), os.path.join(root, 'tty', tty, 'device'))
            os.makedirs(os.path.join(root, 'tty', 'ttyAMA0'))
            self.assertEqual(setup.ports(os.path.join(root, 'tty')), ['/dev/ttyACM0', '/dev/ttyUSB3'])


class Talker:
    """A device that has started: answers get_version_info."""
    def __init__(self, has_pin, version='1.2.3'):
        self.info = {'JADE_STATE': 'LOCKED' if has_pin else 'UNINIT', 'JADE_HAS_PIN': has_pin, 'JADE_VERSION': version}
        self.out = b''

    def write(self, data):
        self.out += cbor.encode({'id': cbor.decode_prefix(data)[0]['id'], 'result': self.info})

    def read(self, timeout):
        out, self.out = self.out, b''
        return out

    def close(self):
        pass


class Installing(unittest.TestCase):
    def run_it(self, before, after, **kw):
        self.chip, talkers = Chip(), [before, after]
        if kw.get('erase_key'):
            del talkers[0]
        return setup.install('/dev/x', bundle(), open_port=lambda p: self.chip,
                             open_device=lambda p: Device(talkers.pop(0)), **kw)

    def test_a_device_with_a_key_is_refused_unless_told(self):
        with self.assertRaisesRegex(setup.HasKey, 'already holds a key'):
            self.run_it(Talker(True), Talker(False))
        self.assertFalse(self.chip.closed)      # never opened
        self.assertEqual(self.run_it(None, Talker(False), erase_key=True)['JADE_STATE'], 'UNINIT')
        self.assertEqual(self.run_it(Talker(False), Talker(False))['JADE_STATE'], 'UNINIT')
        self.assertTrue(self.chip.closed)

    def test_what_starts_must_be_what_was_installed(self):
        with self.assertRaisesRegex(setup.SetupError, 'another version'):
            self.run_it(Talker(False), Talker(False, '9.9.9'))

    def test_no_permission_and_unplugged(self):
        def fail(error):
            def f(path):
                raise error
            return f
        for error, says in ((PermissionError(), 'question mark'), (OSError(5, 'x'), 'unplugged')):
            with self.assertRaisesRegex(setup.SetupError, says):
                setup.install('/dev/x', bundle(), open_device=fail(error))


class Words(unittest.TestCase):
    def test_every_marked_word_has_a_definition_and_every_definition_a_place(self):
        used = set()
        for title, text, points in (*words.STEPS.values(), *words.HOT.values()):
            self.assertNotIn('[[', title)
            for t in (text, *points):
                got = words.pieces(t)       # raises if a definition is missing
                self.assertNotIn('[[', ''.join(shown for shown, _ in got))
                used |= {m[2] or m[1] for m in words.MARK.finditer(t)}
        for t in (words.EVERYDAY, words.ADD[1], words.DEVICE_ONLY, words.CHANGE, words.REPLACE, words.SEED_REPLACED,
                  words.OTHER_SEED, words.INBOX_OFFER, words.INBOX_TOR, words.PHONE, words.PHONE_NEXT,
                  words.SEEDS_ADDED, words.PASSKEY, words.PASSKEY_OLD, words.ACCOUNTS_OFFER, *words.ACCOUNTS.values(),
                  *(getattr(words, n) for n in dir(words) if n.startswith('HOT_')),
                  *(text for _, text in words.APPROVE.values()),
                  *(text for page in (words.DEVICE, words.PASSWORDS, words.INBOX) for _, text in page.values())):
            self.assertNotIn('[[', ''.join(shown for shown, _ in words.pieces(t)))
            used |= {m[2] or m[1] for m in words.MARK.finditer(t)}
        self.assertEqual(set(words.TERMS), used)
        self.assertEqual(set(words.HELP), set(words.STEPS) | {'device', 'passwords', 'accounts', 'inbox', 'hot'})

    def test_pieces(self):
        self.assertEqual(words.pieces('A [[seed]], and [[words|seed words]].'),
                         [('A ', None), ('seed', words.TERMS['seed']), (', and ', None),
                          ('words', words.TERMS['seed words']), ('.', None)])

    def test_tokens(self):
        t = [''.join(p for p, _ in word) for word in words.tokens('See the [[seed words]], or [[PIN]].  (A [[seed]])')]
        self.assertEqual(t, ['See', 'the', 'seed words,', 'or', 'PIN.', '(A', 'seed)'])
        for title, text, points in words.STEPS.values():
            for x in (text, *points):
                self.assertEqual(' '.join(''.join(p for p, _ in w) for w in words.tokens(x)),
                                 ''.join(p for p, _ in words.pieces(x)))

    def test_every_step_has_its_screens(self):
        self.assertEqual(set(words.SCREENS), set(words.STEPS))
        self.assertEqual(len(words.SCREENS['seed']), len(words.STEPS['seed'][2]))
        folder = os.path.join(os.path.dirname(words.__file__), 'ui', 'screens')
        self.assertEqual({n + '.png' for s in words.SCREENS.values() for n in s}, set(os.listdir(folder)))


@unittest.skipUnless(os.environ.get('DEVICE'), 'DEVICE is not set')      # one that approves by itself
class FirstUnlock(unittest.TestCase):
    def test_first_unlock(self):
        with connect() as dev, tempfile.TemporaryDirectory() as tmp:
            dev.call('debug_clean_reset')
            holder, heard = HolderFile(os.path.join(tmp, 'h', 'holder-secrets.json')), []
            setup.first_unlock(dev, holder, heard.append, timeout=60)
            self.assertEqual([h for h in heard if h != 'pin'], ['seed', 'link'])     # it may go too fast for 'pin'
            self.assertEqual(dev.list_holders(), holder.ids())
            with self.assertRaisesRegex(setup.SetupError, 'already set up'):
                setup.first_unlock(dev, holder)
            dev.call('logout')
            dev.auth_user(holder=holder)
            dev.call('debug_clean_reset')


@unittest.skipUnless(os.environ.get('FLASH') and os.environ.get('BUNDLE'), 'FLASH and BUNDLE are not set')
class OnABoard(unittest.TestCase):
    def test_install(self):
        b, heard = Bundle.read(os.environ['BUNDLE']), []
        info = setup.install(os.environ['FLASH'], b, lambda p, s: heard.append(p), erase_key=True)
        self.assertEqual((info['JADE_VERSION'], info['JADE_STATE']), (b.version, 'UNINIT'))
        self.assertEqual(list(dict.fromkeys(heard)), ['connect', 'erase', 'write', 'check', 'start'])


if __name__ == '__main__':
    unittest.main()
