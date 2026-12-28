"""Putting the firmware on a blank board over USB, with no other tool.

Every ESP32 has a small program in ROM that takes commands over the serial line when the chip is reset with its BOOT
pin held low; the USB chip on the board does both with two of its lines.  The commands and their framing are in
Espressif's ESP32 Technical Reference and the "Serial Protocol" page of its esptool documentation.  Only the ESP32 is
handled for now, which is the chip on the LilyGO T-Display.

A chip with secure boot or flash encryption turned on is left alone: it belongs to somebody's locked product (an
official Jade is one), and writing this firmware to it could leave it dead.
"""

import hashlib
import os
import select
import struct
import sys
import time

from authority.device import claim_port, open_port, read_port

BLOCK = 0x400               # what the ROM takes at a time
SECTOR = 0x1000
SLOW, FAST = 115200, 460800
CHECKSUM = 0xEF
TABLE = 0x9000              # where the partition table is
NVS_KEYS = 4                # the kind of a partition for the keys of an encrypted storage
IOSSIOSPEED = 0x80045402    # macOS: any speed

READ_REG, FLASH_BEGIN, FLASH_DATA, SYNC = 0x0A, 0x02, 0x03, 0x08
SPI_PARAMS, SPI_ATTACH, READ, BAUD, MD5 = 0x0B, 0x0D, 0x0E, 0x0F, 0x13

MAGIC_REG = 0x40001000      # differs from chip to chip
CHIPS = {0x00f01d83: 'esp32'}
EFUSE_CRYPT = 0x3ff5a000    # bits 20-26: flash encryption is on if an odd number of them are set
EFUSE_BOOT = 0x3ff5a018     # bits 4 and 5: secure boot, first and second version


class FlashError(Exception):
    """Said to the person as it is."""


class LockedChip(FlashError):
    pass


class InUse(FlashError):
    """It has a place for a key, as Jade's firmware and this one do, and there is something in its storage."""


class Port:
    """A serial port with the two lines that reset the chip."""
    def __init__(self, path: str):
        import fcntl
        import termios
        import tty
        self._ioctl, self._t = fcntl.ioctl, termios
        self.fd = open_port(path)
        try:
            claim_port(self.fd)
            fcntl.ioctl(self.fd, termios.TIOCEXCL)
            tty.setraw(self.fd)
            self.speed(SLOW)
        except BaseException:
            os.close(self.fd)
            raise

    def speed(self, baud: int):
        a = self._t.tcgetattr(self.fd)
        code = getattr(self._t, f'B{baud}', None)       # macOS has none for the fast one
        a[4] = a[5] = code or getattr(self._t, f'B{SLOW}')
        a[2] |= self._t.CLOCAL | self._t.CREAD
        a[2] &= ~self._t.HUPCL
        self._t.tcsetattr(self.fd, self._t.TCSADRAIN, a)
        if code is None:
            self._ioctl(self.fd, IOSSIOSPEED, struct.pack('I', baud))

    def lines(self, boot: bool, reset: bool):
        """Hold BOOT (DTR) or RESET (RTS) low; both at once, as the board's circuit ignores the two together."""
        bits = (self._t.TIOCM_DTR if boot else 0) | (self._t.TIOCM_RTS if reset else 0)
        self._ioctl(self.fd, self._t.TIOCMSET, struct.pack('I', bits))

    def flush(self):
        self._t.tcflush(self.fd, self._t.TCIOFLUSH)

    def write(self, data: bytes):
        view = memoryview(data)
        while view:
            if not select.select([], [self.fd], [], 5)[1]:
                raise FlashError('The board stopped taking data. Unplug it, plug it in and try again.')
            view = view[os.write(self.fd, view):]

    def read(self, timeout: float) -> bytes:
        return read_port(self.fd, timeout)

    def close(self):
        os.close(self.fd)


if sys.platform == 'win32':
    from authority import winserial

    class Port(winserial.Port):
        def write(self, data: bytes):
            try:
                super().write(data)
            except TimeoutError:
                raise FlashError('The board stopped taking data. Unplug it, plug it in and try again.') from None


def slip(data: bytes) -> bytes:
    return b'\xc0' + data.replace(b'\xdb', b'\xdb\xdd').replace(b'\xc0', b'\xdb\xdc') + b'\xc0'


def unslip(data: bytes) -> bytes:
    return data.replace(b'\xdb\xdc', b'\xc0').replace(b'\xdb\xdd', b'\xdb')


class Rom:
    """The program in the chip's ROM."""
    def __init__(self, port):
        self.port, self.buf = port, b''

    def _frame(self, deadline: float) -> bytes:
        while True:
            start = self.buf.find(b'\xc0')
            if start >= 0:
                end = self.buf.find(b'\xc0', start + 1)
                if end == start + 1:            # the end of one and the start of the next
                    self.buf = self.buf[end:]
                    continue
                if end > 0:
                    frame, self.buf = self.buf[start + 1:end], self.buf[end + 1:]
                    return unslip(frame)
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError
            self.buf += self.port.read(min(left, 0.1))

    def command(self, op: int, data: bytes = b'', check: int = 0, timeout: float = 3, reply: int = 0):
        """Returns the reply's value and its first `reply` bytes."""
        self.port.write(slip(struct.pack('<BBHI', 0, op, len(data), check) + data))
        deadline = time.monotonic() + timeout
        while True:
            try:
                frame = self._frame(deadline)
            except TimeoutError:
                raise FlashError('The board stopped answering. Unplug it, plug it in and try again.') from None
            if len(frame) < 8 + reply + 2 or frame[0] != 1 or frame[1] != op:
                continue                        # noise, or a late answer to SYNC
            body = frame[8:]
            if body[reply]:
                raise FlashError(f'The board refused a command ({op:#04x}, reason {body[reply + 1]:#04x}).')
            return struct.unpack('<I', frame[4:8])[0], body[:reply]

    def connect(self, tries: int = 7):
        """Restart the chip into its ROM program and get an answer from it."""
        for i in range(tries):
            hold = 0.05 if i % 2 == 0 else 0.5  # some boards let go of BOOT slowly
            self.port.lines(boot=False, reset=True)
            time.sleep(0.1)
            self.port.lines(boot=True, reset=False)
            time.sleep(hold)
            self.port.lines(boot=False, reset=False)
            self.port.flush()
            self.buf = b''
            for _ in range(4):
                try:
                    self.command(SYNC, b'\x07\x07\x12\x20' + b'\x55' * 32, timeout=0.15)
                except FlashError:
                    continue
                time.sleep(0.1)                 # it answers eight times
                while self.port.read(0.05):
                    pass
                self.buf = b''
                return
        raise FlashError('The board does not answer. Unplug it, hold down its BOOT button, plug it in again and try '
                         'once more.')

    def register(self, address: int) -> int:
        return self.command(READ_REG, struct.pack('<I', address))[0]

    def chip(self) -> str:
        magic = self.register(MAGIC_REG)
        if magic not in CHIPS:
            raise FlashError(f'This board has a chip that is not supported yet ({magic:#010x}).')
        return CHIPS[magic]

    def check_unlocked(self):
        crypt = bin(self.register(EFUSE_CRYPT) >> 20 & 0x7f).count('1') % 2
        if crypt or self.register(EFUSE_BOOT) >> 4 & 3:
            raise LockedChip('This board is locked to software from its maker, like an official Jade. '
                             'Nothing was changed on it.')

    def fast(self):
        self.command(BAUD, struct.pack('<II', FAST, 0))
        self.port.speed(FAST)
        time.sleep(0.05)
        self.port.flush()
        self.buf = b''

    def attach(self, size: int):
        self.command(SPI_ATTACH, bytes(8))
        self.command(SPI_PARAMS, struct.pack('<IIIIII', 0, size, 0x10000, SECTOR, 0x100, 0xffff))

    def erase(self, offset: int, size: int, blocks: int = 0):
        """The ROM erases what it is about to write, before it answers."""
        self.command(FLASH_BEGIN, struct.pack('<IIII', size, blocks, BLOCK, offset), timeout=10 + 40 * size / 2 ** 20)

    def write(self, offset: int, data: bytes, progress=lambda done: None):
        blocks = -(-len(data) // BLOCK)
        self.erase(offset, len(data), blocks)
        for i in range(blocks):
            block = data[i * BLOCK:(i + 1) * BLOCK].ljust(BLOCK, b'\xff')
            check = CHECKSUM
            for b in block:
                check ^= b
            for left in (2, 1, 0):              # the chip checks each block: send a damaged one again
                try:
                    self.command(FLASH_DATA, struct.pack('<IIII', len(block), i, 0, 0) + block, check, timeout=3)
                    break
                except FlashError:
                    if not left:
                        raise
            progress(min(len(data), (i + 1) * BLOCK))

    def md5(self, offset: int, size: int) -> str:
        """Of what is now in the flash, as the chip reads it back."""
        return self.command(MD5, struct.pack('<IIII', offset, size, 0, 0), timeout=10 + 10 * size / 2 ** 20,
                            reply=32)[1].decode('ascii', 'replace')

    def read(self, offset: int, size: int) -> bytes:
        """What is in the flash.  It comes in pieces of 64 bytes, which is slow."""
        return b''.join(self.command(READ, struct.pack('<II', at, 64), reply=64)[1] for at in range(offset, offset + size, 64))

    def restart(self):
        self.port.lines(boot=False, reset=True)
        time.sleep(0.1)
        self.port.lines(boot=False, reset=False)


def _rows(table: bytes) -> list:
    """[(kind, sub-kind, offset, size)] of a partition table in ESP-IDF's format"""
    out = []
    for i in range(0, len(table) - 31, 32):
        magic, kind, sub, offset, size = struct.unpack('<HBBII', table[i:i + 12])
        if magic != 0x50AA:
            break
        out.append((kind, sub, offset, size))
    return out


def storage(table: bytes) -> list:
    """[(offset, size)] of what it keeps for the key and its settings: data, but not the note of which copy to start"""
    return [(offset, size) for kind, sub, offset, size in _rows(table) if kind == 1 and sub != 0]


def _keeps(rom, bundle):
    """Refuse an update that would write over the key, or to a board laid out in another way."""
    table = dict(bundle.parts).get(TABLE, b'')
    kept = storage(table)
    if not kept or any(o < offset - (-len(d) // SECTOR) * SECTOR and offset < o + n
                       for o, n in kept for offset, d in bundle.parts):
        raise FlashError('This software cannot be installed without erasing the key. Nothing was changed.')
    if rom.md5(TABLE, len(table)) != hashlib.md5(table).hexdigest():
        raise FlashError('This version keeps its storage in another way, so it cannot be installed without erasing the '
                         'key. Nothing was changed.')


def _in_use(rom) -> bool:
    """Every version of Jade's firmware and of this one has a place for the keys of its storage, and other makers' demos none."""
    table = rom.read(TABLE, 1024)
    return any(row[:2] == (1, NVS_KEYS) for row in _rows(table)) \
        and any(rom.md5(o, n) != hashlib.md5(b'\xff' * n).hexdigest() for o, n in storage(table))


def install(port, bundle, say=lambda phase, share: None, keep: bool = False, careful: bool = False):
    """Erase the board and put `bundle` (bundle.Bundle) on it.  `say` hears connect, erase, write and check, each with
    the share of the whole that is done.  With `keep` it is an update: the key and the settings stay.  With `careful` a
    board that may hold a key is left alone: InUse."""
    rom = Rom(port)
    say('connect', 0)
    rom.connect()
    try:
        chip = rom.chip()
        if chip != bundle.chip:
            raise FlashError(f'This software is for a board with another chip ({bundle.chip}, this one is {chip}).')
        rom.check_unlocked()
        rom.fast()
        rom.attach(bundle.flash_size)
        if keep:
            _keeps(rom, bundle)
        else:
            if careful and _in_use(rom):
                raise InUse
            say('erase', 0)
            rom.erase(0, bundle.flash_size)     # also whatever an earlier owner left in its storage
        total, done = sum(len(d) for _, d in bundle.parts), 0
        for offset, data in bundle.parts:
            rom.write(offset, data, lambda n, before=done: say('write', (before + n) / total))
            done += len(data)
        say('check', 1)
        for offset, data in bundle.parts:
            if rom.md5(offset, len(data)) != hashlib.md5(data).hexdigest():
                raise FlashError('What was written does not read back the same. Try again, with another cable if it '
                                 'keeps happening.')
    finally:
        rom.restart()
