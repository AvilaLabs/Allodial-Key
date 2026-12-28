"""QR codes on this computer's screen for the phone's camera (docs/PASSWORDS.md): a text as one code, or as several shown
in a loop, each `AK1:<i>/<n>:<first 8 hex digits of the whole's SHA-256>:<piece>`.

The encoder does what is needed here and no more: bytes, error correction level L, one mask."""

import base64
import hashlib
import struct

PIECE = 350         # small enough for squares that a camera sees well
PIECES_MAX = 2000

# by version, from 1: check bytes in a block, and blocks (ISO 18004, level L)
_CHECK = (7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26, 28, 30)
_BLOCKS = (1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12)


def pieces(text: str, size: int = PIECE) -> list:
    """The texts of the codes that together carry this one."""
    name = hashlib.sha256(text.encode('ascii')).hexdigest()[:8]
    parts = [text[i:i + size] for i in range(0, len(text), size)]
    if not 1 <= len(parts) <= PIECES_MAX:
        raise ValueError('nothing to show, or too much')
    return [f'AK1:{i}/{len(parts)}:{name}:{p}' for i, p in enumerate(parts, 1)]


def _centres(version: int) -> list:
    """Where the small squares stand, along either side."""
    if version == 1:
        return []
    n, last = version // 7 + 2, 4 * version + 10
    step = (version * 4 + n * 2 + 1) // (n * 2 - 2) * 2
    return [6] + [last - i * step for i in range(n - 1)][::-1]


def _room(version: int) -> int:
    """All the bytes a code of this version holds, check bytes included."""
    bits = (16 * version + 128) * version + 64
    if version >= 2:
        n = version // 7 + 2
        bits -= (25 * n - 10) * n - 55 + (36 if version >= 7 else 0)
    return bits // 8


def _times(x: int, y: int) -> int:
    z = 0
    for i in range(7, -1, -1):
        z = (z << 1) ^ ((z >> 7) * 0x11D) ^ ((y >> i & 1) * x)
    return z


def _check_bytes(data: bytes, n: int) -> bytes:
    by, root = [0] * (n - 1) + [1], 1
    for _ in range(n):
        by = [_times(c, root) ^ (by[i + 1] if i + 1 < n else 0) for i, c in enumerate(by)]
        root = _times(root, 2)
    table = [[_times(c, v) for c in by] for v in range(256)]
    rest = [0] * n
    for b in data:
        row = table[b ^ rest[0]]
        rest = [a ^ c for a, c in zip(rest[1:] + [0], row)]
    return bytes(rest)


def _with_check(value: int, degree: int, by: int) -> int:
    rest = value
    for _ in range(degree):
        rest = (rest << 1) ^ ((rest >> (degree - 1)) * by)
    return value << degree | rest


def _codewords(data: bytes) -> tuple:
    for version in range(1, len(_BLOCKS) + 1):
        check, blocks, room = _CHECK[version - 1], _BLOCKS[version - 1], _room(version)
        space, count = room - check * blocks, 8 if version < 10 else 16
        if 4 + count + 8 * len(data) <= 8 * space:
            break
    else:
        raise ValueError('too long for one code')
    bits = f'0100{len(data):0{count}b}' + ''.join(f'{b:08b}' for b in data)
    bits += '0' * min(4, 8 * space - len(bits))
    bits += '0' * (-len(bits) % 8)
    full = bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))
    full += bytes((0xEC, 0x11)[i % 2] for i in range(space - len(full)))
    short, n_short, at, parts = space // blocks, blocks - space % blocks, 0, []
    for i in range(blocks):
        size = short + (i >= n_short)
        parts.append(full[at:at + size])
        at += size
    checks = [_check_bytes(p, check) for p in parts]
    out = [p[i] for i in range(short + 1) for p in parts if i < len(p)] + [c[i] for i in range(check) for c in checks]
    return version, bytes(out)


def code(text: str) -> list:
    """The rows of the code for a text: True where it is dark."""
    version, words = _codewords(text.encode('latin-1'))
    size = 17 + 4 * version
    grid = [[None] * size for _ in range(size)]

    def put(x, y, dark):
        if 0 <= x < size and 0 <= y < size:
            grid[y][x] = bool(dark)

    for cx, cy in ((3, 3), (size - 4, 3), (3, size - 4)):       # the three big squares
        for dy in range(-4, 5):
            for dx in range(-4, 5):
                put(cx + dx, cy + dy, max(abs(dx), abs(dy)) not in (2, 4))
    centres = _centres(version)
    for i, cx in enumerate(centres):
        for j, cy in enumerate(centres):
            if (i, j) not in ((0, 0), (0, len(centres) - 1), (len(centres) - 1, 0)):
                for dy in range(-2, 3):
                    for dx in range(-2, 3):
                        put(cx + dx, cy + dy, max(abs(dx), abs(dy)) != 1)
    for i in range(8, size - 8):
        if grid[6][i] is None:
            grid[6][i] = i % 2 == 0
        if grid[i][6] is None:
            grid[i][6] = i % 2 == 0
    form = _with_check(0b01 << 3 | 0, 10, 0x537) ^ 0x5412       # level L, mask 0
    for i in range(15):
        bit = form >> i & 1
        put(8, i + (i >= 6) if i < 8 else size - 15 + i, bit)
        put(size - 1 - i if i < 8 else 7 if i == 8 else 14 - i, 8, bit)
    put(8, size - 8, True)
    if version >= 7:
        v = _with_check(version, 12, 0x1F25)
        for i in range(18):
            put(size - 11 + i % 3, i // 3, v >> i & 1)
            put(i // 3, size - 11 + i % 3, v >> i & 1)

    bits = (b >> i & 1 for b in words for i in range(7, -1, -1))
    for right in [*range(size - 1, 6, -2), 5, 3, 1]:
        up = (right + 1) & 2 == 0
        for n in range(size):
            y = size - 1 - n if up else n
            for x in (right, right - 1):
                if grid[y][x] is None:
                    grid[y][x] = bool(next(bits, 0) ^ ((x + y) % 2 == 0))
    return grid


def picture(text: str) -> str:
    """The code for a text as an address Qt shows a picture from: a bitmap, one pixel for each square, with the white
    border that a camera needs."""
    rows = code(text)
    size = len(rows) + 8
    width = (size + 31) // 32 * 4
    blank = b'\xff' * width
    lines = [int(('1111' + ''.join('0' if d else '1' for d in row)).ljust(width * 8, '1'), 2).to_bytes(width, 'big')
             for row in rows]
    pixels = b''.join([blank] * 4 + lines[::-1] + [blank] * 4)
    head = struct.pack('<2sIIIIiiHHIIiiII', b'BM', 62 + len(pixels), 0, 62, 40, size, size, 1, 1, 0, len(pixels), 0, 0, 2, 2)
    return 'data:image/bmp;base64,' + base64.b64encode(head + b'\0\0\0\0\xff\xff\xff\0' + pixels).decode()


def pictures(text: str) -> list:
    return [picture(p) for p in pieces(text)]
