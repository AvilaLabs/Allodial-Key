"""A copy of the list of sites on paper (docs/PASSWORDS.md section 3): a PDF to print, with the packed and encrypted list
in QR codes, and the way back from a photo or a scan of it.  The PDF also has it as an attached file, so it can be opened
as it is.

A page has room for 8 codes, which is about 100 sites."""

import base64
import errno
import hashlib
import os
import re
import stat
import time
import zlib

from PySide6.QtCore import QMarginsF, QRectF, Qt
from PySide6.QtGui import QColor, QFont, QImage, QImageReader, QPageLayout, QPageSize, QPainter, QPdfWriter

from authority import qr as reader
from authority import sites as S

from . import qr

PIECE, COLUMNS, ROWS = 440, 2, 4
FILE_MAX, PAGES_MAX = 60_000_000, 20
TITLE = 'Allodial Key, a copy of the list of sites'
TEXT = ('This list is encrypted, and the seed words open it. To use it, take a photo of the page, or of every page if there '
        'are several. Then choose Backup and Open a copy on the Passwords page of the app, and pick the photos.')
_PIECE = re.compile(r'AK1:([1-9][0-9]{0,3})/([1-9][0-9]{0,3}):([0-9a-f]{8}):([A-Za-z0-9+/=]{1,1200})')


class PaperError(S.SitesError):
    pass


def draw(path: str, packed: bytes, size: QPageSize.PageSizeId = QPageSize.PageSizeId.A4):
    """Write the PDF."""
    if len(packed) > S.CARRIED_MAX:
        raise PaperError('The list is too long for paper. Keep a copy in a folder.')
    texts = qr.pieces(base64.b64encode(packed).decode(), PIECE)
    pages = [texts[i:i + COLUMNS * ROWS] for i in range(0, len(texts), COLUMNS * ROWS)]
    out = QPdfWriter(path)
    out.setTitle(TITLE)
    out.setCreator('Allodial Key')
    out.setResolution(300)
    out.setPageLayout(QPageLayout(QPageSize(size), QPageLayout.Orientation.Portrait, QMarginsF(15, 15, 15, 15), QPageLayout.Unit.Millimeter))
    out.addFileAttachment('list.akl', packed, 'application/octet-stream')
    p = QPainter()
    if not p.begin(out):
        raise OSError('cannot write the file')
    try:
        mm = out.logicalDpiX() / 25.4
        for n, page in enumerate(pages, 1):
            if n > 1:
                out.newPage()
            _page(p, page, mm, out.width(), f'{time.strftime("%Y-%m-%d")}, page {n} of {len(pages)}')
    finally:
        if not p.end():
            raise OSError('the file could not be written whole')
    del out
    with open(path, 'rb') as f:
        if _attached(f.read()) != packed:
            raise OSError('the file could not be written whole')


def _page(p: QPainter, texts: list, mm: float, width: float, foot: str):
    p.setPen(QColor('black'))
    font = QFont()
    font.setPointSizeF(14)
    p.setFont(font)
    p.drawText(QRectF(0, 0, width, 8 * mm), Qt.AlignmentFlag.AlignLeft, TITLE)
    font.setPointSizeF(9)
    p.setFont(font)
    p.drawText(QRectF(0, 9 * mm, width, 14 * mm), Qt.AlignmentFlag.AlignLeft | Qt.TextFlag.TextWordWrap, TEXT)
    p.drawText(QRectF(0, 24 * mm, width, 5 * mm), Qt.AlignmentFlag.AlignLeft, foot)
    side = 56 * mm
    for i, text in enumerate(texts):
        rows = qr.code(text)
        x, y = width / 4 * (1 + 2 * (i % COLUMNS)) - side / 2, 31 * mm + (i // COLUMNS) * (side + 5 * mm)
        n = len(rows)
        one = int(side // n)        # whole dots for each square, or some would be wider than others
        for r, row in enumerate(rows):
            c = 0
            while c < n:
                if not row[c]:
                    c += 1
                    continue
                run = c
                while run < n and row[run]:
                    run += 1
                p.fillRect(QRectF(x + c * one, y + r * one, (run - c) * one, one), QColor('black'))
                c = run


class Pieces:
    """What has been read of the codes so far, of one copy or of several."""

    def __init__(self):
        self.found = {}

    def take(self, text: str):
        m = _PIECE.fullmatch(text)
        if m and int(m[1]) <= int(m[2]) <= PAGES_MAX * COLUMNS * ROWS:
            self.found.setdefault((m[3], int(m[2])), {})[int(m[1])] = m[4]

    def whole(self):
        """The packed list, or None if a piece is missing yet."""
        for (name, n), parts in self.found.items():
            if len(parts) == n:
                text = ''.join(parts[i] for i in range(1, n + 1))
                if hashlib.sha256(text.encode()).hexdigest()[:8] == name:
                    try:
                        return base64.b64decode(text, validate=True)
                    except ValueError:
                        continue
        return None

    def missing(self) -> int:
        return min((n - len(parts) for (_, n), parts in self.found.items()), default=0)


def content(path: str, most: int) -> bytes:
    """Of a file that the person picked, and one byte more if it is longer.  From a pipe something might never come."""
    if not stat.S_ISREG(os.stat(path).st_mode):
        raise OSError(errno.EINVAL, 'It is not a file')
    with open(path, 'rb') as f:
        return f.read(most + 1)


def _photo(path: str) -> QImage:
    r = QImageReader(path)
    r.setAutoTransform(True)
    image = r.read() if bytes(r.format()) in (b'jpeg', b'png') else QImage()      # a drawing can take for ever
    if image.isNull():
        raise PaperError('That is not a list of sites, or a picture that can be read. Pictures have to be JPEG or PNG files.')
    return image


def _looks(image: QImage):
    """The picture in parts of a size that the reader takes, from the whole to finer ones."""
    for longest, part in ((2400, 1000), (1700, 900), (3000, 1200), (2000, 800), (1200, 700), (4000, 1200)):
        at = image.scaled(longest, longest, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation) \
            .convertToFormat(QImage.Format.Format_Grayscale8)
        w, h = at.width(), at.height()
        for y in sorted({min(y, max(0, h - part)) for y in range(0, h, part // 3)}):
            for x in sorted({min(x, max(0, w - part)) for x in range(0, w, part // 3)}):
                cut = at.copy(x, y, min(part, w), min(part, h))
                line, bits = cut.bytesPerLine(), bytes(cut.constBits())
                yield b''.join(bits[i * line:i * line + cut.width()] for i in range(cut.height())), cut.width(), cut.height()


def _attached(raw: bytes):
    """The list attached to one of our PDFs, or None."""
    end = 0
    while m := re.compile(rb'stream\r?\n').search(raw, end):        # one after the other, so that no file takes long
        end = raw.find(b'endstream', m.end())
        if end < 0:
            break
        part, end = raw[m.end():min(end, m.end() + 2 * S.CARRIED_MAX + 1)], end + 9
        if len(part) > 2 * S.CARRIED_MAX:
            continue
        try:
            part = zlib.decompressobj().decompress(part, 2 * S.CARRIED_MAX)
        except zlib.error:
            pass
        if part.startswith(S.CARRIED):
            return part[:len(part) - (len(part) - 36) % 512]       # without the end of a line that may follow it
    return None


def read(paths: list) -> bytes:
    """What a copy holds, from its file, or from pictures of its pages: the sealed list as in the file, or packed."""
    pieces, pictures = Pieces(), 0
    for path in paths:
        raw = content(path, FILE_MAX)
        if len(raw) > FILE_MAX:
            raise PaperError('That file is too large to be a copy.')
        if raw.lstrip()[:1] == b'{':
            return raw
        if raw.startswith(b'%PDF'):
            packed = _attached(raw)
            if not packed:
                raise PaperError('That PDF is not one from this app. If it is a scan, save it as pictures.')
            return packed
        image = _photo(path)
        pictures += 1
        for gray, w, h in _looks(image):
            for text in reader.decode_all_gray(gray, w, h):
                pieces.take(text)
            packed = pieces.whole()
            if packed:
                return packed
    if not pieces.found:
        raise PaperError('There is no code in that picture that can be read. Take it straight from above, in good light.')
    n = pieces.missing()
    if not n:
        raise PaperError('The codes in that picture do not belong together. Take it again closer, one page at a time.')
    raise PaperError(f'{n} code{"s are" if n > 1 else " is"} missing. Pick the photos of all the pages together, or take them again closer.')
