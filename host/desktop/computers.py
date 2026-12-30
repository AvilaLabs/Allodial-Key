"""The computers that can unlock a device: their names, and the file that connects another one.

The device knows each computer only by a random id.  The names, the generation of the everyday key to ask for, and a
mark of each seed to notice a replaced one by, are kept in computers.json: nothing in it is secret.  A second computer
cannot be connected over the cable, because moving the cable locks the device.  So the first one writes that computer's own unlock secret to a file to carry over, and
the second erases the file once it has the secret."""

import json
import os
import re

from authority import protocol as P
from authority.holder_store import NotOurDevice, OneHolder
from authority.secret_store import StoreHolder
from authority.sites import write

from .setup import SetupError

KIND = 'allodial-key pairing 1'
NAME = 'computers.json'
FIRST = 'The computer that added this one'
SIZE_MAX = 10_000
NAMES_MAX = 100


def clean_name(name: str) -> str:
    """A name to show, or SetupError: 1 to 40 characters that print, single spaces."""
    name = ' '.join(str(name).split())
    if not 1 <= len(name) <= 40 or not name.isprintable():
        raise SetupError('Give the other computer a name of up to 40 characters.')
    return name


def _is_name(k, v) -> bool:
    try:
        return bool(re.fullmatch('[0-9a-f]{32}', k)) and isinstance(v, str) and clean_name(v) == v
    except SetupError:
        return False


def _names(d) -> dict:
    if not isinstance(d, dict) or len(d) > NAMES_MAX or not all(_is_name(k, v) for k, v in d.items()):
        raise ValueError('names')
    return d


def _generation(g) -> int:
    if not isinstance(g, int) or isinstance(g, bool) or not 0 <= g <= P.GENERATION_MAX:
        raise ValueError('generation')
    return g


def _seeds(d) -> list:
    if not isinstance(d, list) or len(d) > P.SLOTS_MAX or not all(re.fullmatch('[0-9a-f]{16}', k) for k in d):
        raise ValueError('seeds')
    return d


class Book:
    """computers.json.  A damaged one is as good as none: it holds names, and what replace.heal() knows from elsewhere.
    `generation`: of the everyday key here, or of the first one to ask for.  `heard`: one that another computer told of."""

    def __init__(self, home: str):
        self.path = os.path.join(home, NAME)
        self.names, self.generation, self.heard, self.seeds = {}, 0, 0, []
        self.unsure = False     # the first everyday key here was taken with nothing that tells how far the others had got
        try:
            with open(self.path) as f:
                d = json.load(f)
            self.names = dict([(k, v) for k, v in d['names'].items() if _is_name(k, v)][:NAMES_MAX])
            self.generation, self.heard = _generation(d['generation']), _generation(d.get('heard', 0))
            self.seeds = _seeds(d.get('seeds', []))
            self.unsure = d.get('unsure') is True
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
            pass

    @property
    def known(self) -> int:
        """The highest number that this computer has heard of"""
        return max(self.generation, self.heard)

    def save(self):
        os.makedirs(os.path.dirname(self.path), mode=0o700, exist_ok=True)
        names = dict(list(self.names.items())[-NAMES_MAX:])
        write(self.path, json.dumps({'names': names, 'generation': self.generation, 'seeds': self.seeds,
                                     **({'heard': self.heard} if self.heard > self.generation else {}),
                                     **({'unsure': True} if self.unsure else {})}, indent=1).encode())


class PairingFile:
    """Where Device.add_holder puts the other computer's secret: written before the device is told it is kept."""

    def __init__(self, path: str, names: dict, generation: int):
        self.path, self.names, self.generation, self._ids = path, names, generation, []

    def ids(self) -> list:
        return list(self._ids)

    def get(self, holder_id: bytes):
        return None

    def text(self, holder_id: bytes, secret: bytes, **how) -> str:
        return json.dumps({'kind': KIND, 'id': holder_id.hex(), 'secret': secret.hex(), 'names': self.names,
                           'generation': self.generation}, **how)

    def save(self, holder_id: bytes, secret: bytes):
        data = self.text(holder_id, secret, indent=1).encode()
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        self._ids.append(holder_id)
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())    # it may be on a stick about to be pulled out


class PairingCode(PairingFile):
    """The same for a phone, which reads it off this computer's screen."""

    def __init__(self, names: dict, generation: int):
        super().__init__('', names, generation)
        self.shown = ''

    def save(self, holder_id: bytes, secret: bytes):
        self._ids.append(holder_id)
        self.shown = self.text(holder_id, secret, separators=(',', ':'))


def erase(path: str):
    """Overwrite and delete.  On a USB stick the overwriting may leave the old bytes in the memory chip."""
    with open(path, 'r+b') as f:
        f.write(b'\0' * os.fstat(f.fileno()).st_size)
        f.flush()
        os.fsync(f.fileno())
    os.unlink(path)


def _told(dev, store, book: Book) -> dict:
    """The other computer hears what this one calls the rest, and this one by what it did."""
    mine = {i.hex() for i in StoreHolder(store).ids()}
    return {**{k: v for k, v in book.names.items() if k not in mine},
            **{i: FIRST for i in mine & {h.hex() for h in dev.list_holders()}}}


def add_phone(dev, name: str, store, book: Book) -> str:
    """Connect a phone: approved on the device, with the PIN.  Returns what to show it."""
    name = clean_name(name)
    code = PairingCode({}, book.known)       # who else has one is nothing for a code on a screen
    book.names[dev.add_holder(code).hex()] = name
    book.save()
    return code.shown


def add(dev, path: str, name: str, store, book: Book) -> str:
    """Connect another computer: approved on the device, with the PIN.  Returns its id."""
    name = clean_name(name)
    if os.path.lexists(path):
        raise SetupError('There is a file with that name already. Choose another name.')
    file = PairingFile(path, _told(dev, store, book), book.known)
    try:
        new = dev.add_holder(file).hex()
    except BaseException:
        if file.ids():      # the device did not take it: the secret opens nothing
            try:
                erase(path)
            except OSError:
                pass
        raise
    book.names[new] = name
    book.save()
    return new


def accept(path: str, store, book: Book, dev) -> bool:
    """Take the secret in a pairing file into this computer's store, then erase the file.  False if it could not be
    erased, and the person has to.  The device in front of us has to prove first that the secret is one of its own."""
    try:
        with open(path, 'rb') as f:
            raw = f.read(SIZE_MAX + 1)
    except OSError:
        raise SetupError('That file could not be read.') from None
    try:
        d = json.loads(raw) if len(raw) <= SIZE_MAX else None
        if d['kind'] != KIND:
            raise ValueError('kind')
        holder_id, secret = bytes.fromhex(d['id']), bytes.fromhex(d['secret'])
        names, generation = _names(d['names']), _generation(d['generation'])
        if len(holder_id) != 16 or len(secret) != 32:
            raise ValueError('lengths')
    except (ValueError, KeyError, TypeError, RecursionError, SetupError):
        raise SetupError('That is not a pairing file, or it is damaged.') from None
    holder = StoreHolder(store)
    if holder.get(holder_id) not in (None, secret):
        raise SetupError('This file has another secret for a device this computer can unlock already. Nothing was changed.')
    try:
        dev.prove(OneHolder(holder_id, secret))
    except NotOurDevice:
        raise SetupError('The device does not know this pairing file. Do not enter a PIN on it. The file is unchanged.') \
            from None
    holder.save(holder_id, secret)
    if holder.get(holder_id) != secret:
        raise SetupError('The secret could not be kept on this computer. The file is unchanged.')
    book.names = {**names, **book.names}
    if generation <= book.known + P.REPLACE_STEP:      # one far ahead would use up all the numbers there are
        book.heard = max(book.heard, generation)
    book.save()
    try:
        erase(path)
    except OSError:
        return False
    return True


def listed(ids: list, store, book: Book) -> list:
    """[{id, code, name, mine}]: this computer first.  `code` is what the device shows when one is removed."""
    mine = {i.hex() for i in StoreHolder(store).ids()}
    out = [{'id': h, 'code': h[:8], 'mine': h in mine,
            'name': 'This computer' if h in mine else book.names.get(h, 'A computer without a name here')}
           for h in (i.hex() for i in ids)]
    return sorted(out, key=lambda c: not c['mine'])
