"""The list of sites, carried by the device from one computer or phone to the next (docs/PASSWORDS.md section 3).

Whenever an unlocked device is here, its list and this computer's are merged, and both keep the result.  A small file
says what both had then, so that nothing is read or written twice, and so that the app can tell when the device lacks
something."""

import hashlib
import json
import os
import re

from authority import protocol as P
from authority import sites as S
from authority.device import TOO_OFTEN, DeviceError
from authority.secret_store import get_everyday, record_branches

from . import hot, replace, words
from .computers import Book
from .setup import SetupError

IDENTITY = 0
NAME = 'carried.json'
NEVER, SAME, CHANGED, OLD_SOFTWARE, NEWER_KEY, EARLIER_KEY, NEWER_APP, TOO_LONG, LATER, CLOSED = \
    'never', 'same', 'changed', 'software', 'newer', 'earlier', 'app', 'long', 'later', 'closed'


class Closed(SetupError):
    """The device has a list, and the key it says it was made with does not open it."""


def _hash(raw) -> str:
    return hashlib.sha256(raw).hexdigest() if raw is not None else ''


def _last(home: str) -> dict:
    try:
        with open(os.path.join(home, NAME), encoding='utf-8') as f:
            d = json.load(f)
        if not re.fullmatch('([0-9a-f]{64})?', d['device']):
            raise ValueError('device')
        return {'state': str(d['state']), 'device': d['device'], 'file': str(d['file']), 'number': int(d['number']),
                'key': int(d['key'])}
    except (OSError, ValueError, KeyError, TypeError):
        return {'state': NEVER, 'device': '', 'file': '', 'number': 0, 'key': -1}


def _note(home: str, **now):
    last = _last(home)
    new = {**last, 'number': 0, **now}
    if new != last:
        S.write(os.path.join(home, NAME), (json.dumps(new) + '\n').encode())


def state(home: str) -> tuple:
    """(how the two lists stand, the number of the everyday key that is missing here if one is)."""
    last = _last(home)
    if last['state'] == SAME and (last['file'] != _hash(S.read(home)) or last['key'] != Book(home).generation):
        return CHANGED, 0
    return last['state'], last['number']


def listed(dev):
    """The number written on the device's list, true or not, or None."""
    try:
        return _generation(dev.get_list()[1])
    except DeviceError:
        return None


def newer(dev, least: int, most: int):
    """The everyday key that the device's list is sealed with, if its number is in this range: (the number, the key),
    or None.  Anybody the device was unlocked for can have put a list there, so its number is believed only when the
    key opens it.  If it does not, the list may also be from the right words, and a passphrase was mistyped just now:
    Closed.  Its owner approves on the device."""
    try:
        raw = dev.get_list()[1]
    except DeviceError:
        return None
    generation = _generation(raw)
    if raw and generation is None:
        raise Closed(words.CLOSED_LIST)
    if generation is None or not least <= generation <= most:
        return None
    branches = dev.get_everyday_branches(generation, IDENTITY)
    try:
        return generation, S.fitted(branches, lambda b: S.Sites.carried(raw, b))[0]
    except S.NewerApp as e:
        return generation, e.branches
    except S.SitesError:
        raise Closed(words.CLOSED_LIST) from None


def closed(home: str, store, digest: bytes):
    """Remember that this list on the device does not open here, until there is another list or another key."""
    _note(home, state=CLOSED, file=_which(store, digest))


def _which(store, digest: bytes) -> str:
    return f'{get_everyday(store, IDENTITY)["generation"]} {digest.hex()}'


def sync(dev, home: str, store, ask=None, over: bool = False) -> int:
    """Merge the two lists.  How many sites here that adds or changes.  `ask` is called before the device is asked for an
    earlier everyday key, which its owner has to approve; without it the lists are left as they are then.  A list that does
    not open stays where it is, until its owner says with `over` that this computer's should take its place."""
    for last_try in (False, True):
        try:
            return _sync(dev, home, store, ask, over)
        except DeviceError as e:
            if e.code == S.UNKNOWN_METHOD:
                _note(home, state=OLD_SOFTWARE)
                return 0
            if last_try or e.message != 'The list has changed':
                raise


def _sync(dev, home: str, store, ask, over: bool) -> int:
    record, last = get_everyday(store, IDENTITY), _last(home)
    now, branches = record['generation'], record_branches(record)
    file = S.read(home)
    same = last['state'] == SAME and last['file'] == _hash(file) and last['key'] == now     # with no site here the file tells nothing
    had = last['device'] if same else last['file'].rpartition(' ')[2] if last['state'] == CLOSED and not over else ''
    digest, raw = dev.get_list(unless=bytes.fromhex(had) if had else None)
    if last['state'] == CLOSED and not over and last['file'] == _which(store, digest):
        return 0
    if raw is None and not same:        # it did not open with the key that was here before this one
        digest, raw = dev.get_list()
    if raw is None:
        return 0
    theirs, made_with = None, None if over else _generation(raw)
    if made_with is not None and now < made_with <= now + P.REPLACE_STEP:
        _note(home, state=NEWER_KEY, number=made_with + 1)
        return 0
    # nothing is in it that is not here
    opened = over or not raw or digest.hex() == last['device'] and file is not None and _opens(file, store)
    if made_with is not None and made_with <= now:
        keys = replace.keys(store, made_with)
        if not keys and not opened:
            if not ask:
                _note(home, state=EARLIER_KEY)
                return 0
            ask()
            keys = [dev.get_everyday_branches(made_with, IDENTITY)]
        try:
            try:
                theirs = _open(keys, raw)[1] if keys else None
            except S.NewerApp:
                raise
            except S.SitesError:        # this computer may have that key from before seeds were added to the device
                if opened or not ask or len(dev.seed_marks()[0]) <= max(map(len, keys)):
                    raise
                ask()
                theirs = _open([dev.get_everyday_branches(made_with, IDENTITY)], raw)[1]
            opened = opened or bool(keys)
        except S.NewerApp:
            _note(home, state=NEWER_APP)
            return 0
        except S.SitesError:
            pass
    if not opened:      # damaged, of other words, or of a key nobody has any more.  A number too far ahead is no key's either
        closed(home, store, digest)
        return 0
    with S.locked(home):
        file = S.read(home)
        try:
            ours, n = _opened(file, store), 0
        except S.NewerApp:
            raise
        except S.SitesError:        # what the device carries is all there is
            if not theirs or theirs.empty():
                raise
            replace.set_aside(home)
            file, ours, n = None, S.Sites(), 0
        if theirs:
            before = ours.inside()
            n = ours.take(theirs, earlier=made_with < now)
            if ours.inside() != before or (file is None and not theirs.empty()):
                file = ours.seal(branches, IDENTITY, now)
                S.write(os.path.join(home, S.NAME), file)
    # an empty one too, for the number on it: another computer goes past that when it replaces the key
    if (theirs is None and (not ours.empty() or raw or now)) or \
            (theirs is not None and (made_with != now or ours.inside() != theirs.inside())):
        carried = ours.carry(branches, now)
        if len(carried) > S.CARRIED_MAX:
            _note(home, state=TOO_LONG, number=len(ours.shown()) * S.CARRIED_MAX // len(carried))
            return n
        try:
            digest = dev.put_list(carried, digest)
        except DeviceError as e:
            if e.code != TOO_OFTEN:
                raise
            _note(home, state=LATER)        # it still has the list it had, and the next sync tries again
            return n
    replace.heal(home, store)
    _note(home, state=SAME, device=digest.hex(), file=_hash(file), key=now)
    return n


def renew(dev, home: str, store):
    """Give this computer the next everyday key.  Another one may have used the device since, so first comes what its list has.
    Afterwards the device has the list with the new number, or else another computer could give that number to another key."""
    if isinstance(dev, hot.Seed):
        return replace.move(dev, home, store)
    changed = replace.compare(Book(home), *dev.seed_marks()) != replace.SAME
    generation, branches, theirs = _there(dev, store)
    if generation is not None and generation > get_everyday(store, IDENTITY)['generation'] and changed:
        # the key that another computer has from the new seeds does for this one too
        replace.move(dev, home, store, generation, branches, theirs=(generation, theirs))
    else:
        replace.move(dev, home, store, theirs=(generation, theirs))
    carry_new(dev, home, store)


def carry_new(dev, home: str, store):
    try:
        sync(dev, home, store)
    except (DeviceError, SetupError):
        pass
    if state(home)[0] not in (SAME, OLD_SOFTWARE):
        raise SetupError(words.NOT_CARRIED)


def _there(dev, store) -> tuple:
    """(its number, that key, the list) of the list on the device, or three times None.  The key is kept, so that the number of
    the next one is past it."""
    none = None, None, None
    try:
        raw = dev.get_list()[1]
    except DeviceError as e:
        if e.code != S.UNKNOWN_METHOD:
            raise
        return none
    generation = _generation(raw)
    if generation is None or generation > get_everyday(store, IDENTITY)['generation'] + P.REPLACE_STEP:
        return none
    theirs = None
    try:
        branches, theirs = _open(replace.keys(store, generation), raw)
    except S.NewerApp as e:
        branches = e.branches
    except S.SitesError:
        branches = dev.get_everyday_branches(generation, IDENTITY)
        try:
            branches, theirs = _open([branches], raw)
        except S.NewerApp as e:
            branches = e.branches
        except S.SitesError:        # anybody can write a number on a list
            return none
        replace.keep(store, generation, branches)
    return generation, branches, theirs


def _open(keys: list, raw: bytes) -> tuple:
    return S.opened_by(keys, lambda b: S.Sites.carried(raw, b))


def _opened(raw, store) -> S.Sites:
    sites = replace.open_list(store, raw) if raw is not None else S.Sites()
    if sites is None:
        raise SetupError('Open the passwords page first: the list there needs an earlier key.')
    return sites


def _opens(raw: bytes, store) -> bool:
    try:
        replace.open_list(store, raw)
        return True
    except S.NewerApp:
        return True
    except S.SitesError:
        return False


def _generation(raw: bytes):
    try:
        return S.Sites.carried_generation(raw)
    except S.SitesError:
        return None
