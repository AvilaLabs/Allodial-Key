"""The list of sites, carried by the device from one computer or phone to the next (docs/PASSWORDS.md section 3).

Whenever an unlocked device is here, its list and this computer's are merged, and both keep the result.  A small file
says what both had then, so that nothing is read or written twice, and so that the app can tell when the device lacks
something."""

import hashlib
import json
import os

from authority import protocol as P
from authority import sites as S
from authority.device import TOO_OFTEN, DeviceError
from authority.secret_store import get_everyday, record_branches

from . import replace, words
from .setup import SetupError

IDENTITY = 0
NAME = 'carried.json'
NOTHING = bytes(32).hex()        # the hash of no list on the device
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
        return {'state': str(d['state']), 'device': str(d['device']), 'file': str(d['file']), 'number': int(d['number'])}
    except (OSError, ValueError, KeyError, TypeError):
        return {'state': NEVER, 'device': '', 'file': '', 'number': 0}


def _note(home: str, **now):
    last = _last(home)
    new = {**last, 'number': 0, **now}
    if new != last:
        S.write(os.path.join(home, NAME), (json.dumps(new) + '\n').encode())


def state(home: str) -> tuple:
    """(how the two lists stand, the number of the everyday key that is missing here if one is)."""
    last = _last(home)
    if last['state'] == SAME and last['file'] != _hash(S.read(home)):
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
    same = last['state'] == SAME and last['file'] == _hash(file)
    if now and file is None and last['device'] == NOTHING:
        same = False        # the key was replaced with no site in any list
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
    opened = over or not raw or digest.hex() == last['device']      # nothing is in it that is not here
    if made_with is not None and made_with <= now:
        keys = branches if made_with == now else replace.earlier(store, made_with)
        if not keys and not opened and not _opened(S.read(home), store).gone(made_with, 1):
            if not ask:
                _note(home, state=EARLIER_KEY)
                return 0
            ask()
            keys = dev.get_everyday_branches(made_with, IDENTITY)
        try:
            try:
                theirs = S.fitted(keys, lambda b: S.Sites.carried(raw, b))[1] if keys else None
            except S.NewerApp:
                raise
            except S.SitesError:        # this computer may have that key from before seeds were added to the device
                if opened or not ask or len(dev.seed_marks()[0]) <= len(keys):
                    raise
                ask()
                theirs = S.fitted(dev.get_everyday_branches(made_with, IDENTITY), lambda b: S.Sites.carried(raw, b))[1]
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
        ours, n = _opened(file, store), 0
        if theirs:
            before = ours.inside()
            n = ours.merge(theirs, earlier=made_with < now)
            if ours.inside() != before or (file is None and not theirs.empty()):
                file = ours.seal(branches, IDENTITY, now)
                S.write(os.path.join(home, S.NAME), file)
    # an empty one too, for the number on it: another computer goes past that when it replaces the key
    if (theirs is None and (not ours.empty() or raw or now)) or \
            (theirs is not None and (made_with != now or ours.inside() != theirs.inside())):
        carried = ours.carry(branches, now)
        if len(carried) > S.CARRIED_MAX:
            _note(home, state=TOO_LONG)
            return n
        try:
            digest = dev.put_list(carried, digest)
        except DeviceError as e:
            if e.code != TOO_OFTEN:
                raise
            _note(home, state=LATER)        # it still has the list it had, and the next sync tries again
            return n
    _note(home, state=SAME, device=digest.hex(), file=_hash(file))
    return n


def _opened(raw, store) -> S.Sites:
    if raw is None:
        return S.Sites()
    generation = S.Sites.head(raw)['generation']
    keys = replace.earlier(store, generation)
    if not keys:
        raise SetupError('Open the passwords page first: the list there needs an earlier key.')
    return S.fitted(keys, lambda b: S.Sites.open(raw, b, IDENTITY, generation))[1]


def _generation(raw: bytes):
    try:
        return S.Sites.carried_generation(raw)
    except S.SitesError:
        return None
