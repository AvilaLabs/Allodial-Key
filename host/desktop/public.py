"""Public accounts in the app, without the window (docs/PUBLIC.md): which ones the device's key protects, and what their
records say now.

accounts.json has their names and the last version of each record that its owner has seen.  Nothing in it is secret.  What
changed since is found out from the directory, which anybody can ask, and checked here (authority/plc.py)."""

import contextlib
import datetime
import itertools
import os
import threading
import time
from typing import NamedTuple, Optional

from authority import atproto, cli, plc, transport
from authority.plc import PlcError
from authority.xrpc import TooMuch, XrpcError

from . import telling
from .computers import Book
from .setup import SetupError

NAME = 'accounts.json'
EVERY, AGAIN = 6 * 3600, 900        # seconds between looks, and after one that did not get through
SAME, CHANGED, BELOW, OUT, CLOSED = 'same', 'changed', 'below', 'out', 'closed'
OTHER = 'other'         # the device's key was replaced with its own signature
OLDER = 'older'         # the directory does not show what it showed before
FIELDS = {'handle': str, 'key': str, 'cid': str, 'newest': str, 'seeds': list, 'checked': (int, float)}
_lock = threading.RLock()


def load(home: str) -> dict:
    """{did: {'handle', 'key', 'cid', 'newest', 'seeds', 'checked'}}: the device's key there, the operation the owner has seen
    last, the last one that the directory showed, the seeds that the key is made from, and when the record was last looked at."""
    try:
        d = cli.Home(home).load_optional(NAME)
        out = {did: {k: a[k] for k in FIELDS} for did, a in d.items()}
        if not all(plc.did_valid(did) and all(isinstance(a[k], t) for k, t in FIELDS.items()) for did, a in out.items()):
            raise ValueError
        return out
    except (ValueError, KeyError, TypeError, AttributeError):
        raise SetupError('The list of accounts on this computer is damaged. Remove it, and add them again.') from None


def _keep(home: str, did: str, **what):
    with _lock:
        d = load(home)
        if what:
            d[did] = {**d.get(did, {}), **what}
        else:
            d.pop(did, None)
        cli.Home(home).save(NAME, d)


def forget(home: str, did: str):
    """Out of the app.  The device's key stays in the record."""
    _keep(home, did)


class Way:
    """How the directory and the servers are reached, through Tor if that was chosen."""

    def __init__(self, home: str, directory: str = plc.DIRECTORY, resolver: str = atproto.RESOLVER):
        # each time as another visitor, or the directory could tell from the way through Tor whose accounts belong together
        self.opener = transport.opener(telling.ready(home), os.urandom(4).hex() + '.')
        self.directory, self.resolver = plc.Directory(self.opener, directory), resolver


@contextlib.contextmanager
def online(where: str):
    """What goes wrong out there, in words for the person."""
    try:
        yield
    except PlcError as e:
        raise SetupError(str(e)) from None
    except XrpcError as e:
        raise SetupError(f'{where} refused: {str(e).rstrip(".")}.') from None
    except TooMuch:
        raise SetupError(f'{where} sent more than this app takes.') from None
    except (OSError, ValueError):
        raise SetupError(f'{where} could not be reached. Try again later.') from None


def find(way: Way, who: str) -> plc.History:
    with online('The directory'):
        h = atproto.find(way.opener, who, way.directory, way.resolver)
        if h.closed:
            raise PlcError('This account is closed.')
        return h


def _history(way: Way, did: str) -> plc.History:
    with online('The directory'):
        return way.directory.history(did)


# -- with the device

def device_key(dev, did: str, op: dict) -> tuple:
    """(its key for the account, those in this version of the record that it had before, the marks of the seeds the first is
    made from).  This computer may never have heard of one from before, and whoever has that seed could go on with it."""
    try:
        key, earlier = dev.get_plc_keys(did, op)
    except PlcError:            # a version that the device cannot read
        key, earlier = dev.get_plc_key(did), []
    return key, earlier, dev.seed_marks()[0]


def _once(dev, did: str, h: plc.History, asked):
    """The device's keys from seeds it had before, wherever the record ever had one that is not in `asked`.  The device wants
    each look approved, so the likeliest version comes first, the last one before the changes that can still be undone."""
    marks, replaced = dev.seed_marks()
    if not replaced and len(marks) == 1:
        return              # it never had another
    now, asked = datetime.datetime.now(datetime.timezone.utc), set(asked)
    old = [x for x in h.live if now - x.when >= plc.WINDOW]
    for x in old[-1:] + h.live[len(old):] + old[-2::-1]:
        if asked.issuperset(plc.keys_of(x.op)):
            continue
        asked.update(plc.keys_of(x.op))
        try:
            yield from dev.get_plc_keys(did, plc.modern(x.op))[1]
        except PlcError:        # a version that the device cannot read
            continue


def _put(dev, home: str, way: Way, did: str, now: dict, new: dict, key: str, seeds: list, cid: str = None) -> plc.History:
    """Have the device sign `new`, and the directory take it.  What the directory says afterwards counts."""
    with online('The directory'):
        plc.check(now), plc.check(new)
    op = dev.sign_plc(did, now, new)
    failed = None
    try:
        with online('The directory'):
            way.directory.submit(did, op)
    except SetupError as e:
        failed = e              # the answer may have been lost, and the operation taken
    h = _history(way, did)
    if h.now != op:
        raise failed or SetupError('The directory did not take the change. Try again.')
    kept(home, h, key, seeds, cid)
    return h


def kept(home: str, h: plc.History, key: str, seeds: list, cid: str = None):
    """The device's key is in the record, and its owner has seen that as it is, or no further than `cid`."""
    _keep(home, h.did, handle=name_of(h.now), key=key, cid=cid or h.live[-1].cid, newest=h.entries[-1].cid, seeds=list(seeds),
          checked=time.time())


def name_of(op: dict) -> str:
    """The account's name, or '' if what stands there is none."""
    try:
        return atproto.handle_of(plc.handle(op) or '')
    except ValueError:
        return ''


class Unseen(SetupError):
    def __init__(self):
        super().__init__('The record has changed since you last looked at it. See to that first.')


class Seen(NamedTuple):
    """The record next to what its owner knows of it."""
    last: plc.Entry             # the last operation the owner knows, or that the device signed after it
    own: list                   # the device's keys as far as the record shows them, the newest at the end
    news: bool                  # whether anything came after that
    back: Optional[tuple]       # (the entry to go back to, until when), if the device can


def _seen(h: plc.History, a: dict) -> Seen:
    if a['newest'] not in {x.cid for x in h.entries} or a['cid'] not in {x.cid for x in h.entries}:
        raise Older()
    at = next(i for i, x in enumerate(h.entries) if x.cid == a['cid'])
    last, own, by_cid = h.entries[at], [a['key']], {x.cid: x.op for x in h.entries}
    for x in h.entries[at + 1:]:
        if x.undone:
            continue
        if x.signer is None or plc.keys_of(by_cid[x.op['prev']])[x.signer] not in own:
            break
        last, keys = x, plc.keys_of(x.op)       # by the device itself, with another computer
        if own[-1] not in keys:
            own += keys[:1]                     # it always puts its own first, and this one is from other seeds
    if h.live[-1].cid == last.cid:
        return Seen(last, own, False, None)
    return Seen(last, own, True, next(filter(None, (h.undoable(k, since=last.cid) for k in reversed(own))), None))


class Older(SetupError):
    def __init__(self):
        super().__init__('The directory shows an older record than it did before. Look again later.')


def take_over(dev, home: str, way: Way, did: str):
    """Put the device's key before all others, signed by the device alone.  That works if a key of its is in the record: the
    one of the seeds before, or one that another key was put above.  Nothing is signed on top of a change that the owner has
    not seen: it is kept for the page to show.  Returns None, or if no key of the device is there and the account's server has
    to sign, (its key, the seeds, whether one was there before)."""
    a, h = load(home).get(did), _history(way, did)
    (key, earlier, seeds), before = device_key(dev, did, h.now), []
    if a:
        if _seen(h, a).news:
            raise Unseen()
    else:           # new here, or this computer lost what it knew.  A change that the device could undo now may be a theft
        for k in itertools.chain([key, *earlier], _once(dev, did, h, plc.keys_of(h.now))):
            before.append(k)
            back = h.undoable(k)
            if back:
                kept(home, h, k, seeds if k == key else [], back[0].cid)
                return None
    if h.closed:
        raise SetupError('This account is closed.')
    keys = plc.keys_of(h.now)
    was = {k for k in (*earlier, a and a['key']) if k in keys} - {key}
    if keys[0] == key and not was:
        kept(home, h, key, seeds)
    elif key in keys or was:
        with online('The directory'):
            new = plc.after(h.now, rotationKeys=plc.with_first(h.now, key, *was))
        _put(dev, home, way, did, h.now, new, key, seeds)
    else:
        return key, seeds, any({key, a and a['key'], *before} & {*plc.keys_of(x.op)} for x in h.live)
    return None


def undo(dev, home: str, way: Way, did: str):
    """Go back to how the record was before the changes that its owner did not make, or as far as that still goes."""
    a = load(home)[did]
    h = _history(way, did)
    seen = _seen(h, a)
    if not seen.back:
        raise SetupError('There is nothing left that this device could undo.')
    back = seen.back[0]
    key, earlier, seeds = device_key(dev, did, back.op)
    with online('The directory'):
        new = plc.after(back.op, rotationKeys=plc.with_first(back.op, key, *earlier, *seen.own))
    # what stays of the changes goes on being told
    _put(dev, home, way, did, back.op, new, key, seeds, None if back.cid == seen.last.cid else seen.last.cid)


# -- with the account's server, the first time

def sign_in(way: Way, h: plc.History, password: str, code: str = '') -> atproto.Account:
    """atproto.NeedsCode if the account has a second step.  Otherwise the server has sent the code for signing."""
    with online('The server'):
        account = atproto.Account(way.opener, h, password, code)
        try:
            account.ask_code()
        except BaseException:
            account.close()
            raise
        return account


def protect(home: str, way: Way, account: atproto.Account, key: str, seeds: list, code: str):
    """The server puts the device's key first.  It is so once the directory says it."""
    did = account.history.did
    with online('The server'):
        op = account.put_first(key, code)
    h = _history(way, did)
    if h.now != op:
        raise SetupError('The server said that it was done, but the record does not show it. Look again in a minute.')
    kept(home, h, key, seeds)
    account.close()


# -- looking after them

def look(home: str, way: Way, did: str) -> dict:
    """How the account stands: {'state', 'handle', 'server', 'changes', 'cid', 'when', 'until', 'part', 'blind', 'final'}, the times in
    seconds or None.  `changes` is what is not as its owner last saw it, `when` that began and `until` when it can be undone, and
    `part` where that leads if it is not all the way back.  `blind`: the device cannot read this version, and so can do nothing
    after it.  `final`: until when a key that was above can take away the device's first place."""
    a, h = load(home)[did], _history(way, did)
    try:
        seen = _seen(h, a)
    except Older:
        return dict(dict.fromkeys(('when', 'until', 'part', 'final')), state=OLDER, handle=a['handle'], server='', changes=[],
                    cid=h.entries[-1].cid + ' ' + a['newest'], blind=False)
    now, last, keys = h.now, h.live[-1], plc.keys_of(h.now)
    changes = differences(seen.last.op, now) if seen.news else []
    done = {'cid': seen.last.cid} if len(seen.own) == 1 else {}
    if not changes:
        done['handle'] = name_of(now)
    _keep(home, did, checked=time.time(), newest=h.entries[-1].cid, **done)
    state = CHANGED if changes else CLOSED if h.closed else OTHER if len(seen.own) > 1 else OUT if a['key'] not in keys \
        else BELOW if keys[0] != a['key'] else SAME
    back, final = seen.back, h.contested(a['key']) if state == SAME else None
    first = next((x for x in h.live[h.live.index(seen.last) + 1:]), None) if changes and seen.last in h.live else last
    return {'state': state, 'handle': name_of(now), 'server': plc.host(plc.server(now)), 'changes': changes, 'cid': last.cid,
            'when': first.when.timestamp(), 'until': back[1].timestamp() if back else None,
            'part': [plc.host(plc.server(back[0].op)), back[0].when.timestamp()] if back and back[0].cid != seen.last.cid else None,
            'blind': not h.closed and not _readable(now), 'final': final.timestamp() if final else None}


def _readable(op: dict) -> bool:
    try:
        plc.check(plc.modern(op))
        return True
    except PlcError:
        return False


def differences(a: dict, b: dict) -> list:
    """What to tell of a change, as the names of words.CHANGES."""
    if b.get('type') == 'plc_tombstone':
        return ['closed']
    if a.get('type') == 'plc_tombstone':
        return ['opened']
    a, b = plc.modern(a), plc.modern(b)
    out = []
    for part, main, name, more in (('services', plc.server, 'server', 'service'), ('alsoKnownAs', plc.handle, 'name', 'names'),
                                   ('verificationMethods', lambda op: (op.get('verificationMethods') or {}).get(plc.POSTS), 'posts', 'methods')):
        if a.get(part) != b.get(part):
            other = main(a) != main(b)
            out += [name] if other else []
            out += [more] if not other or _besides(a, part) != _besides(b, part) else []
    return out + (['keys'] if plc.keys_of(a) != plc.keys_of(b) else []) or ['written']


def _besides(op: dict, part: str):
    """That part of the record without what has a word of its own."""
    x = op.get(part)
    if isinstance(x, dict):
        return {k: v for k, v in x.items() if k not in (plc.SERVICE, plc.POSTS)}
    return [n for n in x or [] if n != 'at://' + (plc.handle(op) or '')]


def accept(home: str, did: str, cid: str, handle: str):
    """Its owner made the change, up to the operation that was shown and no further."""
    _keep(home, did, cid=cid, handle=handle)


def behind(home: str, a: dict) -> bool:
    """Whether the device's key there is from seeds that were replaced or added to since."""
    return a['seeds'] != Book(home).seeds


def clear(home: str):
    """Away with a list that cannot be read."""
    with contextlib.suppress(FileNotFoundError):
        os.unlink(os.path.join(home, NAME))
