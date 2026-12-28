"""Public accounts in the app, without the window (docs/PUBLIC.md): which ones the device's key protects, and what their
records say now.

accounts.json has their names and the last version of each record that its owner has seen.  Nothing in it is secret.  What
changed since is found out from the directory, which anybody can ask, and checked here (authority/plc.py)."""

import contextlib
import os
import threading
import time

from authority import atproto, cli, plc, transport
from authority.plc import PlcError
from authority.xrpc import XrpcError

from . import telling
from .computers import Book
from .setup import SetupError

NAME = 'accounts.json'
EVERY, AGAIN = 6 * 3600, 900        # seconds between looks, and after one that did not get through
SAME, CHANGED, BELOW, OUT, CLOSED = 'same', 'changed', 'below', 'out', 'closed'
FIELDS = {'handle': str, 'key': str, 'cid': str, 'seeds': list, 'checked': (int, float)}
_lock = threading.RLock()


def load(home: str) -> dict:
    """{did: {'handle', 'key', 'cid', 'seeds', 'checked'}}: the device's key there, the operation the owner has seen last, the
    seeds that the key is made from, and when the record was last looked at."""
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
        self.opener = transport.opener(telling.ready(home))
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

def device_key(dev, did: str) -> tuple:
    """(its key for the account, the marks of the seeds that is made from)"""
    return dev.get_plc_key(did), dev.seed_marks()[0]


def _put(dev, home: str, way: Way, did: str, now: dict, new: dict, key: str, seeds: list) -> plc.History:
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
    kept(home, h, key, seeds)
    return h


def kept(home: str, h: plc.History, key: str, seeds: list):
    """The owner has seen the record as it is, and the device's key is in it."""
    _keep(home, h.did, handle=plc.handle(h.now) or '', key=key, cid=h.live[-1].cid, seeds=list(seeds),
          checked=time.time())


def take_over(dev, home: str, way: Way, did: str, was: str = None):
    """Put the device's key before all others, signed by the device alone.  That works if a key of its is in the record: the
    one of the seeds before (`was`), or one that another key was put above.  Returns (its key, the seeds) if none is: then
    the account's server has to sign it."""
    key, seeds = device_key(dev, did)
    h = _history(way, did)
    if h.closed:
        raise SetupError('This account is closed.')
    keys = plc.keys_of(h.now)
    if keys[0] == key and (was == key or was not in keys):
        kept(home, h, key, seeds)
    elif key in keys or was in keys:
        with online('The directory'):
            new = plc.after(h.now, rotationKeys=plc.with_first(h.now, key, was))
        _put(dev, home, way, did, h.now, new, key, seeds)
    else:
        return key, seeds
    return None


def undo(dev, home: str, way: Way, did: str):
    """Go back to how the record was before the changes that its owner did not make."""
    a = load(home)[did]
    h = _history(way, did)
    found = h.undoable(a['key'], since=a['cid'])
    if not found:
        raise SetupError('There is nothing left that this device could undo.')
    back = found[0].op
    with online('The directory'):
        new = plc.after(back, rotationKeys=plc.with_first(back, a['key']))
    _put(dev, home, way, did, back, new, a['key'], a['seeds'])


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
    """How the account stands: {'state', 'handle', 'server', 'changes', 'until'}.  `changes` is what is not as its owner last
    saw it, and `until` when that can be undone, if it can (a time)."""
    a, h = load(home)[did], _history(way, did)
    at = next((i for i, x in enumerate(h.entries) if x.cid == a['cid']), None)
    if at is None:
        raise SetupError('The directory shows an older record than it did before. Look again later.')
    seen, by_cid = h.entries[at], {x.cid: x.op for x in h.entries}
    for x in h.entries[at + 1:]:
        if x.undone:
            continue
        if x.signer is None or plc.keys_of(by_cid[x.op['prev']])[x.signer] != a['key']:
            break
        seen = x                # by the device itself, with another computer
    last, keys = h.live[-1], plc.keys_of(h.now)
    changes = [] if last.cid == seen.cid else ['closed'] if h.closed else sorted(plc.changed(seen.op, h.now)) or ['written']
    found = h.undoable(a['key'], since=seen.cid) if changes else None
    _keep(home, did, checked=time.time(), cid=seen.cid, handle=a['handle'] if changes else plc.handle(h.now) or '')
    return {'state': CHANGED if changes else CLOSED if h.closed else OUT if a['key'] not in keys else BELOW if keys[0] != a['key'] else SAME,
            'handle': plc.handle(h.now) or '', 'server': plc.server(h.now) or '', 'changes': changes, 'cid': last.cid,
            'until': found[1].timestamp() if found else None}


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
