"""The list of sites this person has passwords for (docs/PASSWORDS.md).  It holds no password: only what is needed to
make each one again, so losing it loses convenience.  It says where someone has accounts, so it is kept sealed, with a
key from the everyday branch that the device can always give again, and a copy of the file is a backup as it is.

An entry:
  id       names it on every computer that has the list
  site, login      as shown.  The login is a note and changes no password
  now      how its password is made: {kind: everyday | device, style, generation, number, old}
  before   the same for the password it is being changed from, until the site has the new one, or null
  changed  when, in seconds: of two versions the later one counts
  gone     removed.  Kept, so that its number is never given out again
"""

import base64
import contextlib
import json
import os
import sys
import time

from . import aead, passwords
from . import protocol as P
from .message import context_valid
from .system import patiently, replace

KIND = 'allodial-key sites 1'
NAME = 'sites.sealed'
EVERYDAY, DEVICE = 'everyday', 'device'
SIZE_MAX, SITES_MAX, LOGIN_MAX = 4_000_000, 5000, 100


class SitesError(ValueError):
    pass


class OtherKey(SitesError):
    """Sealed for another generation of the everyday key, or another identity."""
    def __init__(self, identity: int, generation: int):
        super().__init__('this list was sealed with another everyday key')
        self.identity, self.generation = identity, generation


def _int(v, top: int) -> int:
    if not isinstance(v, int) or isinstance(v, bool) or not 0 <= v <= top:
        raise ValueError('number')
    return v


def _how(d) -> dict:
    if set(d) != {'kind', 'style', 'generation', 'number', 'old'} or d['kind'] not in (EVERYDAY, DEVICE) \
            or d['style'] not in passwords.STYLES or not isinstance(d['old'], bool):
        raise ValueError('how')
    _int(d['generation'], P.GENERATION_MAX)
    _int(d['number'], passwords.NUMBER_MAX)
    return {k: d[k] for k in ('kind', 'style', 'generation', 'number', 'old')}


def clean_login(text: str) -> str:
    text = ' '.join(str(text).split())
    if len(text) > LOGIN_MAX or not text.isprintable():
        raise SitesError(f'A name to sign in with has at most {LOGIN_MAX} characters.')
    return text


def _entry(d) -> dict:
    if set(d) != {'id', 'site', 'login', 'now', 'before', 'changed', 'gone'} or not isinstance(d['id'], str) \
            or len(d['id']) != 16 or not context_valid(d['site']) or clean_login(d['login']) != d['login'] \
            or not isinstance(d['gone'], bool):
        raise ValueError('entry')
    _int(d['changed'], 1 << 53)
    return dict(d, now=_how(d['now']), before=None if d['before'] is None else _how(d['before']))


class Sites:
    def __init__(self, entries=(), since: int = 0):
        self.entries = {e['id']: e for e in entries}
        self.since = since      # the first everyday key made from the seeds held now: the device cannot give earlier ones

    # -- what is in it

    def shown(self) -> list:
        return sorted((e for e in self.entries.values() if not e['gone']), key=lambda e: (e['site'], e['login']))

    def due(self, generation: int) -> list:
        """The sites whose password comes from an everyday key older than this one, or is being changed."""
        return [e for e in self.shown() if self.is_due(e, generation)]

    @staticmethod
    def is_due(e: dict, generation: int) -> bool:
        return e['before'] is not None or e['now']['old'] \
            or (e['now']['kind'] == EVERYDAY and e['now']['generation'] < generation)

    def _next(self, site: str) -> int:
        """The lowest number never used at this site, whatever it was used for."""
        used = [h['number'] for e in self.entries.values() if e['site'] == site for h in (e['now'], e['before']) if h]
        n = max(used, default=-1) + 1
        if n > passwords.NUMBER_MAX:
            raise SitesError('This site has had too many passwords.')
        return n

    # -- changing it

    def _put(self, e: dict, **changes) -> dict:
        now = max(int(time.time()), e.get('changed', 0) + 1)    # later than the version it replaces, whatever the clock
        e = dict(e, **changes, changed=now)
        self.entries[e['id']] = e
        return e

    def add(self, site: str, generation: int, login: str = '', kind: str = EVERYDAY, style: str = passwords.LONG) -> dict:
        login = clean_login(login)
        if any(e['site'] == site and e['login'] == login for e in self.shown()):
            raise SitesError(f'{site} is in the list already. For a second account there, add the name it signs in with.')
        if len(self.entries) >= SITES_MAX:
            raise SitesError('The list is full.')
        how = _how({'kind': kind, 'style': style, 'generation': generation, 'number': self._next(site), 'old': False})
        return self._put({'id': os.urandom(8).hex(), 'site': site, 'login': login, 'now': how, 'before': None,
                          'gone': False})

    def change(self, entry_id: str, generation: int, kind: str = None, style: str = None) -> dict:
        """Give a site a new password, and keep how to make the one it has until done() or undo()."""
        e = self.entries[entry_id]
        if e['before']:
            raise SitesError('Its password is being changed already.')
        new = {'kind': kind or e['now']['kind'], 'style': style or e['now']['style'], 'generation': generation,
               'number': self._next(e['site']), 'old': False}
        return self._put(e, now=_how(new), before=e['now'])

    def done(self, entry_id: str) -> dict:
        return self._put(self.entries[entry_id], before=None)

    def undo(self, entry_id: str) -> dict:
        e = self.entries[entry_id]
        return self._put(e, now=e['before'], before=None) if e['before'] else e

    def seed_replaced(self, generation: int):
        """A seed was replaced: the passwords the device makes come from the old one until they are changed, and
        everyday keys before this generation cannot be made again."""
        self.since = generation
        self.entries = {i: self._marked(e) for i, e in self.entries.items()}

    def _marked(self, e: dict) -> dict:
        """With what an old seed made marked so.  That follows from the numbers, wherever the entry comes from, and is
        no change of the person's: one made on another computer meanwhile must not lose to it."""
        return dict(e, **{k: h and dict(h, old=h['old'] or h['kind'] == DEVICE and h['generation'] < self.since)
                          for k, h in (('now', e['now']), ('before', e['before']))})

    def rename(self, entry_id: str, login: str) -> dict:
        return self._put(self.entries[entry_id], login=clean_login(login))

    def remove(self, entry_id: str) -> dict:
        return self._put(self.entries[entry_id], gone=True, before=None, login='')

    def merge(self, other: 'Sites') -> int:
        """Take what the other list has that this one has not, or has older.  How many sites that adds or changes."""
        n = 0
        self.seed_replaced(max(self.since, other.since))
        have = {(e['site'], e['login'], str(e['now'])) for e in self.shown()}
        for i, e in other.entries.items():
            e = self._marked(e)
            mine = self.entries.get(i)
            if mine is None and not e['gone'] and (e['site'], e['login'], str(e['now'])) in have:
                continue        # the same site, added on two computers
            if mine is None or e['changed'] > mine['changed']:
                self.entries[i] = e
                n += not (e['gone'] and (mine is None or mine['gone']))
        return n

    # -- keeping it

    def seal(self, branches, identity: int, generation: int) -> bytes:
        head = {'kind': KIND, 'identity': identity, 'generation': generation, 'nonce': os.urandom(12).hex()}
        inside = json.dumps({'since': self.since, 'sites': list(self.entries.values())}, separators=(',', ':')).encode()
        inside += b' ' * (-len(inside) % 4096)      # so that the size says little about how many there are
        ct = aead.encrypt(passwords.list_key(branches), bytes.fromhex(head['nonce']), _aad(head), inside)
        return (json.dumps(dict(head, sealed=base64.b64encode(ct).decode()), indent=1) + '\n').encode()

    @staticmethod
    def head(raw: bytes) -> dict:
        """The part anyone can read: the identity and the generation of the everyday key that opens the rest."""
        try:
            d = json.loads(raw) if len(raw) <= SIZE_MAX else None
            if d['kind'] != KIND or set(d) != {'kind', 'identity', 'generation', 'nonce', 'sealed'} \
                    or len(bytes.fromhex(d['nonce'])) != 12:
                raise ValueError('kind')
            _int(d['identity'], P.INDEX_MAX)
            _int(d['generation'], P.GENERATION_MAX)
            return d
        except (ValueError, KeyError, TypeError, RecursionError):
            raise SitesError('That is not a list of sites, or it is damaged.') from None

    @classmethod
    def open(cls, raw: bytes, branches, identity: int, generation: int) -> 'Sites':
        d = cls.head(raw)
        if (d['identity'], d['generation']) != (identity, generation):
            raise OtherKey(d['identity'], d['generation'])
        try:
            inside = aead.decrypt(passwords.list_key(branches), bytes.fromhex(d['nonce']), _aad(d),
                                  base64.b64decode(d['sealed'], validate=True))
        except (aead.BadTag, ValueError, TypeError):
            raise SitesError('This list was sealed with the key of other seed words, or it is damaged.') from None
        try:
            d = json.loads(inside)
            entries, since = [_entry(e) for e in d['sites']], _int(d.get('since', 0), P.GENERATION_MAX)
            if len(entries) > SITES_MAX or len({e['id'] for e in entries}) != len(entries):
                raise ValueError('entries')
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            raise SitesError('That list is from a newer version of the app, or it is damaged.') from None
        return cls(entries, since)


def _aad(head: dict) -> bytes:
    return f'{head["kind"]}|{head["identity"]}|{head["generation"]}'.encode()


def read(home: str):
    """The file's bytes, or None."""
    try:
        with patiently(open, os.path.join(home, NAME), 'rb') as f:
            return f.read(SIZE_MAX + 1)
    except FileNotFoundError:
        return None


@contextlib.contextmanager
def locked(home: str):
    """Hold the list from reading it to writing it: the app and the browser's helper may both be changing it."""
    os.makedirs(home, mode=0o700, exist_ok=True)
    with open(os.path.join(home, NAME + '.lock'), 'ab') as f:
        if sys.platform != 'win32':
            import fcntl
            fcntl.flock(f, fcntl.LOCK_EX)       # let go when the file is closed
            yield
            return
        import msvcrt
        f.seek(0)
        while True:
            try:
                msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
                break
            except PermissionError:     # held.  Its own way to wait looks once a second and gives up after ten
                time.sleep(0.02)
        try:
            yield
        finally:
            f.seek(0)
            msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)


def write(path: str, raw: bytes):
    os.makedirs(os.path.dirname(path) or '.', mode=0o700, exist_ok=True)
    tmp = path + '.new'
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    replace(tmp, path)
