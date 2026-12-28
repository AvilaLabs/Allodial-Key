"""The list of sites this person has passwords for (docs/PASSWORDS.md).  It holds no password: only what is needed to
make each one again, so losing it loses convenience.  It says where someone has accounts, so it is kept sealed, with a
key from the everyday branch that the device can always give again, and a copy of the file is a backup as it is.

An entry:
  id       names it on every computer that has the list
  site, login      as shown.  The login is a note and changes no password
  now      how its password is made: {kind: everyday | device, style, generation, number, old, seeds}.  `seeds`: from
           how many, the first ones.  The device may have got more since
  before   the same for the password it is being changed from, until the site has the new one, or null
  changed  when, in seconds: of two versions the later one counts
  gone     removed.  Kept, so that its number is never given out again

A passkey (docs/PASSKEYS.md) is an entry of its own kind: its id and site, the `user` number the site gave the account,
which a sign-in has to bring and the seed cannot give again, the login, `generation` and `seeds` when it was made, and
`changed` and `gone` as above.

Beside the entries it says which seeds were replaced, and what the first everyday key since then was.
"""

import base64
import contextlib
import hashlib
import json
import os
import sys
import time
import unicodedata
import zlib

from . import aead, passkeys, passwords
from . import protocol as P
from .message import context_valid
from .system import patiently, write

KIND = 'allodial-key sites 1'
NAME = 'sites.sealed'
EVERYDAY, DEVICE = 'everyday', 'device'
SIZE_MAX, SITES_MAX, LOGIN_MAX = 4_000_000, 5000, 100
PASSKEYS_MAX, USER_MAX = 1000, 64
YEAR = 366 * 86400
CLOCK = 1_798_000_000       # December 2026: a clock that shows less is wrong
EARLIER_NUMBER_MAX = 100    # what a list made with an earlier key may take of a site's numbers
CARRIED, CARRIED_MAX = b'AKL1', 28608        # as the device keeps it (main/list_store.h)
UNKNOWN_METHOD = -32601     # from a device whose software cannot carry a list


class SitesError(ValueError):
    pass


class NewerApp(SitesError):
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
    if set(d) | {'seeds'} != {'kind', 'style', 'generation', 'number', 'old', 'seeds'} or d['kind'] not in (EVERYDAY, DEVICE) \
            or d['style'] not in passwords.STYLES or not isinstance(d['old'], bool):
        raise ValueError('how')
    _int(d['generation'], P.GENERATION_MAX)
    _int(d['number'], passwords.NUMBER_MAX)
    if not _int(d.get('seeds', 1), P.SLOTS_MAX):        # (written before it was a part: there was one)
        raise ValueError('seeds')
    return {k: d.get(k, 1) for k in ('kind', 'style', 'generation', 'number', 'old', 'seeds')}


def _prints(text: str) -> bool:
    """A character that Python doesn't know yet may be new on the phone, and counts as one that prints."""
    return not any(unicodedata.category(c) in ('Cc', 'Cf', 'Cs', 'Co') for c in text)


def clean_login(text: str) -> str:
    text = ' '.join(str(text).split())
    if len(text) > LOGIN_MAX or not _prints(text):
        raise SitesError(f'A name to sign in with has at most {LOGIN_MAX} characters.')
    return text


def _changed(v) -> int:
    """A time more than a year from now counts as the earliest: no change could come after it for that long.  A clock may be
    wrong by less, and what is changed next is later all the same."""
    return v if _int(v, 1 << 53) <= max(time.time(), CLOCK) + YEAR else 1


def _entry(d) -> dict:
    if set(d) != {'id', 'site', 'login', 'now', 'before', 'changed', 'gone'} or not isinstance(d['id'], str) \
            or len(d['id']) != 16 or not context_valid(d['site']) or clean_login(d['login']) != d['login'] \
            or not isinstance(d['gone'], bool):
        raise ValueError('entry')
    return dict(d, changed=_changed(d['changed']), now=_how(d['now']), before=None if d['before'] is None else _how(d['before']))


def _hex(v, least: int, most: int) -> str:
    if not isinstance(v, str) or len(v) % 2 or not 2 * least <= len(v) <= 2 * most or set(v) - set('0123456789abcdef'):
        raise ValueError('hex')
    return v


def _passkey(d) -> dict:
    if set(d) != {'id', 'site', 'user', 'login', 'generation', 'seeds', 'changed', 'gone'} or not context_valid(d['site']) \
            or clean_login(d['login']) != d['login'] or not isinstance(d['gone'], bool):
        raise ValueError('passkey')
    _hex(d['id'], passkeys.ID, passkeys.ID)
    _hex(d['user'], 0, USER_MAX)
    _int(d['generation'], P.GENERATION_MAX)
    if not _int(d['seeds'], P.SLOTS_MAX):
        raise ValueError('seeds')
    return dict(d, changed=_changed(d['changed']))


def _replaced(d) -> dict:
    """{slot: generation}, as [[slot, generation], ...] in a list, by slot"""
    out = {}
    for slot, g in d:
        if not max(out, default=0) < _int(slot, P.SLOTS_MAX) or not _int(g, P.GENERATION_MAX):
            raise ValueError('replaced')
        out[slot] = g
    return out


def fitted(branches, opened) -> tuple:
    """(those of these branches that open a list, the list).  The device gives an everyday key made from all the seeds it
    has now, and a list from before some were added was sealed with the one from the first of them."""
    error = None
    for n in range(len(branches), 0, -1):
        try:
            return branches[:n], opened(branches[:n])
        except NewerApp as e:
            e.branches = branches[:n]       # they were the right ones
            raise
        except SitesError as e:
            error = error or e
    raise error


def _rank(e: dict) -> tuple:
    """Of two versions the later counts.  Of two made in the same second, one that is still there, and else either, as
    long as every computer picks the same."""
    how = [e['site'], e['login']] + [f'{h["kind"]}|{h["style"]}|{h["generation"]}|{h["number"]}|{int(h["old"])}|{h["seeds"]}' if h else '-'
                                     for h in (e['now'], e['before'])]
    return e['changed'], not e['gone'], hashlib.sha256('\n'.join(how).encode()).digest()


def _passkey_rank(e: dict) -> tuple:
    text = f'{e["site"]}\n{e["user"]}\n{e["login"]}\n{e["generation"]}|{e["seeds"]}'
    return e['changed'], not e['gone'], hashlib.sha256(text.encode()).digest()


def _addable(e: dict) -> bool:
    """Whether a list made with an earlier key may add this one.  A made-up one could use up all the numbers of its site."""
    return not e['gone'] and max(h['number'] for h in (e['now'], e['before']) if h) <= EARLIER_NUMBER_MAX


def _numbers(entries, most: int = passwords.NUMBER_MAX) -> dict:
    """{site: the highest number used there}, of those up to `most`"""
    out = {}
    for e in entries:
        for h in (e['now'], e['before']):
            if h and out.get(e['site'], -1) < h['number'] <= most:
                out[e['site']] = h['number']
    return out


def _used(site: str, number: int) -> dict:
    """An entry that only keeps this number from being given out again, the same on every computer"""
    how = {'kind': EVERYDAY, 'style': passwords.LONG, 'generation': 0, 'number': number, 'old': False, 'seeds': 1}
    return {'id': hashlib.sha256(f'used {site} {number}'.encode()).hexdigest()[:16], 'site': site, 'login': '', 'now': how,
            'before': None, 'gone': True, 'changed': 1}


def _later(e: dict, **changes) -> dict:
    """A new version of an entry, later than the one it replaces whatever the clock says."""
    return dict(e, **changes, changed=max(int(time.time()), e.get('changed', 0) + 1))


class Sites:
    def __init__(self, entries=(), replaced=None, passkeys=()):
        self.entries = {e['id']: e for e in entries}
        self.passkeys = {e['id']: e for e in passkeys}
        self.replaced = dict(replaced or {})        # {slot: the everyday keys before this one are from a seed it had}

    # -- what is in it

    def empty(self) -> bool:
        return not (self.entries or self.passkeys)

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

    def shown_passkeys(self) -> list:
        return sorted((e for e in self.passkeys.values() if not e['gone']), key=lambda e: (e['site'], e['login'], e['id']))

    def old_passkey(self, e: dict) -> bool:
        """Whether it was made with a seed that has been replaced since.  It still signs in, for whoever has that seed too."""
        return bool(self.gone(e['generation'], e['seeds']))

    # -- changing it

    def _put(self, e: dict, **changes) -> dict:
        e = _later(e, **changes)
        self.entries[e['id']] = e
        return e

    def add_passkey(self, passkey_id: bytes, site: str, user: bytes, login: str, generation: int, seeds: int) -> dict:
        """One the device has just made.  An earlier one of the same account is of no more use in the list: a site asks for
        it by its id if it wants it, and that is enough."""
        if len([e for e in self.passkeys.values() if not e['gone']]) >= PASSKEYS_MAX or len(self.passkeys) >= 2 * PASSKEYS_MAX:
            raise SitesError('The list has no room for another passkey.')
        for e in self.shown_passkeys():
            if e['site'] == site and e['user'] == user.hex():
                self.remove_passkey(e['id'])
        login = ' '.join(''.join(c if _prints(c) else ' ' for c in login).split())[:LOGIN_MAX].strip()   # the site's own words
        e = _later(_passkey({'id': passkey_id.hex(), 'site': site, 'user': user.hex(), 'login': login, 'generation': generation,
                             'seeds': seeds, 'changed': 0, 'gone': False}))
        self.passkeys[e['id']] = e
        return e

    def remove_passkey(self, passkey_id: str) -> dict:
        self.passkeys[passkey_id] = e = _later(self.passkeys[passkey_id], gone=True, login='', user='')
        return e

    def add(self, site: str, generation: int, login: str = '', kind: str = EVERYDAY, style: str = passwords.LONG,
            seeds: int = 1) -> dict:
        """`generation`, `seeds`: the newest everyday key here, and from how many seeds it is."""
        login = clean_login(login)
        if any(e['site'] == site and e['login'] == login for e in self.shown()):
            raise SitesError(f'{site} is in the list already. For a second account there, add the name it signs in with.')
        if len(self.entries) >= SITES_MAX:
            raise SitesError('The list is full.')
        how = _how({'kind': kind, 'style': style, 'generation': generation, 'number': self._next(site), 'old': False,
                    'seeds': seeds})
        return self._put({'id': os.urandom(8).hex(), 'site': site, 'login': login, 'now': how, 'before': None,
                          'gone': False})

    def change(self, entry_id: str, generation: int, kind: str = None, style: str = None, seeds: int = 1) -> dict:
        """Give a site a new password, and keep how to make the one it has until done() or undo()."""
        e = self.entries[entry_id]
        if e['before']:
            raise SitesError('Its password is being changed already.')
        new = {'kind': kind or e['now']['kind'], 'style': style or e['now']['style'], 'generation': generation,
               'number': self._next(e['site']), 'old': False, 'seeds': seeds}
        return self._put(e, now=_how(new), before=e['now'])

    def done(self, entry_id: str) -> dict:
        return self._put(self.entries[entry_id], before=None)

    def undo(self, entry_id: str) -> dict:
        """Back to the password it had.  Somebody may have seen the new one, so its number stays used up."""
        e = self.entries[entry_id]
        if not e['before']:
            return e
        if e['now']['number'] > e['before']['number'] and len(self.entries) < SITES_MAX:
            self._put(dict(e, id=os.urandom(8).hex()), gone=True, before=None, login='')
        return self._put(e, now=e['before'], before=None)

    def seed_replaced(self, generation: int, slots=(1,)):
        """The seeds in these slots were replaced, and no everyday key before this one is from the new ones.  The passwords the
        device made with the old ones come from those until they are changed, and it cannot give those everyday keys again.
        Every computer says it of the last key it had from the old seeds, and the latest of them is right."""
        self.replaced = dict(sorted((self.replaced | {n: max(generation, self.replaced.get(n, 0)) for n in slots}).items()))
        self.entries = {i: self._marked(e) for i, e in self.entries.items()}

    def gone(self, generation: int, seeds: int) -> list:
        """The slots, of the first so many, whose seed was replaced since this everyday key."""
        return [n for n, g in self.replaced.items() if n <= seeds and generation < g]

    def _marked(self, e: dict) -> dict:
        """With what an old seed made marked so.  That follows from the numbers, wherever the entry comes from, and is
        no change of the person's: one made on another computer meanwhile must not lose to it."""
        return dict(e, **{k: h and dict(h, old=h['old'] or h['kind'] == DEVICE and bool(self.gone(h['generation'], h['seeds'])))
                          for k, h in (('now', e['now']), ('before', e['before']))})

    def rename(self, entry_id: str, login: str) -> dict:
        return self._put(self.entries[entry_id], login=clean_login(login))

    def remove(self, entry_id: str) -> dict:
        return self._put(self.entries[entry_id], gone=True, before=None, login='')

    def merge(self, other: 'Sites', earlier: bool = False) -> int:
        """Take what the other list has that this one has not, or has older.  How many sites that adds or changes.
        `earlier`: it was sealed with an earlier everyday key.  That one was replaced perhaps because somebody else has
        it, so such a list may add sites, and changes nothing about one that is here already."""
        n, used = 0, _numbers(other.entries.values(), EARLIER_NUMBER_MAX if earlier else passwords.NUMBER_MAX)
        for site, most in _numbers(self.entries.values()).items():
            used[site] = max(most, used.get(site, 0))
        for slot, g in other.replaced.items() if not earlier else ():
            self.seed_replaced(g, (slot,))
        same = {(e['site'], e['login'], str(e['now'])): e['id'] for e in self.shown()}
        for i, e in other.entries.items():
            e = self._marked(e)
            mine = self.entries.get(i)
            if earlier and (mine or not _addable(e) or (e['site'], e['login'], str(e['now'])) in same):
                continue
            twin = None if e['gone'] else same.get((e['site'], e['login'], str(e['now'])))
            if mine is None and twin and twin not in other.entries:
                # the same site, added on two computers.  Both settle on one name for it, or they would never agree
                e = max(self.entries.pop(twin), e, key=lambda e: (e['changed'], e['id']))
                twin = same[(e['site'], e['login'], str(e['now']))] = min(twin, i)
                self.entries[twin] = dict(e, id=twin)
                continue
            if mine is None and len(self.entries) >= SITES_MAX:
                continue
            if mine is None or _rank(e) > _rank(mine):
                self.entries[i] = e
                n += not (e['gone'] and (mine is None or mine['gone']))
        for i, e in other.passkeys.items():
            mine = self.passkeys.get(i)
            if mine is None and len(self.passkeys) >= 2 * PASSKEYS_MAX or earlier and (mine or e['gone']):       # the one change there is takes it away
                continue
            if mine is None or _passkey_rank(e) > _passkey_rank(mine):
                self.passkeys[i] = e
                n += not (e['gone'] and (mine is None or mine['gone']))
        left = _numbers(self.entries.values())
        for site, most in used.items():
            if most > left.get(site, -1) and len(self.entries) < SITES_MAX:
                e = _used(site, most)       # it was in a version that has lost to another
                self.entries[e['id']] = e
        return n

    # -- keeping it

    def seal(self, branches, identity: int, generation: int) -> bytes:
        head = {'kind': KIND, 'identity': identity, 'generation': generation, 'nonce': os.urandom(12).hex()}
        inside = json.dumps(self._inside(self.entries.values()), separators=(',', ':')).encode()
        inside += b' ' * (-len(inside) % 4096)      # so that the size says little about how many there are
        ct = aead.encrypt(passwords.list_key(branches), bytes.fromhex(head['nonce']), _aad(head), inside)
        out = (json.dumps(dict(head, sealed=base64.b64encode(ct).decode()), indent=1) + '\n').encode()
        if len(out) > SIZE_MAX:
            raise SitesError('The list is full.')
        return out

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
        return cls._read(inside, generation)

    @classmethod
    def _read(cls, inside: bytes, generation: int) -> 'Sites':
        try:
            d = json.loads(inside)
            entries, replaced = [_entry(e) for e in d['sites']], _replaced(d.get('replaced', []))
            keys = [_passkey(e) for e in d.get('passkeys', [])]
            if len(entries) > SITES_MAX or len({e['id'] for e in entries}) != len(entries) \
                    or len(keys) > 2 * PASSKEYS_MAX or len({e['id'] for e in keys}) != len(keys):
                raise ValueError('entries')
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            raise NewerApp('That list is from a newer version of the app, or it is damaged.') from None
        # nothing in a list comes from a later key than the one it is sealed with
        if max([0, *replaced.values()] + [h['generation'] for e in entries for h in (e['now'], e['before']) if h]
               + [e['generation'] for e in keys]) > generation:
            raise SitesError('That list is damaged.')
        return cls(entries, replaced, keys)

    # -- carried by the device, which has little room and sends it slowly: the same, packed

    def inside(self) -> dict:
        return self._inside(sorted(self.entries.values(), key=lambda e: e['id']))

    def _inside(self, entries) -> dict:
        return {**({'replaced': [list(p) for p in self.replaced.items()]} if self.replaced else {}), 'sites': list(entries),
                **({'passkeys': sorted(self.passkeys.values(), key=lambda e: e['id'])} if self.passkeys else {})}

    def carry(self, branches, generation: int) -> bytes:
        plain = zlib.compress(json.dumps(self.inside(), separators=(',', ':')).encode(), 9)
        plain += bytes(-len(plain) % 512)
        nonce = os.urandom(12)
        return CARRIED + generation.to_bytes(4, 'big') + nonce \
            + aead.encrypt(passwords.list_key(branches), nonce, _carried_aad(generation), plain)

    @staticmethod
    def carried_generation(raw: bytes) -> int:
        generation = int.from_bytes(raw[4:8], 'big')
        if raw[:4] != CARRIED or not 36 <= len(raw) <= CARRIED_MAX or generation > P.GENERATION_MAX:
            raise SitesError('The device has no list of sites, or it is damaged.')
        return generation

    @classmethod
    def carried(cls, raw: bytes, branches) -> 'Sites':
        generation = cls.carried_generation(raw)
        try:
            plain = aead.decrypt(passwords.list_key(branches), raw[8:20], _carried_aad(generation), raw[20:])
        except (aead.BadTag, ValueError):
            raise SitesError('The list on the device was sealed with another key, or it is damaged.') from None
        unpack = zlib.decompressobj()
        try:
            inside = unpack.decompress(plain, SIZE_MAX)
            if not unpack.eof or any(unpack.unused_data):
                raise ValueError('packed')
        except (zlib.error, ValueError):
            raise NewerApp('The list on the device is from a newer version of the app.') from None
        return cls._read(inside, generation)


def _aad(head: dict) -> bytes:
    return f'{head["kind"]}|{head["identity"]}|{head["generation"]}'.encode()


def _carried_aad(generation: int) -> bytes:
    return f'allodial-key carried list 1|0|{generation}'.encode()


def read(home: str):
    """The file's bytes, or None."""
    try:
        with patiently(open, os.path.join(home, NAME), 'rb') as f:
            return f.read(SIZE_MAX + 1)
    except FileNotFoundError:
        return None


@contextlib.contextmanager
def locked(home: str, name: str = NAME):
    """Hold the list from reading it to writing it: the app and the browser's helper may both be changing it."""
    os.makedirs(home, mode=0o700, exist_ok=True)
    with open(os.path.join(home, name + '.lock'), 'ab') as f:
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
